const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const rateLimit = require('express-rate-limit');
const crypto = require('crypto');
const fs = require('fs');
const path = require('path');

const JWT_EXPIRES_IN = '15m';
const FAILED_WINDOW_MS = 60 * 1000;
const FAILED_LIMIT = 3;
const RESET_TOKEN_TTL_MS = 10 * 60 * 1000;

function escapeHtml(value) {
  return String(value)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function createLogger(logFilePath) {
  fs.mkdirSync(path.dirname(logFilePath), { recursive: true });

  return (entry) => {
    const line = `${JSON.stringify(entry)}\n`;
    fs.appendFile(logFilePath, line, (error) => {
      if (error) {
        console.error('Failed to write auth log:', error.message);
      }
    });
  };
}

function createApp(options = {}) {
  const app = express();
  const jwtSecret = options.jwtSecret || process.env.JWT_SECRET || 'dev_secret_change_me';
  const authLogPath = options.authLogPath || path.join(__dirname, '..', 'logs', 'auth.log');
  const writeAuthLog = createLogger(authLogPath);

  const users = [];
  const loginAttempts = [];
  const failedAttempts = new Map();
  const passwordResetTokens = new Map();
  let nextUserId = 1;

  app.use(express.json());

  const loginRateLimiter = rateLimit({
    windowMs: 60 * 1000,
    max: 30,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many requests. Try again later.' }
  });

  function sanitizeUser(user) {
    return {
      id: user.id,
      username: escapeHtml(user.username),
      role: user.role,
      lastLogin: user.lastLogin
    };
  }

  function buildAttemptKey(username, ip) {
    return `${username}:${ip}`;
  }

  function collectRecentFailures(key) {
    const now = Date.now();
    const history = failedAttempts.get(key) || [];
    const recent = history.filter((timestamp) => now - timestamp < FAILED_WINDOW_MS);
    failedAttempts.set(key, recent);
    return recent;
  }

  function recordFailedAttempt(key) {
    const recent = collectRecentFailures(key);
    recent.push(Date.now());
    failedAttempts.set(key, recent);
  }

  function clearFailedAttempts(key) {
    failedAttempts.delete(key);
  }

  function authenticate(req, res, next) {
    const authHeader = req.headers.authorization || '';
    const token = authHeader.startsWith('Bearer ') ? authHeader.slice(7) : null;

    if (!token) {
      return res.status(401).json({ error: 'Missing token' });
    }

    try {
      const payload = jwt.verify(token, jwtSecret);
      const user = users.find((item) => item.id === payload.userId);

      if (!user) {
        return res.status(401).json({ error: 'User not found' });
      }

      if (!user.activeSessionId || user.activeSessionId !== payload.sid) {
        return res.status(401).json({ error: 'Session is no longer active' });
      }

      req.user = user;
      req.tokenPayload = payload;
      return next();
    } catch (error) {
      return res.status(401).json({ error: 'Invalid or expired token' });
    }
  }

  function authorize(allowedRoles) {
    return (req, res, next) => {
      if (!allowedRoles.includes(req.user.role)) {
        return res.status(403).json({ error: 'Forbidden' });
      }

      return next();
    };
  }

  function signToken(user) {
    return jwt.sign(
      {
        userId: user.id,
        role: user.role,
        sid: user.activeSessionId
      },
      jwtSecret,
      { expiresIn: JWT_EXPIRES_IN }
    );
  }

  app.post('/register', async (req, res) => {
    const { username, password, role } = req.body || {};

    if (!username || !password) {
      return res.status(400).json({ error: 'Username and password are required' });
    }

    if (String(password).length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long' });
    }

    if (users.some((user) => user.username === username)) {
      return res.status(409).json({ error: 'Username already exists' });
    }

    const normalizedRole = ['user', 'moderator', 'admin'].includes(role) ? role : 'user';
    const passwordHash = await bcrypt.hash(password, 10);

    const user = {
      id: nextUserId,
      username,
      passwordHash,
      role: normalizedRole,
      lastLogin: null,
      activeSessionId: null
    };

    nextUserId += 1;
    users.push(user);

    return res.status(201).json({ user: sanitizeUser(user) });
  });

  app.post('/login', loginRateLimiter, async (req, res) => {
    const { username, password } = req.body || {};
    const ip = req.ip || 'unknown';
    const attemptKey = buildAttemptKey(username || 'unknown', ip);
    const now = new Date();

    const recentFailures = collectRecentFailures(attemptKey);
    if (recentFailures.length >= FAILED_LIMIT) {
      const entry = {
        timestamp: now.toISOString(),
        username: escapeHtml(username || ''),
        ip,
        success: false,
        reason: 'rate_limited'
      };
      loginAttempts.push(entry);
      writeAuthLog(entry);
      return res.status(429).json({ error: 'Too many failed login attempts. Try again in 1 minute.' });
    }

    const user = users.find((item) => item.username === username);

    if (!user) {
      recordFailedAttempt(attemptKey);
      const entry = {
        timestamp: now.toISOString(),
        username: escapeHtml(username || ''),
        ip,
        success: false,
        reason: 'invalid_credentials'
      };
      loginAttempts.push(entry);
      writeAuthLog(entry);
      return res.status(401).json({ error: 'Invalid username or password' });
    }

    const isPasswordValid = await bcrypt.compare(password || '', user.passwordHash);
    if (!isPasswordValid) {
      recordFailedAttempt(attemptKey);
      const entry = {
        timestamp: now.toISOString(),
        username: escapeHtml(username),
        ip,
        success: false,
        reason: 'invalid_credentials'
      };
      loginAttempts.push(entry);
      writeAuthLog(entry);
      return res.status(401).json({ error: 'Invalid username or password' });
    }

    clearFailedAttempts(attemptKey);
    user.lastLogin = now.toISOString();
    user.activeSessionId = crypto.randomUUID();
    const token = signToken(user);

    const entry = {
      timestamp: now.toISOString(),
      username: escapeHtml(username),
      ip,
      success: true,
      reason: 'ok'
    };
    loginAttempts.push(entry);
    writeAuthLog(entry);

    return res.json({ token, expiresIn: JWT_EXPIRES_IN, user: sanitizeUser(user) });
  });

  app.post('/refresh', authenticate, (req, res) => {
    const token = signToken(req.user);
    return res.json({ token, expiresIn: JWT_EXPIRES_IN });
  });

  app.post('/logout', authenticate, (req, res) => {
    req.user.activeSessionId = null;
    return res.json({ message: 'Logged out' });
  });

  app.get('/me', authenticate, (req, res) => {
    return res.json({ user: sanitizeUser(req.user) });
  });

  app.get('/admin', authenticate, authorize(['admin']), (req, res) => {
    return res.json({ message: 'Admin panel' });
  });

  app.get('/moderator', authenticate, authorize(['moderator', 'admin']), (req, res) => {
    return res.json({ message: 'Moderator panel' });
  });

  app.get('/auth/logs', authenticate, authorize(['admin']), (req, res) => {
    return res.json({ attempts: loginAttempts });
  });

  app.post('/password-reset/request', (req, res) => {
    const { username } = req.body || {};
    const user = users.find((item) => item.username === username);

    if (!user) {
      return res.json({ message: 'If the user exists, a reset token has been generated.' });
    }

    const token = crypto.randomBytes(24).toString('hex');
    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const expiresAt = Date.now() + RESET_TOKEN_TTL_MS;

    passwordResetTokens.set(tokenHash, {
      userId: user.id,
      expiresAt,
      used: false
    });

    return res.json({
      message: 'If the user exists, a reset token has been generated.',
      resetToken: token,
      expiresInSeconds: RESET_TOKEN_TTL_MS / 1000
    });
  });

  app.post('/password-reset/confirm', async (req, res) => {
    const { token, newPassword } = req.body || {};

    if (!token || !newPassword) {
      return res.status(400).json({ error: 'Token and newPassword are required' });
    }

    if (String(newPassword).length < 8) {
      return res.status(400).json({ error: 'Password must be at least 8 characters long' });
    }

    const tokenHash = crypto.createHash('sha256').update(token).digest('hex');
    const tokenData = passwordResetTokens.get(tokenHash);

    if (!tokenData || tokenData.used || tokenData.expiresAt < Date.now()) {
      return res.status(400).json({ error: 'Invalid or expired token' });
    }

    const user = users.find((item) => item.id === tokenData.userId);
    if (!user) {
      return res.status(400).json({ error: 'Invalid token' });
    }

    user.passwordHash = await bcrypt.hash(newPassword, 10);
    user.activeSessionId = null;
    tokenData.used = true;

    return res.json({ message: 'Password updated successfully' });
  });

  app.get('/health', (req, res) => {
    return res.json({ status: 'ok' });
  });

  return {
    app,
    state: {
      users,
      loginAttempts,
      passwordResetTokens,
      failedAttempts
    }
  };
}

module.exports = {
  createApp,
  escapeHtml
};
