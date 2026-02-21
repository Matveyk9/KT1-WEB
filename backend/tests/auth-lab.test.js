const request = require('supertest');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');
const { createApp } = require('../src/app');

describe('Auth microservice security', () => {
  const jwtSecret = 'test_secret';
  const authLogPath = path.join(__dirname, 'tmp-auth.log');
  let app;

  beforeEach(() => {
    if (fs.existsSync(authLogPath)) {
      fs.unlinkSync(authLogPath);
    }

    ({ app } = createApp({ jwtSecret, authLogPath }));
  });

  test('rejects login with invalid password', async () => {
    await request(app).post('/register').send({ username: 'user1', password: 'password123' });

    const response = await request(app)
      .post('/login')
      .send({ username: 'user1', password: 'wrong-password' });

    expect(response.status).toBe(401);
  });

  test('blocks after 3 failed attempts per minute', async () => {
    await request(app).post('/register').send({ username: 'user2', password: 'password123' });

    await request(app).post('/login').send({ username: 'user2', password: 'bad1' });
    await request(app).post('/login').send({ username: 'user2', password: 'bad2' });
    await request(app).post('/login').send({ username: 'user2', password: 'bad3' });

    const blocked = await request(app)
      .post('/login')
      .send({ username: 'user2', password: 'password123' });

    expect(blocked.status).toBe(429);
  });

  test('forbids regular user from /admin', async () => {
    await request(app).post('/register').send({ username: 'user3', password: 'password123', role: 'user' });
    const login = await request(app).post('/login').send({ username: 'user3', password: 'password123' });

    const response = await request(app)
      .get('/admin')
      .set('Authorization', `Bearer ${login.body.token}`);

    expect(response.status).toBe(403);
  });

  test('token expires after 15 minutes', async () => {
    await request(app).post('/register').send({ username: 'user4', password: 'password123', role: 'admin' });
    const login = await request(app).post('/login').send({ username: 'user4', password: 'password123' });

    const decoded = jwt.decode(login.body.token);
    expect(decoded.exp - decoded.iat).toBe(15 * 60);
  });

  test('new login invalidates previous session token', async () => {
    await request(app).post('/register').send({ username: 'user5', password: 'password123', role: 'admin' });

    const firstLogin = await request(app).post('/login').send({ username: 'user5', password: 'password123' });
    const secondLogin = await request(app).post('/login').send({ username: 'user5', password: 'password123' });

    const oldTokenUse = await request(app)
      .get('/admin')
      .set('Authorization', `Bearer ${firstLogin.body.token}`);

    const newTokenUse = await request(app)
      .get('/admin')
      .set('Authorization', `Bearer ${secondLogin.body.token}`);

    expect(oldTokenUse.status).toBe(401);
    expect(newTokenUse.status).toBe(200);
  });

  test('escapes user data output', async () => {
    await request(app).post('/register').send({ username: '<img src=x onerror=1>', password: 'password123' });
    const login = await request(app).post('/login').send({ username: '<img src=x onerror=1>', password: 'password123' });

    expect(login.body.user.username).toContain('&lt;img');
    expect(login.body.user.username).not.toContain('<img');
  });

  test('logs login attempts', async () => {
    await request(app).post('/register').send({ username: 'user6', password: 'password123', role: 'admin' });

    await request(app).post('/login').send({ username: 'user6', password: 'wrong' });
    await request(app).post('/login').send({ username: 'user6', password: 'password123' });

    const content = fs.readFileSync(authLogPath, 'utf-8');
    const lines = content.trim().split('\n');

    expect(lines.length).toBeGreaterThanOrEqual(2);
  });

  test('supports one-time password reset token', async () => {
    await request(app).post('/register').send({ username: 'user7', password: 'password123' });

    const requestReset = await request(app)
      .post('/password-reset/request')
      .send({ username: 'user7' });

    const token = requestReset.body.resetToken;
    expect(token).toBeTruthy();

    const confirm = await request(app)
      .post('/password-reset/confirm')
      .send({ token, newPassword: 'newpassword123' });

    expect(confirm.status).toBe(200);

    const reused = await request(app)
      .post('/password-reset/confirm')
      .send({ token, newPassword: 'another123' });

    expect(reused.status).toBe(400);

    const login = await request(app)
      .post('/login')
      .send({ username: 'user7', password: 'newpassword123' });

    expect(login.status).toBe(200);
  });
});
