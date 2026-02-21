# Secure Auth Microservice (Lab 1)

Микросервис реализует безопасную аутентификацию и авторизацию по требованиям лабораторной работы.

## Реализовано

- Регистрация и вход с `bcryptjs` (хеш + соль)
- Ограничение входа: 3 неудачных попытки в минуту
- JWT с временем жизни 15 минут
- Роли: `user`, `moderator`, `admin`
- Проверка прав на защищенных маршрутах
- Запрет параллельных сессий (новый вход инвалидирует старый токен)
- Экранирование пользовательских данных в ответах
- Логирование всех попыток входа в `logs/auth.log`
- Обновление токена (`/refresh`)
- Дополнительно: восстановление пароля одноразовым токеном

## Запуск

```bash
npm install
cp .env.example .env
npm start
```

Сервис стартует на `http://localhost:3000`.

## Тесты

```bash
npm test
```

Покрытые проверки:

- неверный пароль
- блокировка после 3 неудачных попыток
- запрет `/admin` для обычного пользователя
- TTL JWT ровно 15 минут
- запрет параллельных сессий
- экранирование вывода
- логирование попыток входа
- восстановление пароля одноразовым токеном

## API

- `POST /register` - регистрация
- `POST /login` - вход
- `POST /refresh` - обновление JWT
- `POST /logout` - выход
- `GET /me` - профиль
- `GET /moderator` - доступ для moderator/admin
- `GET /admin` - доступ только для admin
- `GET /auth/logs` - логи входа (admin)
- `POST /password-reset/request` - запрос токена сброса
- `POST /password-reset/confirm` - подтверждение сброса

## Публикация в GitHub

```bash
git init
git add .
git commit -m "Lab 1: secure auth microservice"
git branch -M main
git remote add origin https://github.com/<your-username>/<repo-name>.git
git push -u origin main
```

После `git push` ссылка на репозиторий будет:

`https://github.com/<your-username>/<repo-name>`
