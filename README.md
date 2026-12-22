# Task 2 - Login System Backend

Secure authentication and access-control API built with **Node.js, Express, Sequelize ORM, PostgreSQL, bcrypt and RSA-signed JWT (RS256)**.

## Architecture

```text
src/
  config/        validated environment and Sequelize connection
  models/        Sequelize User and RefreshToken models + associations
  views/         safe user JSON presenter (never exposes password hash)
  controllers/   register, login, refresh, logout, logout-all, me
  services/      authentication, credential checks, session rotation, lockout
  routes/        /api/auth and /api/users routes
  middlewares/   validation, JWT authentication, CSRF header, origin, errors
  validators/    Zod schemas for registration and login
  utils/         bcrypt hash util, RS256 JWT util, token/cookie helpers
  app.js         Express app and security middleware
  server.js      startup, key check, database sync, graceful shutdown
scripts/
  generate-keys.js   creates an RSA key pair if one does not exist
docker/
  entrypoint.sh      generates keys inside the container before startup
```

## Run with Docker

```bash
cp .env.example .env
# Edit .env and set a strong DB_PASSWORD
docker compose up --build
```

API: `http://localhost:3001`  
Health: `GET http://localhost:3001/health`

On first start the container entrypoint generates a 2048-bit RSA key pair in the persisted `auth_keys` volume. PostgreSQL is not published to the host.

Stop:

```bash
docker compose down
```

Remove the database and generated keys too:

```bash
docker compose down -v
```

## Run locally without Docker

Requires PostgreSQL and Node.js 20+.

```bash
npm install
cp .env.example .env
# Set DB_HOST/DB_PORT/DB_NAME/DB_USER/DB_PASSWORD for your PostgreSQL
npm run keys
npm start
npm test
```

## Environment variables

| Variable | Purpose |
| --- | --- |
| `DB_HOST`, `DB_PORT`, `DB_NAME`, `DB_USER`, `DB_PASSWORD` | PostgreSQL connection |
| `DB_SSL` | Enable TLS certificate verification for PostgreSQL |
| `BCRYPT_ROUNDS` | bcrypt cost factor (`10..15`, default `12`) |
| `JWT_PRIVATE_KEY_PATH`, `JWT_PUBLIC_KEY_PATH` | RSA key files; defaults are `keys/private.pem` and `keys/public.pem` |
| `JWT_KEY_ID` | `kid` written to and required from JWT headers |
| `JWT_ISSUER`, `JWT_AUDIENCE` | Required `iss` and `aud` claims |
| `ACCESS_TOKEN_TTL_SECONDS` | Access-token lifetime (`60..3600`, default `900`) |
| `REFRESH_TOKEN_TTL_DAYS` | Refresh-session lifetime (`1..30`, default `7`) |
| `COOKIE_SECURE` | Must be `true` when `NODE_ENV=production` |
| `COOKIE_SAME_SITE` | Refresh-cookie SameSite mode; default `strict` |
| `CORS_ORIGINS` | Comma-separated browser-origin allowlist; no `*` in production |
| `MAX_LOGIN_ATTEMPTS`, `LOCK_MINUTES` | Temporary account lockout policy |
| `AUTH_RATE_LIMIT_MAX`, `REFRESH_RATE_LIMIT_MAX`, `RATE_LIMIT_MAX` | Per-IP rate limits |

## Token and session design

- **Access token:** signed JWT/JWS using **RS256 only**. It is short-lived (15 minutes by default) and sent as `Authorization: Bearer <token>`.
- **JWT header:** `alg: "RS256"`, `typ: "JWT"`, `kid: "<JWT_KEY_ID>"`.
- **Refresh token:** random 256-bit opaque value, stored in an `HttpOnly`, `SameSite=Strict`, path-restricted cookie. Only its SHA-256 hash is stored in the database.
- **CSRF token:** random value bound to the refresh session by a SHA-256 hash. Required in the `X-CSRF-Token` header for refresh and logout.
- **Refresh rotation:** every refresh revokes the old session row and issues a new refresh token and CSRF token.
- **Reuse detection:** presenting an already-revoked refresh token revokes the whole token family.
- **Logout-all:** increments `tokenVersion`, invalidating all existing access tokens immediately, and revokes all refresh sessions.
- **Lockout:** five failed passwords temporarily lock the account (configurable).

## API endpoints

| Method | Endpoint | Access | Description |
| --- | --- | --- | --- |
| `POST` | `/api/auth/register` | Public | Create account, return access token, set refresh cookie |
| `POST` | `/api/auth/login` | Public | Verify credentials, return access token, set refresh cookie |
| `POST` | `/api/auth/refresh` | Refresh cookie + CSRF header | Rotate session and return a fresh access token |
| `POST` | `/api/auth/logout` | Refresh cookie + CSRF header | Revoke current refresh session and clear cookie |
| `POST` | `/api/auth/logout-all` | Bearer access token | Revoke every session and invalidate access tokens |
| `GET` | `/api/users/me` | Bearer access token | Protected resource: current user |

## Password policy

- 12-72 UTF-8 bytes. The 72-byte upper bound matches bcrypt's input limit.
- Must contain uppercase, lowercase, number and symbol characters.
- Stored only as a bcrypt hash with cost 12 by default.
- Login always performs a bcrypt comparison, including for unknown emails, to reduce timing differences.
- Invalid credentials return the same generic message.
- Password hashes and login-attempt fields are excluded by Sequelize's default scope; the view layer returns only safe fields.

## Example flow

### Register

```bash
curl -i -c cookies.txt -X POST http://localhost:3001/api/auth/register \
  -H "Content-Type: application/json" \
  -H "Origin: http://localhost:3000" \
  -d '{
    "name": "Sadoune Fadjr",
    "email": "sadoune@example.com",
    "password": "StrongPass!12345"
  }'
```

Save `data.accessToken` and `data.csrfToken` from the JSON response. The response also sets the `refresh_token` cookie.

### Login

```bash
curl -i -c cookies.txt -X POST http://localhost:3001/api/auth/login \
  -H "Content-Type: application/json" \
  -H "Origin: http://localhost:3000" \
  -d '{
    "email": "sadoune@example.com",
    "password": "StrongPass!12345"
  }'
```

### Protected route

```bash
curl http://localhost:3001/api/users/me \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

### Refresh

Use the latest `csrfToken` returned by register/login/refresh. The request has no body.

```bash
curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:3001/api/auth/refresh \
  -H "Origin: http://localhost:3000" \
  -H "X-CSRF-Token: <CSRF_TOKEN>"
```

### Logout

```bash
curl -i -b cookies.txt -c cookies.txt -X POST http://localhost:3001/api/auth/logout \
  -H "Origin: http://localhost:3000" \
  -H "X-CSRF-Token: <LATEST_CSRF_TOKEN>"
```

### Logout every session

```bash
curl -i -b cookies.txt -X POST http://localhost:3001/api/auth/logout-all \
  -H "Authorization: Bearer <ACCESS_TOKEN>"
```

## Security measures

### JWT / JWS

- RSA key pair is validated at startup: RSA type, at least 2048 bits, and public key must match the private key.
- Signing always uses `RS256`; verification passes `algorithms: ['RS256']` explicitly.
- Before verification, the token header must have `alg === 'RS256'`, `typ === 'JWT'` and the expected `kid`.
- `alg: "none"`, HS256 tokens, algorithm-confusion attempts, wrong `kid`, wrong `iss`/`aud`, expired tokens and tampered signatures are rejected.
- Private keys are written with owner-only permissions and are never included in the image or git.

### Password storage

- bcrypt with cost 12 and per-password random salt.
- Constant-cost dummy bcrypt check for unknown users.
- 72-byte password bound avoids silent bcrypt truncation.
- Password field never returned by default model scope or the view layer.

### CSRF

- Refresh and logout require `X-CSRF-Token`; the token hash must match the refresh session row.
- Refresh cookie is `HttpOnly`, `SameSite=Strict`, `Secure` in production, and limited to `/api/auth`.
- State-changing requests with an `Origin` header must come from the CORS allowlist.
- Requests with a body must be `application/json`, blocking simple HTML form CSRF.
- CORS allows only the configured origins, the exact needed headers, and credentials.

### XSS and API hardening

- Helmet security headers and restrictive CSP (`default-src 'none'`).
- JSON-only API; no HTML rendering, no reflected request URLs, and no stack traces in responses.
- Zod `.strict()` validation rejects unknown fields and operator objects.
- Sequelize ORM uses parameterized queries; no raw SQL string concatenation.
- 16 KB body limit; malformed JSON and oversized bodies are rejected.
- Per-IP rate limits on the API, login/register and refresh.
- Generic authentication errors avoid account enumeration.
- Non-root container, read-only filesystem, `cap_drop: ALL`, `no-new-privileges`.
- PostgreSQL and keys are kept in named volumes and PostgreSQL is not published by Compose.

### Production note

Set `NODE_ENV=production`, `COOKIE_SECURE=true`, a real HTTPS-terminating reverse proxy, and an explicit `CORS_ORIGINS` allowlist. Store RSA keys in a secret manager or mounted secret volume rather than an ephemeral development setup.
