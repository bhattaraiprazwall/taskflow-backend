# TaskFlow Backend — Deployment Guide

This guide covers building, configuring, migrating, operating, and recovering the TaskFlow backend in production.

---

## 1. Runtime & Toolchain Requirements

- **Node.js**: `>= 22.0.0` (verified on Node `v24.x`)
- **Package Manager**: `pnpm` (`12.21.0`)
- **Database**: PostgreSQL (with SSL enabled over network connections)

---

## 2. Environment Variables (Names Only)

Never commit `.env` files or store real secrets in source control. Configure these variables in your runtime secret manager:

### Required in Production (`NODE_ENV=production`)

| Variable | Description |
| --- | --- |
| `NODE_ENV` | Must be set to `production` |
| `DATABASE_URL` | PostgreSQL connection string (least-privilege app role, SSL enabled) |
| `ACCESS_TOKEN_SECRET` | High-entropy random secret (`>= 32` characters; placeholder rejected) |
| `APP_BASE_URL` | Public `https://` backend base URL (used for email verification links; `http://` and `localhost` rejected) |
| `PASSWORD_RESET_DEEP_LINK_BASE` | Flutter HTTPS App Link or custom URI scheme (never `http://` or `localhost`) |
| `SMTP_USER` | SMTP authentication username |
| `SMTP_PASS` | SMTP authentication password / App Password |

### Optional / Tunable Variables

| Variable | Default | Description |
| --- | --- | --- |
| `PORT` | `3000` | HTTP listening port |
| `ACCESS_TOKEN_TTL_SECONDS` | `900` | JWT access token lifetime in seconds |
| `REFRESH_TOKEN_TTL_DAYS` | `30` | Refresh token lifetime in days |
| `EMAIL_VERIFICATION_TOKEN_TTL_HOURS` | `24` | Verification token lifetime in hours |
| `EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS` | `300` | Per-account verification resend cooldown in seconds |
| `PASSWORD_RESET_TOKEN_TTL_MINUTES` | `30` | Password reset token lifetime in minutes |
| `SMTP_HOST` | `smtp.gmail.com` | SMTP server hostname |
| `SMTP_PORT` | `465` | SMTP server port |
| `SMTP_SECURE` | `true` | Use implicit TLS (`true` / `false`) |
| `EMAIL_FROM` | `TaskFlow <SMTP_USER>` | Sender display name and address |
| `CORS_ALLOWED_ORIGINS` | *(unset)* | Comma-separated browser origins (omit for mobile-only; wildcard `*` rejected) |
| `TRUST_PROXY` | `false` | Express proxy trust (`false`, hop count e.g. `1`, or trusted subnet; `true` rejected) |

---

## 3. Build, Migration, and Startup Commands

```bash
# 1. Install dependencies strictly from lockfile
pnpm install --frozen-lockfile

# 2. Generate Prisma Client and compile TypeScript to dist/
pnpm build

# 3. Apply committed PostgreSQL migrations (never use `prisma migrate dev` in production)
pnpm prisma:migrate:deploy

# 4. Start the compiled Node.js server
pnpm start
```

---

## 4. Health & Readiness Endpoints

- **Liveness**: `GET /api/v1/health` → `200 { "success": true, "message": "TaskFlow API is running" }`
- **Readiness (Database)**: `GET /api/v1/health/db` → `200 { "success": true, "message": "Database is connected", "database": "connected" }` (returns `503` if PostgreSQL is unreachable)

Configure your process manager or load balancer readiness probe against `GET /api/v1/health/db`.

---

## 5. HTTPS, Reverse Proxy & Security Requirements

- **TLS Termination**: Terminate HTTPS at the reverse proxy or load balancer and forward HTTP to the Node.js process.
- **`TRUST_PROXY`**: Set `TRUST_PROXY` to the exact number of trusted reverse-proxy hops (e.g., `1`) or trusted CIDR/subnet so `req.ip` reflects the real client IP for rate limiting. Never set `true`.
- **CORS**: Leave `CORS_ALLOWED_ORIGINS` unset for mobile-only Flutter traffic (requests without an `Origin` header are permitted; browser origins are rejected). Set explicit `https://` origins only if serving a web client.
- **Rate Limiting**: Built-in IP rate limiters are bounded in-memory per Node.js process (`maxEntries = 10,000`). Deploying 2+ backend replicas requires migrating rate-limit storage to a shared store (e.g., Redis).

---

## 6. Backup & Restore Checklist

- [ ] Enable automated daily PostgreSQL snapshots and WAL Point-In-Time Recovery (PITR) on your database host (or encrypted `pg_dump` backups to off-server storage).
- [ ] Retain backups for 7–30 days according to retention policy.
- [ ] Run periodic restore drills into an isolated staging database and verify row counts + `GET /api/v1/health/db`.
- [ ] Back up environment secrets in an encrypted vault / secret manager (separate from database backups).
- [ ] Use forward-fix Prisma migrations rather than destructive rollbacks in production.

---

## 7. Logging, Monitoring & Recovery Procedure

- **Logging**: Application logs are written to `stdout`/`stderr` without raw tokens, hashes, passwords, or SMTP credentials. Aggregate `stdout`/`stderr` in your hosting platform's log collector and alert on sustained `500` or `503` spikes.
- **Graceful Shutdown**: On `SIGINT` or `SIGTERM`, the server stops accepting new connections, finishes active requests, closes the Nodemailer pool and Prisma client, and enforces a 10-second timeout fallback.
- **Process Recovery**: Configure your process manager or host restart policy to auto-restart on non-zero exit and route traffic only after `GET /api/v1/health/db` returns `200`.
- **Database Outage Recovery**: Restore the latest verified snapshot/PITR target, verify schema status with `pnpm prisma:migrate:deploy`, restart the backend, and confirm `GET /api/v1/health/db` returns `200`.
