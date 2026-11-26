import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import jwt from "jsonwebtoken";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

async function runSecurityAudit(): Promise<void> {
  logLine("=== TaskFlow Milestone 4E Authentication Security Audit Suite ===");

  process.env.PASSWORD_RESET_DEEP_LINK_BASE ??= "https://app.example.com/reset-password";

  const { app, createApp } = await import("../src/app.js");
  const { env, envSchema } = await import("../src/config/env.js");
  const { prisma } = await import("../src/lib/prisma.js");
  const { setTransporter } = await import("../src/lib/mailer.js");
  const { hashToken } = await import("../src/utils/token.js");
  const { resetAllRateLimiters, createRateLimiter } = await import(
    "../src/middleware/rate-limiter.js"
  );
  const { errorHandler } = await import("../src/middleware/error-handler.js");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];
  const recordedPayloads: string[] = [];
  const capturedLogs: string[] = [];
  const sensitiveValues: string[] = [];

  if (env.SMTP_PASS) sensitiveValues.push(env.SMTP_PASS);
  sensitiveValues.push(env.ACCESS_TOKEN_SECRET);

  setTransporter({
    sendMail: async (mailOptions: any) => ({
      messageId: `mock-audit-${Date.now()}`,
      accepted: [mailOptions.to],
      rejected: [],
    }),
  } as any);

  const origLog = console.log;
  const origError = console.error;
  const origWarn = console.warn;
  const captureLog = (...args: unknown[]) => {
    capturedLogs.push(
      args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" ")
    );
  };
  console.log = captureLog;
  console.error = captureLog;
  console.warn = captureLog;

  async function apiJson(
    path: string,
    init?: RequestInit
  ): Promise<{ status: number; body: any; rawText: string; headers: Headers }> {
    const res = await fetch(`${baseUrl}${path}`, init);
    const rawText = await res.text();
    recordedPayloads.push(rawText);
    const body = rawText ? JSON.parse(rawText) : null;
    return { status: res.status, body, rawText, headers: res.headers };
  }

  try {
    // -------------------------------------------------------------------------
    // 4E.1 — Registration and Login Security
    // -------------------------------------------------------------------------
    logLine("\n[4E.1] Testing registration/login SQLi, bounds, concurrency, and response parity...");
    resetAllRateLimiters();
    const ts = Date.now();
    const userAEmail = `audit-a-${ts}@example.com`;
    const userAPassword = "AuditStrongPassword!123";
    sensitiveValues.push(userAPassword);

    // Oversized password (> 128 chars) rejected with 400
    const oversizedReg = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Oversized Pass",
        email: `oversized-${ts}@example.com`,
        password: "A".repeat(129),
      }),
    });
    assert.equal(oversizedReg.status, 400);

    // SQL injection payloads safely rejected or parameterized
    const sqliEmail = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: "' OR '1'='1",
        password: "SomePassword123!",
      }),
    });
    assert.equal(sqliEmail.status, 400);

    const sqliPassLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: `nonexistent-${ts}@example.com`,
        password: "' OR 1=1; DROP TABLE \"User\"; --",
      }),
    });
    assert.equal(sqliPassLogin.status, 401);
    assert.equal(sqliPassLogin.body.message, "Invalid email or password");

    // Register User A & verify no passwordHash returned
    const regA = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Audit User A",
        email: userAEmail,
        password: userAPassword,
      }),
    });
    assert.equal(regA.status, 201);
    const userAId: string = regA.body.data.user.id;
    createdUserIds.push(userAId);
    assert.equal("passwordHash" in regA.body.data.user, false);

    const dbUserA = await prisma.user.findUnique({ where: { id: userAId } });
    assert.ok(dbUserA);
    sensitiveValues.push(dbUserA.passwordHash);

    // Incorrect password matches unknown-email 401 response exactly
    const wrongPassLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: userAEmail,
        password: "WrongPassword123!",
      }),
    });
    assert.equal(wrongPassLogin.status, 401);
    assert.equal(wrongPassLogin.body.message, sqliPassLogin.body.message);

    // 128-char password boundary + non-truncation + Unicode consistency
    const exact128Pass = "K".repeat(128);
    const exact128Email = `max128-${ts}@example.com`;
    sensitiveValues.push(exact128Pass);
    const reg128 = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Max128 User",
        email: exact128Email,
        password: exact128Pass,
      }),
    });
    assert.equal(reg128.status, 201);
    createdUserIds.push(reg128.body.data.user.id);

    const login128 = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: exact128Email, password: exact128Pass }),
    });
    assert.equal(login128.status, 200);

    // 129-char password must be rejected (400), never silently truncated to 128 chars
    const login129 = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: exact128Email, password: `${exact128Pass}Z` }),
    });
    assert.equal(login129.status, 400);

    const reset129 = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: "a".repeat(64), newPassword: `${exact128Pass}Z` }),
    });
    assert.equal(reset129.status, 400);

    // Unicode password consistency between register and login
    const unicodePass = "Pässwörd🔐1234!";
    const unicodeEmail = `unicode-${ts}@example.com`;
    sensitiveValues.push(unicodePass);
    const regUnicode = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Unicode User",
        email: unicodeEmail,
        password: unicodePass,
      }),
    });
    assert.equal(regUnicode.status, 201);
    createdUserIds.push(regUnicode.body.data.user.id);

    const loginUnicode = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: unicodeEmail, password: unicodePass }),
    });
    assert.equal(loginUnicode.status, 200);

    // Dummy Argon2id timing guard: unknown-user login performs real Argon2id verification work
    const unknownStart = performance.now();
    const dummyTimingLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: `timing-unknown-${ts}@example.com`,
        password: "TimingCheckPassword123!",
      }),
    });
    const unknownElapsedMs = performance.now() - unknownStart;
    assert.equal(dummyTimingLogin.status, 401);
    assert.ok(
      unknownElapsedMs >= 5,
      `Expected dummy Argon2id work on unknown user, got ${unknownElapsedMs.toFixed(2)}ms`
    );
    logLine("  ✓ 4E.1 passed: SQLi blocked, 128-char/Unicode/non-truncation & dummy Argon2id work verified.");

    // -------------------------------------------------------------------------
    // 4E.2 — JWT and Authentication Middleware Security
    // -------------------------------------------------------------------------
    logLine("\n[4E.2] Testing JWT forgery, alg:none, claims, and non-UUID sub handling...");
    const noAuth = await apiJson("/api/v1/auth/me");
    assert.equal(noAuth.status, 401);

    const malformedAuth = await apiJson("/api/v1/auth/me", {
      headers: { Authorization: "Token abc" },
    });
    assert.equal(malformedAuth.status, 401);

    const badSigToken = jwt.sign({ type: "access" }, "wrong-secret-key-wrong-secret-key", {
      subject: userAId,
      issuer: "taskflow-api",
      audience: "taskflow-app",
      expiresIn: 60,
      algorithm: "HS256",
    });
    const expiredJwt = jwt.sign({ type: "access" }, env.ACCESS_TOKEN_SECRET, {
      subject: userAId,
      issuer: "taskflow-api",
      audience: "taskflow-app",
      expiresIn: -10,
      algorithm: "HS256",
    });
    const wrongIssuerJwt = jwt.sign({ type: "access" }, env.ACCESS_TOKEN_SECRET, {
      subject: userAId,
      issuer: "evil-issuer",
      audience: "taskflow-app",
      expiresIn: 60,
      algorithm: "HS256",
    });
    const wrongAudienceJwt = jwt.sign({ type: "access" }, env.ACCESS_TOKEN_SECRET, {
      subject: userAId,
      issuer: "taskflow-api",
      audience: "wrong-app",
      expiresIn: 60,
      algorithm: "HS256",
    });
    const wrongTypeJwt = jwt.sign({ type: "refresh" }, env.ACCESS_TOKEN_SECRET, {
      subject: userAId,
      issuer: "taskflow-api",
      audience: "taskflow-app",
      expiresIn: 60,
      algorithm: "HS256",
    });
    const missingSubJwt = jwt.sign({ type: "access" }, env.ACCESS_TOKEN_SECRET, {
      issuer: "taskflow-api",
      audience: "taskflow-app",
      expiresIn: 60,
      algorithm: "HS256",
    });
    const nonUuidSubJwt = jwt.sign({ type: "access" }, env.ACCESS_TOKEN_SECRET, {
      subject: "not-a-valid-uuid",
      issuer: "taskflow-api",
      audience: "taskflow-app",
      expiresIn: 60,
      algorithm: "HS256",
    });
    const algNoneHeader = Buffer.from(JSON.stringify({ alg: "none", typ: "JWT" })).toString("base64url");
    const algNonePayload = Buffer.from(
      JSON.stringify({
        sub: userAId,
        type: "access",
        iss: "taskflow-api",
        aud: "taskflow-app",
        exp: Math.floor(Date.now() / 1000) + 60,
      })
    ).toString("base64url");
    const algNoneJwt = `${algNoneHeader}.${algNonePayload}.`;

    const invalidTokens = [
      badSigToken,
      expiredJwt,
      wrongIssuerJwt,
      wrongAudienceJwt,
      wrongTypeJwt,
      missingSubJwt,
      nonUuidSubJwt,
      algNoneJwt,
    ];

    for (const tok of invalidTokens) {
      const meRes = await apiJson("/api/v1/auth/me", {
        headers: { Authorization: `Bearer ${tok}` },
      });
      assert.equal(meRes.status, 401, "Invalid JWT must return 401, never 500 or 200");

      const tasksRes = await apiJson("/api/v1/tasks", {
        headers: { Authorization: `Bearer ${tok}` },
      });
      assert.equal(tasksRes.status, 401);
    }

    // Tampered payload check
    const validLoginA = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail, password: userAPassword }),
    });
    assert.equal(validLoginA.status, 200);
    const accessTokenA: string = validLoginA.body.data.accessToken;
    const refreshTokenA: string = validLoginA.body.data.refreshToken;
    const parts = accessTokenA.split(".");
    const tamperedPayload = Buffer.from(
      JSON.stringify({ sub: "00000000-0000-4000-8000-000000000000", type: "access" })
    ).toString("base64url");
    const tamperedRes = await apiJson("/api/v1/auth/me", {
      headers: { Authorization: `Bearer ${parts[0]}.${tamperedPayload}.${parts[2]}` },
    });
    assert.equal(tamperedRes.status, 401);
    logLine("  ✓ 4E.2 passed: all forged, expired, tampered, alg:none, and non-UUID sub JWTs rejected with 401.");

    // -------------------------------------------------------------------------
    // 4E.3 — Refresh Token Rotation & Replay Security
    // -------------------------------------------------------------------------
    logLine("\n[4E.3] Testing refresh token hash storage, concurrent rotation, and replay...");
    const dbRefreshRow = await prisma.refreshSession.findUnique({
      where: { tokenHash: hashToken(refreshTokenA) },
    });
    assert.ok(dbRefreshRow, "Refresh token must be stored as SHA-256 hash");
    assert.notEqual(dbRefreshRow.tokenHash, refreshTokenA);
    sensitiveValues.push(dbRefreshRow.tokenHash);

    // Concurrent refresh with same token: exactly 1 succeeds (200) and 1 fails (401)
    const [ref1, ref2] = await Promise.all([
      apiJson("/api/v1/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: refreshTokenA }),
      }),
      apiJson("/api/v1/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: refreshTokenA }),
      }),
    ]);
    assert.deepEqual([ref1.status, ref2.status].sort(), [200, 401]);
    const rotatedRefresh = ref1.status === 200 ? ref1.body.data.refreshToken : ref2.body.data.refreshToken;

    // Replay of old refresh token fails (401)
    const oldReplay = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA }),
    });
    assert.equal(oldReplay.status, 401);

    // Expired refresh token fails (401)
    const expiredRefreshRaw = "e".repeat(64);
    await prisma.refreshSession.create({
      data: {
        tokenHash: hashToken(expiredRefreshRaw),
        expiresAt: new Date(Date.now() - 60_000),
        userId: userAId,
      },
    });
    const expiredRefreshRes = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: expiredRefreshRaw }),
    });
    assert.equal(expiredRefreshRes.status, 401);

    // Logout revokes refresh token
    const logoutRes = await apiJson("/api/v1/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotatedRefresh }),
    });
    assert.equal(logoutRes.status, 200);
    const postLogoutRefresh = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotatedRefresh }),
    });
    assert.equal(postLogoutRefresh.status, 401);
    logLine("  ✓ 4E.3 passed: hash storage, concurrent rotation, replay, expiry, and logout revocation verified.");

    // -------------------------------------------------------------------------
    // 4E.6 — Rate Limiting Across Auth Endpoints & Concurrent Burst
    // -------------------------------------------------------------------------
    logLine("\n[4E.6] Testing rate limiting on /login, /register, /reset-password + concurrency...");
    resetAllRateLimiters();
    const burstLimiter = createRateLimiter({
      windowMs: 60_000,
      max: 3,
      maxEntries: 5,
      cleanupIntervalMs: 0,
    });
    let allowedCount = 0;
    let blockedCount = 0;
    await Promise.all(
      Array.from({ length: 6 }, async () => {
        await new Promise<void>((resolve) => {
          const req: any = { ip: "198.51.100.77", socket: { remoteAddress: "198.51.100.77" } };
          const res: any = {
            status(code: number) {
              if (code === 429) blockedCount++;
              return this;
            },
            json() {
              resolve();
              return this;
            },
          };
          burstLimiter(req, res, () => {
            allowedCount++;
            resolve();
          });
        });
      })
    );
    assert.equal(allowedCount, 3);
    assert.equal(blockedCount, 3);

    // Verify /login rate limiter enforces 429 despite spoofed X-Forwarded-For
    let login429 = false;
    for (let i = 0; i < 15; i++) {
      const r = await apiJson("/api/v1/auth/login", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": `203.0.113.${i + 1}`,
        },
        body: JSON.stringify({ email: `rl-${i}@example.com`, password: "Password123!" }),
      });
      if (r.status === 429) {
        login429 = true;
        break;
      }
    }
    assert.equal(login429, true, "POST /login must enforce rate limiting");

    // Verify /register and /reset-password remain independent when /login is rate-limited
    const independentReg = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "invalid-email" }),
    });
    assert.equal(independentReg.status, 400, "Register limiter must remain independent from login limiter");

    const independentReset = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: " ", newPassword: "ValidPassword123!" }),
    });
    assert.equal(independentReset.status, 400, "Reset limiter must remain independent from login limiter");

    // Verify /reset-password rate limiter enforces 429
    resetAllRateLimiters();
    let reset429 = false;
    for (let i = 0; i < 15; i++) {
      const r = await apiJson("/api/v1/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: "a".repeat(64), newPassword: "NewStrongPassword123!" }),
      });
      if (r.status === 429) {
        reset429 = true;
        break;
      }
    }
    assert.equal(reset429, true, "POST /reset-password must enforce rate limiting");
    logLine("  ✓ 4E.6 passed: /login, /reset-password, spoofing immunity, and concurrent burst limits verified.");

    // -------------------------------------------------------------------------
    // 4E.7 — Headers, 10kb Limit, 404 Query Non-Reflection, Prod Error Masking & Task IDOR
    // -------------------------------------------------------------------------
    logLine("\n[4E.7] Testing security headers, body size limit, 404 safety, prod error masking, and Task IDOR...");
    resetAllRateLimiters();

    // Register User B
    const userBEmail = `audit-b-${ts}@example.com`;
    const regB = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Audit User B",
        email: userBEmail,
        password: userAPassword,
      }),
    });
    assert.equal(regB.status, 201);
    const userBId: string = regB.body.data.user.id;
    createdUserIds.push(userBId);

    const loginB = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userBEmail, password: userAPassword }),
    });
    assert.equal(loginB.status, 200);
    const accessTokenB: string = loginB.body.data.accessToken;

    // User A creates a task (attempting to inject userId: userBId in body must be ignored)
    const createTaskA = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessTokenA}`,
      },
      body: JSON.stringify({
        title: "User A Private Task",
        userId: userBId, // spoofed userId attempt
      }),
    });
    assert.equal(createTaskA.status, 201);
    const taskAId: string = createTaskA.body.data.task.id;

    // Helmet security headers present
    assert.ok(createTaskA.headers.get("x-content-type-options"), "Helmet X-Content-Type-Options expected");

    // CORS verification: empty/missing CORS_ALLOWED_ORIGINS must NOT emit wildcard `*`
    const emptyCorsApp = createApp("");
    const emptyCorsServer = http.createServer(emptyCorsApp);
    await new Promise<void>((resolve) => emptyCorsServer.listen(0, resolve));
    const emptyCorsPort = (emptyCorsServer.address() as AddressInfo).port;
    try {
      const browserOriginRes = await fetch(`http://127.0.0.1:${emptyCorsPort}/api/v1/health`, {
        headers: { Origin: "https://evil.example.com" },
      });
      assert.equal(browserOriginRes.headers.get("access-control-allow-origin"), null);

      const mobileNoOriginRes = await fetch(`http://127.0.0.1:${emptyCorsPort}/api/v1/health`);
      assert.equal(mobileNoOriginRes.status, 200);
    } finally {
      await new Promise<void>((resolve) => emptyCorsServer.close(() => resolve()));
    }

    // CORS verification: configured origins match allowed and reject disallowed
    const configuredCorsApp = createApp("https://app.example.com, https://admin.example.com");
    const configuredCorsServer = http.createServer(configuredCorsApp);
    await new Promise<void>((resolve) => configuredCorsServer.listen(0, resolve));
    const configuredCorsPort = (configuredCorsServer.address() as AddressInfo).port;
    try {
      const allowedOriginRes = await fetch(`http://127.0.0.1:${configuredCorsPort}/api/v1/health`, {
        headers: { Origin: "https://app.example.com" },
      });
      assert.equal(
        allowedOriginRes.headers.get("access-control-allow-origin"),
        "https://app.example.com"
      );

      const disallowedOriginRes = await fetch(
        `http://127.0.0.1:${configuredCorsPort}/api/v1/health`,
        { headers: { Origin: "https://evil.example.com" } }
      );
      assert.equal(disallowedOriginRes.headers.get("access-control-allow-origin"), null);

      const nonBrowserRes = await fetch(`http://127.0.0.1:${configuredCorsPort}/api/v1/health`);
      assert.equal(nonBrowserRes.status, 200);
    } finally {
      await new Promise<void>((resolve) => configuredCorsServer.close(() => resolve()));
    }

    // User B cannot GET, PATCH, or DELETE User A's task (IDOR protection)
    const idorGet = await apiJson(`/api/v1/tasks/${taskAId}`, {
      headers: { Authorization: `Bearer ${accessTokenB}` },
    });
    assert.equal(idorGet.status, 404);

    const idorPatch = await apiJson(`/api/v1/tasks/${taskAId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${accessTokenB}`,
      },
      body: JSON.stringify({ title: "Hijacked" }),
    });
    assert.equal(idorPatch.status, 404);

    const idorDelete = await apiJson(`/api/v1/tasks/${taskAId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${accessTokenB}` },
    });
    assert.equal(idorDelete.status, 404);

    // 404 must not reflect query parameters
    const notFoundRes = await apiJson("/api/v1/nonexistent-route?token=supersecret123");
    assert.equal(notFoundRes.status, 404);
    assert.equal(notFoundRes.rawText.includes("supersecret123"), false);

    // >10kb body limit rejected (413)
    const hugeBodyRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "a@b.com", password: "x".repeat(15_000) }),
    });
    assert.equal(hugeBodyRes.status, 413);

    // errorHandler suppresses stack and raw 500 message in production mode
    const prevNodeEnv = env.NODE_ENV;
    (env as any).NODE_ENV = "production";
    try {
      let capturedStatus = 0;
      let capturedJson: any = null;
      errorHandler(
        new Error("SENSITIVE_DB_CONNECTION_STRING_LEAK"),
        {} as any,
        {
          statusCode: 200,
          status(code: number) {
            capturedStatus = code;
            return this;
          },
          json(payload: any) {
            capturedJson = payload;
            return this;
          },
        } as any,
        (() => {}) as any
      );
      assert.equal(capturedStatus, 500);
      assert.equal(capturedJson.message, "Internal server error");
      assert.equal("stack" in capturedJson, false);
    } finally {
      (env as any).NODE_ENV = prevNodeEnv;
    }

    // Secret leak check across all recorded API payloads and logs
    const allApi = recordedPayloads.join("\n");
    const allLogs = capturedLogs.join("\n");
    for (const secret of sensitiveValues) {
      assert.equal(allApi.includes(secret), false, "Secret leaked in API response!");
      assert.equal(allLogs.includes(secret), false, "Secret leaked in console logs!");
    }

    // Production envSchema & TRUST_PROXY validation checks
    const validProdEnv = {
      NODE_ENV: "production",
      DATABASE_URL: "postgresql://user:pass@db.example.com:5432/taskflow?sslmode=require",
      ACCESS_TOKEN_SECRET: "x".repeat(48),
      APP_BASE_URL: "https://api.example.com",
      PASSWORD_RESET_DEEP_LINK_BASE: "https://app.example.com/reset-password",
      SMTP_USER: "noreply@example.com",
      SMTP_PASS: "app-secret-value",
      TRUST_PROXY: "1",
    };
    const prodParsed = envSchema.safeParse(validProdEnv);
    assert.equal(prodParsed.success, true);
    if (prodParsed.success) {
      assert.equal(prodParsed.data.TRUST_PROXY, 1);
    }

    assert.equal(
      envSchema.safeParse({ ...validProdEnv, TRUST_PROXY: "true" }).success,
      false,
      "TRUST_PROXY='true' must be rejected"
    );
    assert.equal(
      envSchema.safeParse({ ...validProdEnv, APP_BASE_URL: "http://localhost:3000" }).success,
      false,
      "localhost APP_BASE_URL must be rejected in production"
    );
    assert.equal(
      envSchema.safeParse({
        ...validProdEnv,
        ACCESS_TOKEN_SECRET: "replace_with_a_secure_random_secret_at_least_32_chars",
      }).success,
      false,
      "Placeholder ACCESS_TOKEN_SECRET must be rejected in production"
    );
    assert.equal(
      envSchema.safeParse({ ...validProdEnv, PASSWORD_RESET_DEEP_LINK_BASE: undefined }).success,
      false,
      "Missing PASSWORD_RESET_DEEP_LINK_BASE must be rejected in production"
    );
    assert.equal(
      envSchema.safeParse({ ...validProdEnv, APP_BASE_URL: "http://api.example.com" }).success,
      false,
      "http:// APP_BASE_URL must be rejected in production"
    );
    assert.equal(
      envSchema.safeParse({
        ...validProdEnv,
        PASSWORD_RESET_DEEP_LINK_BASE: "http://app.example.com/reset-password",
      }).success,
      false,
      "http:// PASSWORD_RESET_DEEP_LINK_BASE must be rejected in production"
    );
    assert.equal(
      envSchema.safeParse({
        ...validProdEnv,
        PASSWORD_RESET_DEEP_LINK_BASE: "app-scheme://reset-password",
      }).success,
      true,
      "Custom URI scheme PASSWORD_RESET_DEEP_LINK_BASE must be allowed in production"
    );
    assert.equal(
      envSchema.safeParse({ ...validProdEnv, CORS_ALLOWED_ORIGINS: "*" }).success,
      false,
      "Wildcard CORS_ALLOWED_ORIGINS must be rejected in production"
    );
    assert.equal(
      envSchema.safeParse({ ...validProdEnv, SMTP_PASS: undefined }).success,
      false,
      "Missing SMTP_PASS must be rejected in production"
    );
    logLine("  ✓ 4E.7 passed: IDOR blocked, 404 safe, 10kb limit enforced, prod 500 masked, prod env hardened, zero leaks.");

    logLine("\n=================================================================");
    logLine("ALL SECURITY AUDIT CHECKS PASSED! Milestone 4E Verified.");
    logLine("=================================================================");
  } finally {
    console.log = origLog;
    console.error = origError;
    console.warn = origWarn;

    setTransporter(null);
    resetAllRateLimiters();
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const id of createdUserIds) {
      await prisma.user.delete({ where: { id } }).catch(() => {});
    }
    await prisma.$disconnect();
  }
}

runSecurityAudit().catch((err) => {
  process.stderr.write(`Security audit failed: ${String(err)}\n`);
  process.exit(1);
});
