import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import argon2 from "argon2";
import { app } from "../src/app.js";
import { prisma } from "../src/lib/prisma.js";
import { setTransporter } from "../src/lib/mailer.js";
import { resetAllRateLimiters } from "../src/middleware/rate-limiter.js";
import { generatePasswordResetToken } from "../src/utils/token.js";
import { createPasswordResetToken } from "../src/modules/auth/auth.repository.js";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

async function runTests(): Promise<void> {
  logLine("=== TaskFlow Milestone 4D Reset Password API Tests ===");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];
  const recordedApiPayloads: string[] = [];
  const capturedLogs: string[] = [];
  const sensitiveValues: string[] = [];

  setTransporter({
    sendMail: async (mailOptions: any) => ({
      messageId: `mock-reset-${Date.now()}`,
      accepted: [mailOptions.to],
      rejected: [],
    }),
  } as any);
  resetAllRateLimiters();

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
  ): Promise<{ status: number; body: any; rawText: string }> {
    const res = await fetch(`${baseUrl}${path}`, init);
    const rawText = await res.text();
    recordedApiPayloads.push(rawText);
    const body = rawText ? JSON.parse(rawText) : null;
    return { status: res.status, body, rawText };
  }

  try {
    // 1. Missing/malformed token and missing/weak password (400 Invalid input)
    logLine("\n[1] Testing input validation for missing/malformed token and weak password...");
    const invalidCases = [
      {},
      { newPassword: "ValidPassword123!" },
      { token: "   ", newPassword: "ValidPassword123!" },
      { token: 12345, newPassword: "ValidPassword123!" },
      { token: "some-token" },
      { token: "some-token", newPassword: "short" },
      { token: "some-token", newPassword: "a".repeat(129) },
    ];

    for (const payload of invalidCases) {
      const res = await apiJson("/api/v1/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      assert.equal(res.status, 400);
      assert.equal(res.body.success, false);
      assert.equal(res.body.message, "Invalid input");
    }
    logLine("  ✓ Missing/malformed tokens and missing/weak passwords rejected with 400.");

    // 2. Invalid/unknown token returns 400
    logLine("\n[2] Testing unknown reset token returns 400...");
    const unknownRes = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token: "f".repeat(64),
        newPassword: "NewStrongPassword123!",
      }),
    });
    assert.equal(unknownRes.status, 400);
    assert.equal(unknownRes.body.success, false);
    assert.equal(unknownRes.body.message, "Invalid or expired password reset token");
    logLine("  ✓ Unknown token rejected with 400.");

    // Create a real user via /register + create 2 active refresh sessions via /login
    const ts = Date.now();
    const userEmail = `reset-pwd-${ts}@example.com`;
    const oldPassword = "OldStrongPassword123!";
    const newPassword = "NewStrongPassword456!";
    sensitiveValues.push(oldPassword, newPassword);

    const regRes = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Reset Password User",
        email: userEmail,
        password: oldPassword,
      }),
    });
    assert.equal(regRes.status, 201);
    const userId: string = regRes.body.data.user.id;
    assert.match(userId, /^[0-9a-f-]{36}$/i);
    createdUserIds.push(userId);

    const login1 = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userEmail, password: oldPassword }),
    });
    const login2 = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userEmail, password: oldPassword }),
    });
    assert.equal(login1.status, 200);
    assert.equal(login2.status, 200);
    const refreshToken1: string = login1.body.data.refreshToken;
    const refreshToken2: string = login2.body.data.refreshToken;

    // 3. Expired token rejected
    logLine("\n[3] Testing expired password reset token returns 400...");
    const expiredToken = generatePasswordResetToken();
    sensitiveValues.push(expiredToken.rawToken, expiredToken.tokenHash);
    await createPasswordResetToken({
      tokenHash: expiredToken.tokenHash,
      expiresAt: new Date(Date.now() - 60 * 1000),
      userId,
    });

    const expiredRes = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token: expiredToken.rawToken,
        newPassword,
      }),
    });
    assert.equal(expiredRes.status, 400);
    assert.equal(expiredRes.body.message, "Invalid or expired password reset token");
    logLine("  ✓ Expired token rejected with 400.");

    // 4. Failed transaction rolls back token consumption, password update, and session revocation
    logLine("\n[4] Testing failed transaction rolls back all changes cleanly...");
    const rollbackToken = generatePasswordResetToken();
    sensitiveValues.push(rollbackToken.rawToken, rollbackToken.tokenHash);
    const rollbackRecord = await createPasswordResetToken({
      tokenHash: rollbackToken.tokenHash,
      expiresAt: new Date(Date.now() + 30 * 60 * 1000),
      userId,
    });

    const userBeforeRollback = await prisma.user.findUnique({ where: { id: userId } });
    assert.ok(userBeforeRollback);
    sensitiveValues.push(userBeforeRollback.passwordHash);

    try {
      await prisma.$executeRawUnsafe(`
        CREATE OR REPLACE FUNCTION test_abort_refresh_revoke()
        RETURNS trigger AS $$
        BEGIN
          IF NEW."userId" = '${userId}'::uuid THEN
            RAISE EXCEPTION 'Simulated postgres trigger failure on refresh session revoke';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
      `);
      await prisma.$executeRawUnsafe(`
        CREATE TRIGGER trg_test_abort_refresh_revoke
        BEFORE UPDATE ON "RefreshSession"
        FOR EACH ROW
        EXECUTE FUNCTION test_abort_refresh_revoke();
      `);

      const rollbackRes = await apiJson("/api/v1/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          token: rollbackToken.rawToken,
          newPassword,
        }),
      });

      assert.equal(rollbackRes.status, 500);
      assert.equal(rollbackRes.body.success, false);
      assert.equal(rollbackRes.body.message, "Internal server error");
      assert.equal(rollbackRes.rawText.includes("Simulated postgres trigger failure"), false);
      assert.equal(rollbackRes.rawText.includes("RefreshSession"), false);

      // Verify token remained unused, passwordHash unchanged, and sessions remain active
      const tokenAfterRollback = await prisma.passwordResetToken.findUnique({
        where: { id: rollbackRecord.id },
      });
      assert.equal(tokenAfterRollback?.usedAt, null, "Token consumption must roll back");

      const userAfterRollback = await prisma.user.findUnique({ where: { id: userId } });
      assert.equal(
        userAfterRollback?.passwordHash,
        userBeforeRollback.passwordHash,
        "Password hash update must roll back"
      );

      const activeSessionsAfterRollback = await prisma.refreshSession.findMany({
        where: { userId, revokedAt: null },
      });
      assert.equal(activeSessionsAfterRollback.length, 2, "Refresh sessions must stay unrevoked");
      logLine("  ✓ Failed transaction rolled back token, password hash, and refresh sessions.");
    } finally {
      await prisma
        .$executeRawUnsafe(
          `DROP TRIGGER IF EXISTS trg_test_abort_refresh_revoke ON "RefreshSession";`
        )
        .catch(() => {});
      await prisma
        .$executeRawUnsafe(`DROP FUNCTION IF EXISTS test_abort_refresh_revoke();`)
        .catch(() => {});
    }

    // 5. Concurrent reset requests using the same token: exactly one succeeds (200) and one fails (400)
    logLine("\n[5] Testing concurrent reset requests with the same token...");
    resetAllRateLimiters();
    const [concA, concB] = await Promise.all([
      apiJson("/api/v1/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rollbackToken.rawToken, newPassword }),
      }),
      apiJson("/api/v1/auth/reset-password", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: rollbackToken.rawToken, newPassword }),
      }),
    ]);

    const concStatuses = [concA.status, concB.status].sort();
    assert.deepEqual(concStatuses, [200, 400], "Exactly one concurrent reset must succeed");
    const winnerBody = concA.status === 200 ? concA.body : concB.body;
    assert.deepEqual(winnerBody, {
      success: true,
      message: "Password has been reset successfully",
    });

    // Verify token marked used, passwordHash updated (Argon2id), and all refresh sessions revoked
    const consumedToken = await prisma.passwordResetToken.findUnique({
      where: { id: rollbackRecord.id },
    });
    assert.ok(consumedToken?.usedAt !== null, "Reset token must be marked used");

    const updatedUser = await prisma.user.findUnique({ where: { id: userId } });
    assert.ok(updatedUser);
    sensitiveValues.push(updatedUser.passwordHash);
    assert.notEqual(updatedUser.passwordHash, newPassword);
    assert.ok(updatedUser.passwordHash.startsWith("$argon2id$"));
    assert.equal(await argon2.verify(updatedUser.passwordHash, newPassword), true);
    assert.equal(await argon2.verify(updatedUser.passwordHash, oldPassword), false);

    const remainingActiveSessions = await prisma.refreshSession.findMany({
      where: { userId, revokedAt: null },
    });
    assert.equal(remainingActiveSessions.length, 0, "All active refresh sessions must be revoked");

    // Both old refresh tokens must now fail with 401
    for (const rt of [refreshToken1, refreshToken2]) {
      const refRes = await apiJson("/api/v1/auth/refresh", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refreshToken: rt }),
      });
      assert.equal(refRes.status, 401);
    }
    logLine("  ✓ Concurrency safe, Argon2id hash verified, token marked used, all refresh sessions revoked.");

    // 6. Replay of already-used token rejected with 400
    logLine("\n[6] Testing replay of already-used reset token returns 400...");
    const replayRes = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        token: rollbackToken.rawToken,
        newPassword: "AnotherPassword789!",
      }),
    });
    assert.equal(replayRes.status, 400);
    assert.equal(replayRes.body.message, "Invalid or expired password reset token");
    logLine("  ✓ Already-used token replay rejected with 400.");

    // 7. Old password rejected & new password works through /login and /me
    logLine("\n[7] Testing old password fails and new password succeeds via /login and /me...");
    const oldLoginRes = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userEmail, password: oldPassword }),
    });
    assert.equal(oldLoginRes.status, 401);

    const newLoginRes = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userEmail, password: newPassword }),
    });
    assert.equal(newLoginRes.status, 200);
    assert.ok(newLoginRes.body.data.accessToken);

    const meRes = await apiJson("/api/v1/auth/me", {
      headers: { Authorization: `Bearer ${newLoginRes.body.data.accessToken}` },
    });
    assert.equal(meRes.status, 200);
    assert.equal(meRes.body.data.user.email, userEmail);
    logLine("  ✓ Old password rejected (401); new password authenticated via /login and /me.");

    // 8. Sensitive-data audit across all API payloads & captured logs
    logLine("\n[8] Auditing API responses & captured logs for sensitive-data leaks...");
    const combinedApi = recordedApiPayloads.join("\n");
    const combinedLogs = capturedLogs.join("\n");
    for (const secret of sensitiveValues) {
      assert.equal(
        combinedApi.includes(secret),
        false,
        "SECURITY FAILURE: Sensitive value exposed in API response!"
      );
      assert.equal(
        combinedLogs.includes(secret),
        false,
        "SECURITY FAILURE: Sensitive value exposed in application logs!"
      );
    }
    logLine("  ✓ Zero raw tokens, token hashes, passwords, or password hashes leaked.");

    logLine("\n============================================================");
    logLine("ALL TESTS PASSED SUCCESSFULLY! Milestone 4D Verified.");
    logLine("============================================================");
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

runTests().catch((err) => {
  process.stderr.write(`Test execution failed: ${String(err)}\n`);
  process.exit(1);
});
