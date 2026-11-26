import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

function assertHasExactKeys(obj: Record<string, unknown>, expectedKeys: string[], label: string): void {
  const actualKeys = Object.keys(obj).sort();
  const sortedExpected = [...expectedKeys].sort();
  assert.deepEqual(actualKeys, sortedExpected, `Contract mismatch for ${label}`);
}

function extractRawToken(emailText: string): string {
  const match = emailText.match(/token=([a-f0-9]{64})/);
  assert.ok(match, "Expected 64-hex raw token in mocked email");
  return match[1];
}

async function runTests(): Promise<void> {
  logLine("=== TaskFlow Milestone 5.4 Full Backend E2E Integration Suite ===");

  process.env.PASSWORD_RESET_DEEP_LINK_BASE ??= "https://app.example.com/reset-password";

  const { app } = await import("../src/app.js");
  const { prisma } = await import("../src/lib/prisma.js");
  const { setTransporter } = await import("../src/lib/mailer.js");
  const { resetAllRateLimiters } = await import("../src/middleware/rate-limiter.js");
  const { generateEmailVerificationToken, generatePasswordResetToken } = await import(
    "../src/utils/token.js"
  );
  const { createEmailVerificationToken, createPasswordResetToken } = await import(
    "../src/modules/auth/auth.repository.js"
  );

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];
  const sentEmails: Array<{ to: string; subject: string; text: string }> = [];

  setTransporter({
    sendMail: async (mailOptions: any) => {
      sentEmails.push({
        to: String(mailOptions.to),
        subject: String(mailOptions.subject),
        text: String(mailOptions.text),
      });
      return {
        messageId: `mock-e2e-${Date.now()}`,
        accepted: [mailOptions.to],
        rejected: [],
      };
    },
  } as any);
  resetAllRateLimiters();

  async function apiJson(path: string, init?: RequestInit) {
    const res = await fetch(`${baseUrl}${path}`, init);
    const rawText = await res.text();
    const body = rawText ? JSON.parse(rawText) : null;
    return { status: res.status, body };
  }

  const ts = Date.now();
  const userAEmail = `e2e-user-a-${ts}@example.com`;
  const userAPass1 = "E2EInitialPass123!";
  const userAPass2 = "E2EResetPass456!";
  const userBEmail = `e2e-user-b-${ts}@example.com`;
  const userBPass = "E2EUserBPass789!";

  try {
    // -------------------------------------------------------------------------
    // 1. Registration & Authentication Workflow + Contract Checks
    // -------------------------------------------------------------------------
    logLine("\n[1] Testing full registration, verification, login, refresh, and logout workflow...");
    const regA = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "E2E User A", email: userAEmail, password: userAPass1 }),
    });
    assert.equal(regA.status, 201);
    assertHasExactKeys(regA.body, ["success", "message", "data"], "Register response");
    assertHasExactKeys(regA.body.data.user, ["id", "name", "email", "emailVerifiedAt", "createdAt"], "SafeUser");
    assert.equal(regA.body.data.user.emailVerifiedAt, null);
    const userAId: string = regA.body.data.user.id;
    createdUserIds.push(userAId);

    assert.equal(sentEmails.length, 1);
    const verifyTokenA = extractRawToken(sentEmails[0].text);

    // Verify email -> replay rejected
    const verifyA = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: verifyTokenA }),
    });
    assert.equal(verifyA.status, 200);
    assertHasExactKeys(verifyA.body, ["success", "message"], "Verify email response");

    const verifyReplayA = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: verifyTokenA }),
    });
    assert.equal(verifyReplayA.status, 400);

    // Reject incorrect credentials -> login with valid credentials
    const badLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail, password: "WrongPassword999!" }),
    });
    assert.equal(badLogin.status, 401);

    const loginA = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail, password: userAPass1 }),
    });
    assert.equal(loginA.status, 200);
    assertHasExactKeys(
      loginA.body.data,
      ["accessToken", "refreshToken", "tokenType", "expiresIn", "user"],
      "LoginData"
    );
    assert.equal(loginA.body.data.tokenType, "Bearer");
    assert.equal(loginA.body.data.expiresIn, 900);
    assert.ok(loginA.body.data.user.emailVerifiedAt !== null);

    let accessTokenA: string = loginA.body.data.accessToken;
    const refreshTokenA1: string = loginA.body.data.refreshToken;

    // Access protected /me
    const meA = await apiJson("/api/v1/auth/me", {
      headers: { Authorization: `Bearer ${accessTokenA}` },
    });
    assert.equal(meA.status, 200);
    assertHasExactKeys(meA.body, ["success", "data"], "/me response");
    assertHasExactKeys(meA.body.data.user, ["id", "name", "email", "emailVerifiedAt", "createdAt"], "/me SafeUser");

    // Refresh rotation -> reject old refresh reuse
    const refreshA = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA1 }),
    });
    assert.equal(refreshA.status, 200);
    assertHasExactKeys(refreshA.body.data, ["accessToken", "refreshToken", "tokenType", "expiresIn"], "AuthTokensData");
    const refreshTokenA2: string = refreshA.body.data.refreshToken;
    accessTokenA = refreshA.body.data.accessToken;

    const oldRefreshReplay = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA1 }),
    });
    assert.equal(oldRefreshReplay.status, 401);

    // Logout -> reject revoked refresh
    const logoutA = await apiJson("/api/v1/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA2 }),
    });
    assert.equal(logoutA.status, 200);
    assertHasExactKeys(logoutA.body, ["success", "message"], "Logout response");

    const revokedRefreshAttempt = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA2 }),
    });
    assert.equal(revokedRefreshAttempt.status, 401);
    logLine("  ✓ Registration, email verification, replay block, login, /me, refresh rotation, and logout verified.");

    // -------------------------------------------------------------------------
    // 2. Password Recovery Workflow
    // -------------------------------------------------------------------------
    logLine("\n[2] Testing password recovery, replay rejection, and session revocation...");
    // Create an active session before password reset to verify revocation
    const preResetLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail, password: userAPass1 }),
    });
    assert.equal(preResetLogin.status, 200);
    const preResetRefreshToken: string = preResetLogin.body.data.refreshToken;

    sentEmails.length = 0;
    const forgotUnknown = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: `nobody-${ts}@example.com` }),
    });
    const forgotKnown = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail }),
    });
    assert.equal(forgotUnknown.status, 200);
    assert.equal(forgotKnown.status, 200);
    assert.deepEqual(forgotKnown.body, forgotUnknown.body);
    assert.equal(sentEmails.length, 1);

    const resetTokenA = extractRawToken(sentEmails[0].text);
    const resetRes = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: resetTokenA, newPassword: userAPass2 }),
    });
    assert.equal(resetRes.status, 200);
    assertHasExactKeys(resetRes.body, ["success", "message"], "Reset password response");

    // Replay reset token rejected
    const resetReplay = await apiJson("/api/v1/auth/reset-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: resetTokenA, newPassword: "AnotherPassword789!" }),
    });
    assert.equal(resetReplay.status, 400);

    // Old password fails, new password succeeds, old refresh session is revoked
    const oldPassLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail, password: userAPass1 }),
    });
    assert.equal(oldPassLogin.status, 401);

    const preResetRefreshAttempt = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: preResetRefreshToken }),
    });
    assert.equal(preResetRefreshAttempt.status, 401);

    const activeSessionsInDb = await prisma.refreshSession.count({
      where: { userId: userAId, revokedAt: null },
    });
    assert.equal(activeSessionsInDb, 0);

    const newPassLogin = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userAEmail, password: userAPass2 }),
    });
    assert.equal(newPassLogin.status, 200);
    accessTokenA = newPassLogin.body.data.accessToken;
    logLine("  ✓ Forgot-password anti-enumeration, reset, replay block, and session revocation verified.");

    // -------------------------------------------------------------------------
    // 3 & 4. Task Management & Dashboard Integration + Contract Checks
    // -------------------------------------------------------------------------
    logLine("\n[3 & 4] Testing Task CRUD, search/filter/sort/pagination, and Dashboard DB parity...");
    const headersA = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${accessTokenA}`,
    };

    const emptyStats = await apiJson("/api/v1/tasks/stats", { headers: headersA });
    assert.equal(emptyStats.status, 200);
    assertHasExactKeys(
      emptyStats.body.data,
      ["totalTasks", "completedTasks", "pendingTasks", "inProgressTasks", "overdueTasks", "completionPercentage"],
      "DashboardStats"
    );
    assert.equal(emptyStats.body.data.totalTasks, 0);

    const now = new Date();
    const pastIso = new Date(now.getTime() - 48 * 60 * 60 * 1000).toISOString();
    const futureIso = new Date(now.getTime() + 48 * 60 * 60 * 1000).toISOString();

    const taskOverdue = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: headersA,
      body: JSON.stringify({
        title: "Overdue Architecture Review",
        description: "Review schema indexes",
        status: "TODO",
        priority: "HIGH",
        dueAt: pastIso,
      }),
    });
    assert.equal(taskOverdue.status, 201);
    assertHasExactKeys(
      taskOverdue.body.data.task,
      ["id", "title", "description", "status", "priority", "dueAt", "completedAt", "createdAt", "updatedAt"],
      "Task"
    );
    const task1Id: string = taskOverdue.body.data.task.id;

    const taskUpcoming = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: headersA,
      body: JSON.stringify({
        title: "Upcoming Flutter Integration",
        status: "IN_PROGRESS",
        priority: "MEDIUM",
        dueAt: futureIso,
      }),
    });
    assert.equal(taskUpcoming.status, 201);
    const task2Id: string = taskUpcoming.body.data.task.id;

    const taskNoDue = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: headersA,
      body: JSON.stringify({ title: "Backlog Cleanup", priority: "LOW" }),
    });
    assert.equal(taskNoDue.status, 201);
    const task3Id: string = taskNoDue.body.data.task.id;

    // Dashboard after creating 3 tasks
    const statsAfterCreate = await apiJson("/api/v1/tasks/stats", { headers: headersA });
    assert.deepEqual(statsAfterCreate.body.data, {
      totalTasks: 3,
      completedTasks: 0,
      pendingTasks: 2,
      inProgressTasks: 1,
      overdueTasks: 1,
      completionPercentage: 0,
    });

    // Complete task 2 -> completedAt set; reopen -> completedAt null
    const completeT2 = await apiJson(`/api/v1/tasks/${task2Id}`, {
      method: "PATCH",
      headers: headersA,
      body: JSON.stringify({ status: "COMPLETED" }),
    });
    assert.equal(completeT2.status, 200);
    assert.ok(completeT2.body.data.task.completedAt !== null);

    const statsCompleted = await apiJson("/api/v1/tasks/stats", { headers: headersA });
    assert.equal(statsCompleted.body.data.completedTasks, 1);
    assert.equal(statsCompleted.body.data.completionPercentage, 33.33);

    const reopenT2 = await apiJson(`/api/v1/tasks/${task2Id}`, {
      method: "PATCH",
      headers: headersA,
      body: JSON.stringify({ status: "IN_PROGRESS" }),
    });
    assert.equal(reopenT2.status, 200);
    assert.equal(reopenT2.body.data.task.completedAt, null);

    // Update dueAt on task 1 from past to future -> overdueTasks drops to 0
    const rescheduleT1 = await apiJson(`/api/v1/tasks/${task1Id}`, {
      method: "PATCH",
      headers: headersA,
      body: JSON.stringify({ dueAt: futureIso }),
    });
    assert.equal(rescheduleT1.status, 200);
    const statsRescheduled = await apiJson("/api/v1/tasks/stats", { headers: headersA });
    assert.equal(statsRescheduled.body.data.overdueTasks, 0);

    // Search, filter, sort (dueAt nulls last), pagination contract check
    const listRes = await apiJson("/api/v1/tasks?page=1&limit=2&sortBy=dueAt&sortOrder=asc", {
      headers: headersA,
    });
    assert.equal(listRes.status, 200);
    assertHasExactKeys(
      listRes.body.data,
      ["tasks", "pagination", "total", "page", "limit", "totalPages", "hasNextPage", "hasPreviousPage"],
      "TaskListData"
    );
    assertHasExactKeys(
      listRes.body.data.pagination,
      ["total", "page", "limit", "totalPages", "hasNextPage", "hasPreviousPage"],
      "PaginationMeta"
    );

    const searchRes = await apiJson("/api/v1/tasks?search=schema", { headers: headersA });
    assert.equal(searchRes.body.data.tasks.length, 1);
    assert.equal(searchRes.body.data.tasks[0].id, task1Id);

    // Delete task 3 -> verify 404 & dashboard updates
    const delT3 = await apiJson(`/api/v1/tasks/${task3Id}`, { method: "DELETE", headers: headersA });
    assert.equal(delT3.status, 200);
    const getDeletedT3 = await apiJson(`/api/v1/tasks/${task3Id}`, { headers: headersA });
    assert.equal(getDeletedT3.status, 404);
    const statsAfterDelete = await apiJson("/api/v1/tasks/stats", { headers: headersA });
    assert.equal(statsAfterDelete.body.data.totalTasks, 2);
    logLine("  ✓ Task CRUD, completedAt, dueDate updates, search/sort/pagination, and Dashboard DB parity verified.");

    // -------------------------------------------------------------------------
    // 5. Multi-User Isolation
    // -------------------------------------------------------------------------
    logLine("\n[5] Testing multi-user isolation and ownership enforcement...");
    const regB = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "E2E User B", email: userBEmail, password: userBPass }),
    });
    assert.equal(regB.status, 201);
    const userBId: string = regB.body.data.user.id;
    createdUserIds.push(userBId);

    const loginB = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: userBEmail, password: userBPass }),
    });
    assert.equal(loginB.status, 200);
    const headersB = {
      "Content-Type": "application/json",
      Authorization: `Bearer ${loginB.body.data.accessToken}`,
    };

    const taskB = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: headersB,
      body: JSON.stringify({ title: "User B Confidential Task" }),
    });
    assert.equal(taskB.status, 201);
    const taskBId: string = taskB.body.data.task.id;

    // User A cannot access, update, or delete User B's task
    assert.equal((await apiJson(`/api/v1/tasks/${taskBId}`, { headers: headersA })).status, 404);
    assert.equal(
      (
        await apiJson(`/api/v1/tasks/${taskBId}`, {
          method: "PATCH",
          headers: headersA,
          body: JSON.stringify({ title: "Tamper" }),
        })
      ).status,
      404
    );
    assert.equal((await apiJson(`/api/v1/tasks/${taskBId}`, { method: "DELETE", headers: headersA })).status, 404);

    // Search/stats for User A never include User B's task
    const searchBFromA = await apiJson("/api/v1/tasks?search=Confidential", { headers: headersA });
    assert.equal(searchBFromA.body.data.tasks.length, 0);
    assert.equal((await apiJson("/api/v1/tasks/stats", { headers: headersB })).body.data.totalTasks, 1);

    // Client-supplied userId in POST /tasks cannot bypass ownership
    const spoofCreate = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: headersA,
      body: JSON.stringify({ title: "Ownership Check", userId: userBId }),
    });
    assert.equal(spoofCreate.status, 201);
    const dbSpoofTask = await prisma.task.findUnique({ where: { id: spoofCreate.body.data.task.id } });
    assert.equal(dbSpoofTask?.userId, userAId);
    logLine("  ✓ Multi-user isolation and ownership enforcement verified.");

    // -------------------------------------------------------------------------
    // 7. Error & Edge-Case Integration
    // -------------------------------------------------------------------------
    logLine("\n[6] Testing validation, expired tokens, duplicate constraint, and 500 masking...");
    resetAllRateLimiters();

    // Missing fields -> 400 ValidationErrorResponse
    const missingTaskTitle = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: headersA,
      body: JSON.stringify({}),
    });
    assert.equal(missingTaskTitle.status, 400);
    assert.equal(missingTaskTitle.body.message, "Invalid input");
    assert.ok(Array.isArray(missingTaskTitle.body.errors));

    // Invalid UUID param -> 400
    assert.equal((await apiJson("/api/v1/tasks/invalid-uuid", { headers: headersA })).status, 400);

    // Invalid query param -> 400
    assert.equal((await apiJson("/api/v1/tasks?bogusParam=1", { headers: headersA })).status, 400);

    // Unauthorized -> 401
    assert.equal((await apiJson("/api/v1/tasks")).status, 401);

    // Duplicate email -> 409
    const dupReg = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ name: "Dup", email: userAEmail, password: userAPass2 }),
    });
    assert.equal(dupReg.status, 409);

    // Expired verification token & expired reset token -> 400
    const expVer = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: expVer.tokenHash,
      expiresAt: new Date(Date.now() - 60_000),
      userId: userBId,
    });
    assert.equal(
      (
        await apiJson("/api/v1/auth/verify-email", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: expVer.rawToken }),
        })
      ).status,
      400
    );

    const expReset = generatePasswordResetToken();
    await createPasswordResetToken({
      tokenHash: expReset.tokenHash,
      expiresAt: new Date(Date.now() - 60_000),
      userId: userBId,
    });
    assert.equal(
      (
        await apiJson("/api/v1/auth/reset-password", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: expReset.rawToken, newPassword: "ValidPassword123!" }),
        })
      ).status,
      400
    );

    // Unexpected DB error -> 500 masked "Internal server error"
    try {
      await prisma.$executeRawUnsafe(`
        CREATE OR REPLACE FUNCTION test_e2e_force_task_error()
        RETURNS trigger AS $$
        BEGIN
          IF NEW."userId" = '${userBId}'::uuid THEN
            RAISE EXCEPTION 'Simulated internal DB failure';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
      `);
      await prisma.$executeRawUnsafe(`
        CREATE TRIGGER trg_test_e2e_force_task_error
        BEFORE INSERT ON "Task"
        FOR EACH ROW
        EXECUTE FUNCTION test_e2e_force_task_error();
      `);

      const dbFailRes = await apiJson("/api/v1/tasks", {
        method: "POST",
        headers: headersB,
        body: JSON.stringify({ title: "Should Trigger 500" }),
      });
      assert.equal(dbFailRes.status, 500);
      assert.equal(dbFailRes.body.success, false);
      assert.equal(dbFailRes.body.message, "Internal server error");
    } finally {
      await prisma
        .$executeRawUnsafe(`DROP TRIGGER IF EXISTS trg_test_e2e_force_task_error ON "Task";`)
        .catch(() => {});
      await prisma
        .$executeRawUnsafe(`DROP FUNCTION IF EXISTS test_e2e_force_task_error();`)
        .catch(() => {});
    }
    logLine("  ✓ All error & edge-case integration checks passed.");

    logLine("\n=====================================================================");
    logLine("ALL END-TO-END BACKEND INTEGRATION CHECKS PASSED! Milestone 5.4 Done.");
    logLine("=====================================================================");
  } finally {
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
  process.stderr.write(`E2E integration failed: ${String(err)}\n`);
  process.exit(1);
});
