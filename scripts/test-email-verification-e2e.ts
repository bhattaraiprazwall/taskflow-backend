import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { app } from "../src/app.js";
import { env } from "../src/config/env.js";
import { setTransporter } from "../src/lib/mailer.js";
import { prisma } from "../src/lib/prisma.js";
import { resetAllRateLimiters } from "../src/middleware/rate-limiter.js";
import { hashToken } from "../src/utils/token.js";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

function extractRawTokenFromEmail(emailText: string): {
  verificationPathAndQuery: string;
  rawToken: string;
} {
  const urlMatch = emailText.match(/https?:\/\/[^\s]+(\/api\/v1\/auth\/verify-email\?token=([a-f0-9]{64}))/);
  assert.ok(urlMatch, "Expected full verification link with 64-hex raw token in email body");
  return {
    verificationPathAndQuery: urlMatch[1],
    rawToken: urlMatch[2],
  };
}

async function runTests(): Promise<void> {
  logLine("=== TaskFlow Milestone 4B.6 Final E2E Integration & Security Suite ===");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];
  const recordedApiPayloads: string[] = [];
  const capturedLogs: string[] = [];
  const sensitiveValues: string[] = [];

  const sentEmails: Array<{
    from?: string;
    to: string;
    subject: string;
    text: string;
    html?: string;
  }> = [];

  const mockTransporter: any = {
    sendMail: async (mailOptions: any) => {
      sentEmails.push(mailOptions);
      return {
        messageId: `mock-e2e-${Date.now()}`,
        accepted: [mailOptions.to],
        rejected: [],
      };
    },
  };

  setTransporter(mockTransporter);
  resetAllRateLimiters();

  // Capture application logs across console.log / console.error / console.warn
  const origConsoleLog = console.log;
  const origConsoleError = console.error;
  const origConsoleWarn = console.warn;

  const captureLog = (...args: unknown[]) => {
    const rendered = args
      .map((a) => (typeof a === "string" ? a : JSON.stringify(a)))
      .join(" ");
    capturedLogs.push(rendered);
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
    // -------------------------------------------------------------------------
    // Phase 2 (Flow 1): End-to-End Registration -> Email Link -> GET -> POST -> Replay
    // -------------------------------------------------------------------------
    logLine("\n[1] Testing full E2E registration -> GET page -> POST verify -> replay rejection...");
    const passwordA = "E2EStrongPassword!99";
    sensitiveValues.push(passwordA);
    if (env.SMTP_PASS) {
      sensitiveValues.push(env.SMTP_PASS);
    }

    const emailA = `e2e-flow1-${Date.now()}@example.com`;
    const regA = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "E2E Flow One",
        email: emailA,
        password: passwordA,
      }),
    });

    assert.equal(regA.status, 201);
    assert.equal(regA.body.success, true);
    assert.equal(regA.body.data.user.email, emailA);
    assert.equal(regA.body.data.user.emailVerifiedAt, null);
    assert.equal("passwordHash" in regA.body.data.user, false);
    assert.equal("emailVerificationLastSentAt" in regA.body.data.user, false);
    assert.equal("rawToken" in regA.body.data, false);
    assert.equal("tokenHash" in regA.body.data, false);

    const userIdA: string = regA.body.data.user.id;
    createdUserIds.push(userIdA);

    // Check DB user + hashed token parity
    const dbUserA = await prisma.user.findUnique({
      where: { id: userIdA },
      include: { emailVerificationTokens: true },
    });
    assert.ok(dbUserA);
    assert.equal(dbUserA.emailVerifiedAt, null);
    assert.equal(dbUserA.emailVerificationTokens.length, 1);
    sensitiveValues.push(dbUserA.passwordHash);

    const tokenRecA = dbUserA.emailVerificationTokens[0];
    assert.equal(tokenRecA.usedAt, null);
    sensitiveValues.push(tokenRecA.tokenHash);

    assert.equal(sentEmails.length, 1);
    const { verificationPathAndQuery: pathA, rawToken: rawTokenA } =
      extractRawTokenFromEmail(sentEmails[0].text);
    sensitiveValues.push(rawTokenA);
    sensitiveValues.push("Thank you for signing up for TaskFlow!");

    assert.equal(
      hashToken(rawTokenA),
      tokenRecA.tokenHash,
      "DB tokenHash must match SHA-256 of mocked email rawToken"
    );
    assert.notEqual(tokenRecA.tokenHash, rawTokenA);

    // Confirm unverified user can still log in (4B boundary: login not blocked)
    const unverifiedLoginA = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailA, password: passwordA }),
    });
    assert.equal(unverifiedLoginA.status, 200);
    assert.equal(unverifiedLoginA.body.data.user.emailVerifiedAt, null);
    const accessTokenA: string = unverifiedLoginA.body.data.accessToken;
    const refreshTokenA: string = unverifiedLoginA.body.data.refreshToken;

    // Step 5a: Visit GET confirmation link first (anti-scanner check)
    const getPageRes = await fetch(`${baseUrl}${pathA}`);
    assert.equal(getPageRes.status, 200);
    const cacheControl = getPageRes.headers.get("cache-control") || "";
    assert.ok(cacheControl.includes("no-store"));
    assert.equal(getPageRes.headers.get("referrer-policy"), "no-referrer");
    assert.ok((getPageRes.headers.get("content-security-policy") || "").includes("default-src 'none'"));
    const htmlA = await getPageRes.text();
    const visibleHtmlA = htmlA.slice(0, htmlA.indexOf("<script>"));
    assert.equal(visibleHtmlA.includes(rawTokenA), false);

    // Confirm GET did NOT consume the token or verify the user
    const dbTokenAfterGet = await prisma.emailVerificationToken.findUnique({
      where: { id: tokenRecA.id },
    });
    const dbUserAfterGet = await prisma.user.findUnique({ where: { id: userIdA } });
    assert.equal(dbTokenAfterGet?.usedAt, null);
    assert.equal(dbUserAfterGet?.emailVerifiedAt, null);

    // Step 5b: Complete verification via POST /verify-email
    const verifyResA = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawTokenA }),
    });
    assert.equal(verifyResA.status, 200);
    assert.equal(verifyResA.body.message, "Email verified successfully");

    // Step 6: Confirm emailVerifiedAt updated in DB and GET /me
    const dbUserVerifiedA = await prisma.user.findUnique({ where: { id: userIdA } });
    assert.ok(dbUserVerifiedA?.emailVerifiedAt !== null);

    const meAfterVerifyA = await apiJson("/api/v1/auth/me", {
      headers: { Authorization: `Bearer ${accessTokenA}` },
    });
    assert.equal(meAfterVerifyA.status, 200);
    assert.ok(meAfterVerifyA.body.data.user.emailVerifiedAt !== null);

    // Step 7: Attempt to replay the exact same token -> rejected with 400
    const replayResA = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: rawTokenA }),
    });
    assert.equal(replayResA.status, 400);
    assert.equal(replayResA.body.success, false);
    assert.equal(replayResA.body.message, "Invalid or expired verification token");
    logLine("  ✓ Flow 1 verified: register -> DB hash check -> GET (no-consume) -> POST verify -> /me -> replay 400.");

    // -------------------------------------------------------------------------
    // Phase 2 (Flow 2): Register -> Resend -> Old Token 400 -> New Token Verify
    // -------------------------------------------------------------------------
    logLine("\n[2] Testing full E2E resend workflow -> old token rejected (400) -> new token verifies...");
    sentEmails.length = 0;
    const emailB = `e2e-flow2-${Date.now()}@example.com`;
    const regB = await apiJson("/api/v1/auth/register", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "E2E Flow Two",
        email: emailB,
        password: passwordA,
      }),
    });
    assert.equal(regB.status, 201);
    const userIdB: string = regB.body.data.user.id;
    createdUserIds.push(userIdB);

    assert.equal(sentEmails.length, 1);
    const { rawToken: firstRawTokenB } = extractRawTokenFromEmail(sentEmails[0].text);
    sensitiveValues.push(firstRawTokenB);

    const initialTokensB = await prisma.emailVerificationToken.findMany({
      where: { userId: userIdB },
    });
    assert.equal(initialTokensB.length, 1);
    sensitiveValues.push(initialTokensB[0].tokenHash);

    // Make account eligible for resend
    await prisma.user.update({
      where: { id: userIdB },
      data: { emailVerificationLastSentAt: new Date(Date.now() - 10 * 60 * 1000) },
    });

    sentEmails.length = 0;
    const resendB = await apiJson("/api/v1/auth/resend-verification", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailB }),
    });
    assert.equal(resendB.status, 200);
    assert.equal(
      resendB.body.message,
      "If an unverified account exists for this email, a verification email will be sent."
    );
    assert.equal(sentEmails.length, 1);

    const { verificationPathAndQuery: newPathB, rawToken: secondRawTokenB } =
      extractRawTokenFromEmail(sentEmails[0].text);
    sensitiveValues.push(secondRawTokenB);
    assert.notEqual(secondRawTokenB, firstRawTokenB);

    const tokensAfterResendB = await prisma.emailVerificationToken.findMany({
      where: { userId: userIdB },
      orderBy: { createdAt: "asc" },
    });
    assert.equal(tokensAfterResendB.length, 2);
    assert.ok(tokensAfterResendB[0].usedAt !== null, "Old token must be invalidated in DB");
    assert.equal(tokensAfterResendB[1].usedAt, null);
    assert.equal(hashToken(secondRawTokenB), tokensAfterResendB[1].tokenHash);
    sensitiveValues.push(tokensAfterResendB[1].tokenHash);

    // Attempt to verify with the invalidated OLD token -> MUST reject with 400!
    const oldTokenVerifyRes = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: firstRawTokenB }),
    });
    assert.equal(oldTokenVerifyRes.status, 400);
    assert.equal(oldTokenVerifyRes.body.message, "Invalid or expired verification token");

    // GET new link (still unverified) then verify using NEW token
    const getNewPageB = await fetch(`${baseUrl}${newPathB}`);
    assert.equal(getNewPageB.status, 200);

    const newTokenVerifyRes = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: secondRawTokenB }),
    });
    assert.equal(newTokenVerifyRes.status, 200);
    assert.equal(newTokenVerifyRes.body.message, "Email verified successfully");

    // Verify account is verified in DB & /login
    const loginB = await apiJson("/api/v1/auth/login", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: emailB, password: passwordA }),
    });
    assert.equal(loginB.status, 200);
    assert.ok(loginB.body.data.user.emailVerifiedAt !== null);

    // Replay of new token also rejected
    const replayNewB = await apiJson("/api/v1/auth/verify-email", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: secondRawTokenB }),
    });
    assert.equal(replayNewB.status, 400);
    logLine("  ✓ Flow 2 verified: resend invalidated old token (HTTP 400) & new token verified user.");

    // -------------------------------------------------------------------------
    // Phase 4: Auth Session & Task Management Cross-Module Regression
    // -------------------------------------------------------------------------
    logLine("\n[3] Running Auth session (refresh/logout) & Task Management CRUD/stats regression...");
    // Refresh rotation on user A
    const refreshResA = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA }),
    });
    assert.equal(refreshResA.status, 200);
    const newAccessTokenA: string = refreshResA.body.data.accessToken;
    const rotatedRefreshTokenA: string = refreshResA.body.data.refreshToken;
    assert.notEqual(rotatedRefreshTokenA, refreshTokenA);

    // Reusing old refresh token must fail
    const oldRefreshReplay = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: refreshTokenA }),
    });
    assert.equal(oldRefreshReplay.status, 401);

    // Task CRUD + Stats using verified user's new access token
    const createTaskRes = await apiJson("/api/v1/tasks", {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${newAccessTokenA}`,
      },
      body: JSON.stringify({
        title: "E2E Verification Regression Task",
        description: "Confirm task CRUD works cleanly after 4B milestones",
        priority: "HIGH",
      }),
    });
    assert.equal(createTaskRes.status, 201);
    const taskId: string = createTaskRes.body.data.task.id;

    const listTasksRes = await apiJson("/api/v1/tasks?priority=HIGH", {
      headers: { Authorization: `Bearer ${newAccessTokenA}` },
    });
    assert.equal(listTasksRes.status, 200);
    assert.ok(listTasksRes.body.data.tasks.some((t: any) => t.id === taskId));

    const patchTaskRes = await apiJson(`/api/v1/tasks/${taskId}`, {
      method: "PATCH",
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${newAccessTokenA}`,
      },
      body: JSON.stringify({ status: "COMPLETED" }),
    });
    assert.equal(patchTaskRes.status, 200);
    assert.equal(patchTaskRes.body.data.task.status, "COMPLETED");

    const statsRes = await apiJson("/api/v1/tasks/stats", {
      headers: { Authorization: `Bearer ${newAccessTokenA}` },
    });
    assert.equal(statsRes.status, 200);
    assert.equal(statsRes.body.data.totalTasks, 1);
    assert.equal(statsRes.body.data.completedTasks, 1);

    const deleteTaskRes = await apiJson(`/api/v1/tasks/${taskId}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${newAccessTokenA}` },
    });
    assert.equal(deleteTaskRes.status, 200);

    // Logout & confirm rotated refresh token is revoked
    const logoutRes = await apiJson("/api/v1/auth/logout", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotatedRefreshTokenA }),
    });
    assert.equal(logoutRes.status, 200);

    const afterLogoutRefresh = await apiJson("/api/v1/auth/refresh", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ refreshToken: rotatedRefreshTokenA }),
    });
    assert.equal(afterLogoutRefresh.status, 401);
    logLine("  ✓ Auth session lifecycle (refresh rotation + logout) & Task CRUD/stats regression passed.");

    // -------------------------------------------------------------------------
    // Phase 3: Cross-Flow API Response & Application Log Sensitive-Data Audit
    // -------------------------------------------------------------------------
    logLine("\n[4] Auditing all captured API responses & logs for leaked secrets/tokens/email bodies...");
    const combinedApiOutput = recordedApiPayloads.join("\n");
    const combinedLogs = capturedLogs.join("\n");

    for (const secret of sensitiveValues) {
      assert.equal(
        combinedApiOutput.includes(secret),
        false,
        `SECURITY FAILURE: Sensitive value detected in API response!`
      );
      assert.equal(
        combinedLogs.includes(secret),
        false,
        `SECURITY FAILURE: Sensitive value detected in application logs!`
      );
    }
    logLine("  ✓ Audited all API responses & captured logs: zero raw tokens, hashes, passwords, SMTP secrets, or email content leaked.");

    logLine("\n======================================================================");
    logLine("ALL E2E INTEGRATION & SECURITY AUDIT CHECKS PASSED! Milestone 4B.6 Ready.");
    logLine("======================================================================");
  } finally {
    console.log = origConsoleLog;
    console.error = origConsoleError;
    console.warn = origConsoleWarn;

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
  setTransporter(null);
  prisma.$disconnect();
  process.exit(1);
});
