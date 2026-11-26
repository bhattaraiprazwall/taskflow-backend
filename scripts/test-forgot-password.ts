import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

async function runTests(): Promise<void> {
  logLine("=== TaskFlow Milestone 4C.3 Forgot Password API Tests ===");

  // Configure deep-link base before any app/env module imports.
  process.env.PASSWORD_RESET_DEEP_LINK_BASE ??= "https://app.example.com/reset-password";

  const { hashToken } = await import("../src/utils/token.js");
  const { app } = await import("../src/app.js");
  const { env } = await import("../src/config/env.js");
  const { setTransporter } = await import("../src/lib/mailer.js");
  const { prisma } = await import("../src/lib/prisma.js");
  const { resetAllRateLimiters } = await import("../src/middleware/rate-limiter.js");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];
  const recordedApiPayloads: string[] = [];
  const capturedLogs: string[] = [];
  const sensitiveValues: string[] = [];

  if (env.SMTP_PASS) {
    sensitiveValues.push(env.SMTP_PASS);
  }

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
        messageId: `mock-forgot-${Date.now()}`,
        accepted: [mailOptions.to],
        rejected: [],
      };
    },
  };

  setTransporter(mockTransporter);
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
    // 1. Invalid and missing email rejected with 400
    logLine("\n[1] Testing missing and invalid email validation...");
    const missingRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(missingRes.status, 400);
    assert.equal(missingRes.body.success, false);
    assert.equal(missingRes.body.message, "Invalid input");

    const invalidRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "not-a-valid-email" }),
    });
    assert.equal(invalidRes.status, 400);
    assert.equal(invalidRes.body.success, false);
    assert.equal(invalidRes.body.message, "Invalid input");
    assert.equal(sentEmails.length, 0);
    logLine("  ✓ Missing and malformed emails rejected with 400 Invalid input.");

    // 2. Unknown account returns generic 200 without sending email or persisting tokens
    logLine("\n[2] Testing unknown account returns generic 200 and sends 0 emails...");
    const unknownRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "nonexistent-user@example.com" }),
    });
    assert.equal(unknownRes.status, 200);
    assert.deepEqual(unknownRes.body, {
      success: true,
      message: "If an account exists for this email, a password reset email will be sent.",
    });
    assert.equal(sentEmails.length, 0);
    logLine("  ✓ Unknown email returned generic 200 with 0 emails dispatched.");

    // 3. Existing unverified account + email normalization + hash-only persistence + TTL expiry
    logLine("\n[3] Testing existing unverified account, email normalization, hash persistence, and expiry...");
    const ts = Date.now();
    const unverifiedEmail = `forgot-unverified-${ts}@example.com`;
    const dummyPassHash = "$argon2id$v=19$m=65536,t=3,p=4$dummyhashtest";
    sensitiveValues.push(dummyPassHash);

    const unverifiedUser = await prisma.user.create({
      data: {
        name: "Unverified Reset User",
        email: unverifiedEmail,
        passwordHash: dummyPassHash,
        emailVerifiedAt: null,
      },
    });
    createdUserIds.push(unverifiedUser.id);

    const beforeRequestMs = Date.now();
    const unverifiedRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: `  ${unverifiedEmail.toUpperCase()}  ` }),
    });
    const afterRequestMs = Date.now();

    assert.equal(unverifiedRes.status, 200);
    // Identical response shape & message to unknown account
    assert.deepEqual(unverifiedRes.body, unknownRes.body);

    // Check DB token record: hash-only, unused, 30-min expiry
    const tokens1 = await prisma.passwordResetToken.findMany({
      where: { userId: unverifiedUser.id },
    });
    assert.equal(tokens1.length, 1);
    const firstTokenRecord = tokens1[0];
    assert.equal(firstTokenRecord.usedAt, null);
    assert.equal((firstTokenRecord as Record<string, unknown>).rawToken, undefined);
    sensitiveValues.push(firstTokenRecord.tokenHash);

    const expectedMinExpiry =
      beforeRequestMs + env.PASSWORD_RESET_TOKEN_TTL_MINUTES * 60 * 1000 - 2000;
    const expectedMaxExpiry =
      afterRequestMs + env.PASSWORD_RESET_TOKEN_TTL_MINUTES * 60 * 1000 + 2000;
    assert.ok(
      firstTokenRecord.expiresAt.getTime() >= expectedMinExpiry &&
        firstTokenRecord.expiresAt.getTime() <= expectedMaxExpiry,
      "Token expiry must match configured PASSWORD_RESET_TOKEN_TTL_MINUTES"
    );

    // Verify mocked email received deep-link URL with matching rawToken
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, unverifiedEmail);
    assert.equal(sentEmails[0].subject, "Reset your TaskFlow password");
    const match1 = sentEmails[0].text.match(/token=([a-f0-9]{64})/);
    assert.ok(match1, "Email must include 64-hex raw token in reset link");
    const rawToken1 = match1[1];
    sensitiveValues.push(rawToken1);
    sensitiveValues.push("We received a request to reset the password");

    assert.equal(hashToken(rawToken1), firstTokenRecord.tokenHash);
    assert.notEqual(firstTokenRecord.tokenHash, rawToken1);
    logLine("  ✓ Normalization, hash-only persistence, 30-min expiry, and email dispatch verified.");

    // 4. Existing verified account + previous unused token invalidation
    logLine("\n[4] Testing verified account and previous unused token invalidation...");
    resetAllRateLimiters();
    sentEmails.length = 0;
    const secondRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: unverifiedEmail }),
    });
    assert.equal(secondRes.status, 200);
    assert.deepEqual(secondRes.body, unknownRes.body);
    assert.equal(sentEmails.length, 1);

    const match2 = sentEmails[0].text.match(/token=([a-f0-9]{64})/);
    assert.ok(match2);
    const rawToken2 = match2[1];
    sensitiveValues.push(rawToken2);
    assert.notEqual(rawToken2, rawToken1);

    const tokens2 = await prisma.passwordResetToken.findMany({
      where: { userId: unverifiedUser.id },
      orderBy: { createdAt: "asc" },
    });
    assert.equal(tokens2.length, 2);
    assert.ok(tokens2[0].usedAt !== null, "Previous unused token must be invalidated");
    assert.equal(tokens2[1].usedAt, null, "New token must be active");
    assert.equal(hashToken(rawToken2), tokens2[1].tokenHash);
    sensitiveValues.push(tokens2[1].tokenHash);

    // Verified user behaves identically (no verification-status leak)
    const verifiedEmail = `forgot-verified-${ts}@example.com`;
    const verifiedUser = await prisma.user.create({
      data: {
        name: "Verified Reset User",
        email: verifiedEmail,
        passwordHash: dummyPassHash,
        emailVerifiedAt: new Date(),
      },
    });
    createdUserIds.push(verifiedUser.id);
    sentEmails.length = 0;

    const verifiedRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: verifiedEmail }),
    });
    assert.equal(verifiedRes.status, 200);
    assert.deepEqual(verifiedRes.body, unknownRes.body);
    assert.equal(sentEmails.length, 1);
    const verifiedTokens = await prisma.passwordResetToken.findMany({
      where: { userId: verifiedUser.id },
    });
    assert.equal(verifiedTokens.length, 1);
    sensitiveValues.push(verifiedTokens[0].tokenHash);
    const matchVerified = sentEmails[0].text.match(/token=([a-f0-9]{64})/);
    assert.ok(matchVerified);
    sensitiveValues.push(matchVerified[1]);
    logLine("  ✓ Previous token invalidated and verified/unverified accounts handled identically.");

    // 5. Email delivery failure returns generic 200 and preserves persisted token
    logLine("\n[5] Testing SMTP delivery failure graceful degradation...");
    resetAllRateLimiters();
    setTransporter({
      sendMail: async () => {
        throw new Error("SMTP connection refused: secret-host:465");
      },
    } as any);

    const smtpFailRes = await apiJson("/api/v1/auth/forgot-password", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: verifiedEmail }),
    });
    assert.equal(smtpFailRes.status, 200);
    assert.deepEqual(smtpFailRes.body, unknownRes.body);

    const tokensAfterSmtpFail = await prisma.passwordResetToken.findMany({
      where: { userId: verifiedUser.id },
      orderBy: { createdAt: "asc" },
    });
    assert.equal(tokensAfterSmtpFail.length, 2);
    assert.ok(tokensAfterSmtpFail[0].usedAt !== null);
    assert.equal(tokensAfterSmtpFail[1].usedAt, null, "Token persisted before SMTP failure must stay intact");
    sensitiveValues.push(tokensAfterSmtpFail[1].tokenHash);

    setTransporter(mockTransporter);
    logLine("  ✓ SMTP failure returned generic 200 and preserved persisted reset token.");

    // 6. Rate limiting (429 after 5 requests, ignoring spoofed X-Forwarded-For)
    logLine("\n[6] Testing IP rate limiter triggers 429 and ignores spoofed X-Forwarded-For...");
    resetAllRateLimiters();
    let got429 = false;
    for (let i = 0; i < 10; i++) {
      const rlRes = await apiJson("/api/v1/auth/forgot-password", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Forwarded-For": `198.51.100.${i + 20}`,
        },
        body: JSON.stringify({ email: `ratelimit-${i}@example.com` }),
      });
      if (rlRes.status === 429) {
        got429 = true;
        assert.deepEqual(rlRes.body, {
          success: false,
          message: "Too many requests. Please try again later.",
        });
        break;
      }
    }
    assert.equal(got429, true, "Rate limiter must return 429 after threshold");
    logLine("  ✓ IP rate limiter enforced 429 and ignored spoofed X-Forwarded-For.");

    // 7. Sensitive-data audit across all API payloads & captured logs
    logLine("\n[7] Auditing API payloads & logs for sensitive-data leaks...");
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
    assert.equal(combinedApi.includes("SMTP connection refused"), false);
    logLine("  ✓ Zero raw tokens, hashes, passwords, SMTP secrets, or email bodies leaked.");

    logLine("\n=================================================================");
    logLine("ALL TESTS PASSED SUCCESSFULLY! Milestone 4C.3 Verified.");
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

runTests().catch((err) => {
  process.stderr.write(`Test execution failed: ${String(err)}\n`);
  process.exit(1);
});
