import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { app } from "../src/app.js";
import { prisma } from "../src/lib/prisma.js";
import { setTransporter } from "../src/lib/mailer.js";
import {
  createRateLimiter,
  resetAllRateLimiters,
} from "../src/middleware/rate-limiter.js";

async function runTests() {
  console.log("=== TaskFlow Milestone 4B.5 Resend Verification Tests ===");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];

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
        messageId: "mock-message-id-" + Date.now(),
        accepted: [mailOptions.to],
        rejected: [],
      };
    },
  };

  setTransporter(mockTransporter);

  try {
    // 1. Resend verification for unverified user after cooldown has elapsed
    console.log("\n[1] Testing resend verification after cooldown has elapsed...");
    const timestamp = Date.now();
    const testEmail = `resend-test-${timestamp}@example.com`;

    // Register user initially
    const regRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Resend Tester",
        email: testEmail,
        password: "StrongPassword123!",
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = await regRes.json();
    const userId = regData.data.user.id;
    createdUserIds.push(userId);

    // Initial email was sent during registration
    assert.equal(sentEmails.length, 1);
    const initialTokens = await prisma.emailVerificationToken.findMany({
      where: { userId },
    });
    assert.equal(initialTokens.length, 1);
    const firstTokenId = initialTokens[0].id;
    assert.equal(initialTokens[0].usedAt, null);

    // Artificially elapse cooldown (set to 10 minutes in the past)
    await prisma.user.update({
      where: { id: userId },
      data: {
        emailVerificationLastSentAt: new Date(Date.now() - 10 * 60 * 1000),
      },
    });

    // Reset captured emails
    sentEmails.length = 0;

    // Call resend verification
    const resendRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: testEmail }),
    });

    assert.equal(resendRes.status, 200);
    const resendData = await resendRes.json();
    assert.equal(resendData.success, true);
    assert.equal(
      resendData.message,
      "If an unverified account exists for this email, a verification email will be sent."
    );

    // Verify database state: old token marked used, new token created
    const tokensAfterResend = await prisma.emailVerificationToken.findMany({
      where: { userId },
      orderBy: { createdAt: "asc" },
    });
    assert.equal(tokensAfterResend.length, 2);

    const oldToken = tokensAfterResend.find((t) => t.id === firstTokenId);
    assert.ok(oldToken?.usedAt !== null, "Prior token should be invalidated");

    const newToken = tokensAfterResend.find((t) => t.id !== firstTokenId);
    assert.ok(newToken);
    assert.equal(newToken.usedAt, null);

    // Verify email was dispatched with new token link
    assert.equal(sentEmails.length, 1);
    assert.equal(sentEmails[0].to, testEmail);

    const tokenMatch = sentEmails[0].text.match(/token=([a-f0-9]{64})/);
    assert.ok(tokenMatch, "New raw token should be present in the email link");
    const newRawToken = tokenMatch[1];

    // Verify that the new token successfully verifies the user via POST /verify-email
    const verifyRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: newRawToken }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.message, "Email verified successfully");

    const verifiedUser = await prisma.user.findUnique({ where: { id: userId } });
    assert.ok(verifiedUser?.emailVerifiedAt !== null);
    console.log("  ✓ Resend succeeded: old token invalidated, new token created, email dispatched, user verified.");

    // 2. Cooldown rejection (account-level)
    console.log("\n[2] Testing account-level cooldown prevents rapid resending...");
    const cdEmail = `cooldown-test-${Date.now()}@example.com`;
    const cdRegRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Cooldown Tester",
        email: cdEmail,
        password: "StrongPassword123!",
      }),
    });
    const cdUserData = await cdRegRes.json();
    createdUserIds.push(cdUserData.data.user.id);
    sentEmails.length = 0; // reset

    // Immediately request resend within the 5-minute cooldown
    const cdRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: cdEmail }),
    });

    assert.equal(cdRes.status, 200);
    const cdData = await cdRes.json();
    // Uniform message (anti-enumeration)
    assert.equal(
      cdData.message,
      "If an unverified account exists for this email, a verification email will be sent."
    );

    // Zero new emails dispatched, zero new tokens created
    assert.equal(sentEmails.length, 0);
    const cdTokens = await prisma.emailVerificationToken.findMany({
      where: { userId: cdUserData.data.user.id },
    });
    assert.equal(cdTokens.length, 1); // Only initial token remains
    console.log("  ✓ Cooldown blocked resend without disclosing cooldown status (0 emails dispatched).");

    // 3. Anti-enumeration tests: Non-existent and already-verified emails
    console.log("\n[3] Testing anti-enumeration for non-existent and already-verified accounts...");
    sentEmails.length = 0;

    // Non-existent email
    const nonExistentRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "does-not-exist@example.com" }),
    });
    assert.equal(nonExistentRes.status, 200);
    const nonExistentData = await nonExistentRes.json();
    assert.equal(
      nonExistentData.message,
      "If an unverified account exists for this email, a verification email will be sent."
    );
    assert.equal(sentEmails.length, 0);

    // Already-verified email (user from test 1)
    const alreadyVerifiedRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: testEmail }),
    });
    assert.equal(alreadyVerifiedRes.status, 200);
    const alreadyVerifiedData = await alreadyVerifiedRes.json();
    assert.equal(
      alreadyVerifiedData.message,
      "If an unverified account exists for this email, a verification email will be sent."
    );
    assert.equal(sentEmails.length, 0);
    console.log("  ✓ Non-existent and already-verified emails return identical HTTP 200 messages with 0 emails sent.");

    // 4. Concurrency race condition on resend
    console.log("\n[4] Testing concurrent resend requests on single eligible user...");
    resetAllRateLimiters();
    const concEmail = `conc-resend-${Date.now()}@example.com`;
    const concRegRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Concurrent Resend",
        email: concEmail,
        password: "StrongPassword123!",
      }),
    });
    const concUserData = await concRegRes.json();
    createdUserIds.push(concUserData.data.user.id);

    // Elapse cooldown
    await prisma.user.update({
      where: { id: concUserData.data.user.id },
      data: {
        emailVerificationLastSentAt: new Date(Date.now() - 10 * 60 * 1000),
      },
    });

    sentEmails.length = 0;

    // Fire 2 parallel resend requests simultaneously
    const [resA, resB] = await Promise.all([
      fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: concEmail }),
      }),
      fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: concEmail }),
      }),
    ]);

    assert.equal(resA.status, 200);
    assert.equal(resB.status, 200);

    // Exactly 1 email sent and exactly 1 new token created (total 2 tokens for user)
    assert.equal(sentEmails.length, 1);
    const concTokens = await prisma.emailVerificationToken.findMany({
      where: { userId: concUserData.data.user.id },
    });
    assert.equal(concTokens.length, 2);
    console.log("  ✓ Concurrency safe: exactly 1 request claimed cooldown, exactly 1 email sent.");

    // 5. Email delivery failure graceful degradation
    console.log("\n[5] Testing resend when SMTP delivery fails...");
    resetAllRateLimiters();
    const failEmail = `smtp-fail-${Date.now()}@example.com`;
    const failRegRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "SMTP Fail",
        email: failEmail,
        password: "StrongPassword123!",
      }),
    });
    const failUserData = await failRegRes.json();
    createdUserIds.push(failUserData.data.user.id);

    // Elapse cooldown
    await prisma.user.update({
      where: { id: failUserData.data.user.id },
      data: {
        emailVerificationLastSentAt: new Date(Date.now() - 10 * 60 * 1000),
      },
    });

    // Make transporter throw error
    setTransporter({
      sendMail: async () => {
        throw new Error("SMTP connection dropped");
      },
    } as any);

    const failRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: failEmail }),
    });

    assert.equal(failRes.status, 200);
    const failData = await failRes.json();
    assert.equal(failData.success, true);
    assert.equal(
      failData.message,
      "If an unverified account exists for this email, a verification email will be sent."
    );

    // Verify token and cooldown timestamp are preserved in DB
    const failTokens = await prisma.emailVerificationToken.findMany({
      where: { userId: failUserData.data.user.id },
    });
    assert.equal(failTokens.length, 2);
    const failDbUser = await prisma.user.findUnique({
      where: { id: failUserData.data.user.id },
    });
    assert.ok(failDbUser?.emailVerificationLastSentAt);
    console.log("  ✓ SMTP delivery failure gracefully handled: returns 200, preserves token & cooldown.");

    // Restore working mock transporter
    setTransporter(mockTransporter);

    // 6. Input validation (400 Bad Request)
    console.log("\n[6] Testing input validation on malformed email...");
    const badRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: "not-an-email" }),
    });
    assert.equal(badRes.status, 400);
    const badData = await badRes.json();
    assert.equal(badData.success, false);
    assert.equal(badData.message, "Invalid input");
    console.log("  ✓ Malformed email rejected with 400 Invalid input.");

    // 7. IP rate limiting (429 Too Many Requests) & spoofed X-Forwarded-For protection
    console.log("\n[7] Testing IP rate limiter triggers 429 and ignores spoofed X-Forwarded-For...");
    resetAllRateLimiters();
    let got429 = false;
    for (let i = 0; i < 10; i++) {
      const res = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          // Attempt to bypass limiter with rotating spoofed IP headers
          "X-Forwarded-For": `203.0.113.${i + 10}`,
        },
        body: JSON.stringify({ email: `ratelimit-${i}@example.com` }),
      });
      if (res.status === 429) {
        got429 = true;
        const rateLimitData = await res.json();
        assert.equal(rateLimitData.success, false);
        assert.equal(rateLimitData.message, "Too many requests. Please try again later.");
        break;
      }
    }
    assert.equal(got429, true, "Should receive 429 Too Many Requests after threshold despite spoofed X-Forwarded-For");
    console.log("  ✓ IP rate limiter triggers 429 and ignores spoofed X-Forwarded-For headers.");

    // 8. Database transaction failure during resend rolls back cleanly and masks DB error
    console.log("\n[8] Testing database transaction failure during resend rolls back all changes...");
    resetAllRateLimiters();
    const txFailEmail = `tx-fail-resend-${Date.now()}@example.com`;
    const txFailRegRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Tx Failure Tester",
        email: txFailEmail,
        password: "StrongPassword123!",
      }),
    });
    assert.equal(txFailRegRes.status, 201);
    const txFailUserData = await txFailRegRes.json();
    const txFailUserId: string = txFailUserData.data.user.id;
    assert.match(txFailUserId, /^[0-9a-f-]{36}$/i);
    createdUserIds.push(txFailUserId);

    const pastSentAt = new Date(Date.now() - 10 * 60 * 1000);
    await prisma.user.update({
      where: { id: txFailUserId },
      data: { emailVerificationLastSentAt: pastSentAt },
    });

    const tokensBeforeTxFail = await prisma.emailVerificationToken.findMany({
      where: { userId: txFailUserId },
    });
    assert.equal(tokensBeforeTxFail.length, 1);
    assert.equal(tokensBeforeTxFail[0].usedAt, null);

    sentEmails.length = 0;

    // Install a scoped PostgreSQL trigger that aborts INSERT on EmailVerificationToken
    // strictly for txFailUserId, testing real transaction rollback across all steps.
    try {
      await prisma.$executeRawUnsafe(`
        CREATE OR REPLACE FUNCTION test_abort_resend_token_insert()
        RETURNS trigger AS $$
        BEGIN
          IF NEW."userId" = '${txFailUserId}'::uuid THEN
            RAISE EXCEPTION 'Simulated postgres trigger failure on token insert';
          END IF;
          RETURN NEW;
        END;
        $$ LANGUAGE plpgsql;
      `);
      await prisma.$executeRawUnsafe(`
        CREATE TRIGGER trg_test_abort_resend_token_insert
        BEFORE INSERT ON "EmailVerificationToken"
        FOR EACH ROW
        EXECUTE FUNCTION test_abort_resend_token_insert();
      `);

      const txFailRes = await fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ email: txFailEmail }),
      });

      assert.equal(txFailRes.status, 500);
      const txFailBody = await txFailRes.json();
      assert.equal(txFailBody.success, false);
      assert.equal(txFailBody.message, "Internal server error");

      // Ensure no raw database/PostgreSQL/Prisma error details are exposed
      const serializedBody = JSON.stringify(txFailBody);
      assert.ok(!serializedBody.includes("Simulated postgres trigger failure"));
      assert.ok(!serializedBody.includes("EmailVerificationToken"));
      assert.ok(!serializedBody.includes("prisma"));
      assert.ok(!serializedBody.includes("plpgsql"));

      // Verify existing user remains and cooldown timestamp is unchanged
      const dbUserAfterFail = await prisma.user.findUnique({
        where: { id: txFailUserId },
      });
      assert.ok(dbUserAfterFail);
      assert.equal(
        dbUserAfterFail.emailVerificationLastSentAt?.getTime(),
        pastSentAt.getTime(),
        "Cooldown timestamp must be rolled back to its prior value"
      );

      // Verify existing unused token remains unused and no new token was persisted
      const tokensAfterTxFail = await prisma.emailVerificationToken.findMany({
        where: { userId: txFailUserId },
      });
      assert.equal(tokensAfterTxFail.length, 1);
      assert.equal(tokensAfterTxFail[0].id, tokensBeforeTxFail[0].id);
      assert.equal(
        tokensAfterTxFail[0].usedAt,
        null,
        "Existing unused token invalidation must be rolled back"
      );

      // Verify zero emails dispatched
      assert.equal(sentEmails.length, 0);
      console.log("  ✓ DB transaction failure rolled back token invalidation & cooldown, sent 0 emails, and masked DB error.");
    } finally {
      await prisma
        .$executeRawUnsafe(
          `DROP TRIGGER IF EXISTS trg_test_abort_resend_token_insert ON "EmailVerificationToken";`
        )
        .catch(() => {});
      await prisma
        .$executeRawUnsafe(`DROP FUNCTION IF EXISTS test_abort_resend_token_insert();`)
        .catch(() => {});
    }

    // 9. Simultaneous verification and resend concurrency test (deadlock prevention)
    console.log("\n[9] Testing simultaneous POST /verify-email and POST /resend-verification...");
    for (let iter = 0; iter < 5; iter++) {
      resetAllRateLimiters();
      sentEmails.length = 0;

      const raceEmail = `race-verify-resend-${Date.now()}-${iter}@example.com`;
      const raceRegRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: `Race User ${iter}`,
          email: raceEmail,
          password: "StrongPassword123!",
        }),
      });
      assert.equal(raceRegRes.status, 201);
      const raceUserData = await raceRegRes.json();
      const raceUserId: string = raceUserData.data.user.id;
      createdUserIds.push(raceUserId);

      assert.equal(sentEmails.length, 1);
      const initialMatch = sentEmails[0].text.match(/token=([a-f0-9]{64})/);
      assert.ok(initialMatch, "Initial raw token must exist in registration email");
      const initialRawToken = initialMatch[1];

      // Elapse cooldown so resend is eligible to race with verification
      await prisma.user.update({
        where: { id: raceUserId },
        data: {
          emailVerificationLastSentAt: new Date(Date.now() - 10 * 60 * 1000),
        },
      });
      sentEmails.length = 0;

      // Alternate dispatch order slightly across iterations to exercise both lock schedules
      const verifyReq = () =>
        fetch(`${baseUrl}/api/v1/auth/verify-email`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token: initialRawToken }),
        });
      const resendReq = () =>
        fetch(`${baseUrl}/api/v1/auth/resend-verification`, {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ email: raceEmail }),
        });

      const [verifyRes, resendRes] =
        iter % 2 === 0
          ? await Promise.all([verifyReq(), resendReq()])
          : await (async () => {
              const pResend = resendReq();
              const pVerify = verifyReq();
              const [r, v] = await Promise.all([pResend, pVerify]);
              return [v, r];
            })();

      // Neither operation may fail with 500 (e.g. PostgreSQL 40P01 deadlock)
      assert.equal(resendRes.status, 200, `Iteration ${iter}: resend must return 200`);
      assert.ok(
        verifyRes.status === 200 || verifyRes.status === 400,
        `Iteration ${iter}: verify must return 200 or 400, got ${verifyRes.status}`
      );

      const finalUser = await prisma.user.findUnique({ where: { id: raceUserId } });
      const finalTokens = await prisma.emailVerificationToken.findMany({
        where: { userId: raceUserId },
        orderBy: { createdAt: "asc" },
      });
      assert.ok(finalUser);

      if (verifyRes.status === 200) {
        // Verification won first: user verified, old token used, resend saw verified user & rolled back
        assert.ok(finalUser.emailVerifiedAt !== null);
        assert.equal(finalTokens.length, 1);
        assert.ok(finalTokens[0].usedAt !== null);
        assert.equal(sentEmails.length, 0);
      } else {
        // Resend won first: user unverified, old token invalidated, 1 new unused token & 1 email sent
        assert.equal(finalUser.emailVerifiedAt, null);
        assert.equal(finalTokens.length, 2);
        assert.ok(finalTokens[0].usedAt !== null);
        assert.equal(finalTokens[1].usedAt, null);
        assert.equal(sentEmails.length, 1);
      }
    }
    console.log("  ✓ 5/5 simultaneous verify + resend races completed deadlock-free with consistent state.");

    // 10. Rate limiter memory-bound & stale-entry pruning safeguards
    console.log("\n[10] Testing rate limiter expired-entry pruning and maxEntries cap...");
    const boundedLimiter = createRateLimiter({
      windowMs: 60,
      max: 2,
      maxEntries: 2,
      cleanupIntervalMs: 0,
    });

    const invokeLimiter = (ip: string) => {
      let status = 200;
      let calledNext = false;
      const req: any = { ip, socket: { remoteAddress: ip } };
      const res: any = {
        status(code: number) {
          status = code;
          return this;
        },
        json() {
          return this;
        },
      };
      boundedLimiter(req, res, () => {
        calledNext = true;
      });
      return { status, calledNext };
    };

    // Fill maxEntries = 2 active IPs
    assert.deepEqual(invokeLimiter("198.51.100.1"), { status: 200, calledNext: true });
    assert.deepEqual(invokeLimiter("198.51.100.2"), { status: 200, calledNext: true });

    // 3rd distinct IP while 2 active IPs fill the map must fail closed with 429
    assert.deepEqual(invokeLimiter("198.51.100.3"), { status: 429, calledNext: false });

    // Wait for windowMs (60ms) to elapse, then verify expired entries are pruned and capacity reopens
    await new Promise((resolve) => setTimeout(resolve, 90));
    assert.deepEqual(invokeLimiter("198.51.100.3"), { status: 200, calledNext: true });
    console.log("  ✓ Rate limiter prunes expired entries and enforces bounded maxEntries safely.");

    console.log("\n============================================================");
    console.log("ALL TESTS PASSED SUCCESSFULLY! Milestone 4B.5 Verified.");
    console.log("============================================================");
  } finally {
    setTransporter(null);
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const id of createdUserIds) {
      await prisma.user.delete({ where: { id } }).catch(() => {});
    }
    await prisma.$disconnect();
  }
}

runTests().catch((err) => {
  console.error("Test execution failed:", err);
  setTransporter(null);
  prisma.$disconnect();
  process.exit(1);
});
