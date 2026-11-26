import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import argon2 from "argon2";
import { app } from "../src/app.js";
import { prisma } from "../src/lib/prisma.js";
import { setTransporter } from "../src/lib/mailer.js";
import { createUserWithVerificationToken } from "../src/modules/auth/auth.repository.js";

async function runTests() {
  console.log("=== TaskFlow Milestone 4B.4 Registration Integration Tests ===");

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];

  // Track emails sent by mock transporter
  const sentEmails: Array<{
    from?: string;
    to: string;
    subject: string;
    text: string;
    html?: string;
  }> = [];

  // Setup mock transporter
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
    // 1. Successful registration with email dispatch
    console.log("\n[1] Testing successful registration with email verification dispatch...");
    const timestamp = Date.now();
    const testEmail = `reg-success-${timestamp}@example.com`;
    const plaintextPassword = "StrongPassword123!";
    const regPayload = {
      name: "Alice Registrant",
      email: testEmail,
      password: plaintextPassword,
    };

    const res = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(regPayload),
    });

    assert.equal(res.status, 201);
    const data = await res.json();
    assert.equal(data.success, true);
    assert.equal(
      data.message,
      "Account created successfully. A verification email has been sent."
    );
    assert.ok(data.data.user);
    assert.equal(data.data.user.email, testEmail);
    assert.equal(data.data.user.name, "Alice Registrant");
    assert.equal(data.data.user.emailVerifiedAt, null);
    assert.equal("passwordHash" in data.data.user, false);
    assert.equal("token" in data.data, false);
    createdUserIds.push(data.data.user.id);

    // Verify database state: user and token exist
    const dbUser = await prisma.user.findUnique({
      where: { id: data.data.user.id },
      include: { emailVerificationTokens: true },
    });
    assert.ok(dbUser);
    assert.equal(dbUser.emailVerifiedAt, null);
    assert.equal(dbUser.emailVerificationTokens.length, 1);

    const tokenRecord = dbUser.emailVerificationTokens[0];
    assert.ok(tokenRecord.tokenHash);
    assert.equal(tokenRecord.usedAt, null);
    assert.ok(tokenRecord.expiresAt > new Date());
    assert.equal("rawToken" in (tokenRecord as any), false);

    // Verify mock email was sent
    assert.equal(sentEmails.length, 1);
    const sentMail = sentEmails[0];
    assert.equal(sentMail.to, testEmail);
    assert.equal(sentMail.subject, "Verify your TaskFlow email address");
    assert.ok(sentMail.text.includes("Alice Registrant"));
    assert.ok(sentMail.text.includes("/api/v1/auth/verify-email?token="));

    // Extract the raw token from the sent email link to verify end-to-end integration!
    const tokenMatch = sentMail.text.match(/token=([a-f0-9]{64})/);
    assert.ok(tokenMatch, "Raw token should be in the email link");
    const extractedRawToken = tokenMatch[1];
    console.log("  ✓ User created, token hash stored, raw token not stored in DB, email sent.");

    // 1b. Password hashing test
    console.log("\n[1b] Testing password hashing (non-plaintext, Argon2id format, verify matching)...");
    assert.notEqual(dbUser.passwordHash, plaintextPassword);
    assert.ok(dbUser.passwordHash.startsWith("$argon2id$"));
    const isPasswordValid = await argon2.verify(dbUser.passwordHash, plaintextPassword);
    assert.equal(isPasswordValid, true);
    const isWrongPasswordInvalid = await argon2.verify(dbUser.passwordHash, "WrongPassword123!");
    assert.equal(isWrongPasswordInvalid, false);
    console.log("  ✓ Password is securely hashed with Argon2id and verified correctly.");

    // 1c. Account verification using dispatched token
    console.log("\n[1c] Verifying the account using the token dispatched in the registration email...");
    const verifyRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: extractedRawToken }),
    });
    assert.equal(verifyRes.status, 200);
    const verifyData = await verifyRes.json();
    assert.equal(verifyData.message, "Email verified successfully");

    const verifiedDbUser = await prisma.user.findUnique({
      where: { id: data.data.user.id },
    });
    assert.ok(verifiedDbUser?.emailVerifiedAt !== null);
    console.log("  ✓ Dispatched token verified user successfully!");

    // 2. Email delivery failure (graceful degradation)
    console.log("\n[2] Testing registration when email delivery fails...");
    sentEmails.length = 0; // reset
    const failingTransporter: any = {
      sendMail: async () => {
        throw new Error("SMTP connection timed out: ECONNREFUSED 127.0.0.1:465");
      },
    };
    setTransporter(failingTransporter);

    const failEmail = `email-fail-${Date.now()}@example.com`;
    const failRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Bob DeliveryFail",
        email: failEmail,
        password: "StrongPassword123!",
      }),
    });

    assert.equal(failRes.status, 201);
    const failData = await failRes.json();
    assert.equal(failData.success, true);
    assert.equal(
      failData.message,
      "Account created successfully, but the verification email could not be sent at this time."
    );
    // Ensure no SMTP errors leaked
    assert.ok(!failData.message.includes("SMTP"));
    assert.ok(!failData.message.includes("ECONNREFUSED"));
    createdUserIds.push(failData.data.user.id);

    // Verify user and token still exist in database
    const failDbUser = await prisma.user.findUnique({
      where: { id: failData.data.user.id },
      include: { emailVerificationTokens: true },
    });
    assert.ok(failDbUser);
    assert.equal(failDbUser.emailVerificationTokens.length, 1);
    console.log("  ✓ Returned 201 with accurate fallback message, user and token safely preserved in DB.");

    // Restore working mock transporter
    setTransporter(mockTransporter);

    // 3. Database transaction failure rollback test
    console.log("\n[3] Testing database transaction failure rolls back both user and token...");
    sentEmails.length = 0;
    const conflictHash = "conflict-hash-" + Date.now();
    // Pre-insert token to cause unique constraint conflict on token creation
    await prisma.emailVerificationToken.create({
      data: {
        tokenHash: conflictHash,
        expiresAt: new Date(Date.now() + 86400000),
        userId: dbUser.id,
      },
    });

    const rollbackEmail = `rollback-test-${Date.now()}@example.com`;
    let txFailed = false;
    try {
      await createUserWithVerificationToken({
        name: "Rollback User",
        email: rollbackEmail,
        passwordHash: "$argon2id$dummy",
        tokenHash: conflictHash, // Will throw P2002 on token creation
        expiresAt: new Date(Date.now() + 86400000),
      });
    } catch (_err) {
      txFailed = true;
    }
    assert.equal(txFailed, true, "Transaction should fail due to unique constraint");

    // Verify user was NOT created in DB (clean rollback)
    const rollbackUser = await prisma.user.findUnique({
      where: { email: rollbackEmail },
    });
    assert.equal(rollbackUser, null);
    assert.equal(sentEmails.length, 0);
    console.log("  ✓ Transaction failure cleanly rolled back user creation with zero emails dispatched.");

    // 4. Duplicate email handling (409 Conflict)
    console.log("\n[4] Testing duplicate email returns 409 Conflict...");
    sentEmails.length = 0;
    const dupRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Duplicate Tester",
        email: testEmail, // already exists from test 1
        password: "StrongPassword123!",
      }),
    });
    assert.equal(dupRes.status, 409);
    const dupData = await dupRes.json();
    assert.equal(dupData.message, "Email is already registered");
    assert.equal(sentEmails.length, 0); // No email sent
    console.log("  ✓ Duplicate email rejected with 409 and zero emails dispatched.");

    // 5. Concurrent duplicate registration race condition test
    console.log("\n[5] Testing concurrent duplicate registration race condition...");
    sentEmails.length = 0;
    const concurrentEmail = `concurrent-dup-${Date.now()}@example.com`;
    const [resA, resB] = await Promise.all([
      fetch(`${baseUrl}/api/v1/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Concurrent User A",
          email: concurrentEmail,
          password: "StrongPassword123!",
        }),
      }),
      fetch(`${baseUrl}/api/v1/auth/register`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          name: "Concurrent User B",
          email: concurrentEmail,
          password: "StrongPassword123!",
        }),
      }),
    ]);

    const statuses = [resA.status, resB.status].sort();
    assert.deepEqual(statuses, [201, 409]);

    const createdUsers = await prisma.user.findMany({
      where: { email: concurrentEmail },
      include: { emailVerificationTokens: true },
    });
    assert.equal(createdUsers.length, 1);
    createdUserIds.push(createdUsers[0].id);

    // Exactly 1 verification token and exactly 1 email sent
    assert.equal(createdUsers[0].emailVerificationTokens.length, 1);
    assert.equal(sentEmails.length, 1);
    console.log("  ✓ Concurrency safe: exactly 1 request succeeded (201), 1 failed (409), 1 user/token created, 1 email sent.");

    // 6. Invalid input handling (400 Bad Request)
    console.log("\n[6] Testing invalid input validation...");
    sentEmails.length = 0;
    const badRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "A", // too short
        email: "not-an-email",
        password: "short",
      }),
    });
    assert.equal(badRes.status, 400);
    const badData = await badRes.json();
    assert.equal(badData.success, false);
    assert.equal(badData.message, "Invalid input");
    assert.equal(sentEmails.length, 0);
    console.log("  ✓ Invalid input rejected with 400 and zero emails dispatched.");

    // 7. Existing login and /me behavior
    console.log("\n[7] Testing login and /me work with registered user...");
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: testEmail,
        password: plaintextPassword,
      }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    assert.ok(loginData.data.accessToken);

    const meRes = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${loginData.data.accessToken}` },
    });
    assert.equal(meRes.status, 200);
    const meData = await meRes.json();
    assert.equal(meData.data.user.email, testEmail);
    console.log("  ✓ Login and GET /me function normally with registered user.");

    console.log("\n============================================================");
    console.log("ALL TESTS PASSED SUCCESSFULLY! Milestone 4B.4 Verified.");
    console.log("============================================================");
  } finally {
    // Restore default transporter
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
