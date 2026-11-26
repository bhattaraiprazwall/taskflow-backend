import assert from "node:assert/strict";
import http from "node:http";
import type { AddressInfo } from "node:net";
import { app } from "../src/app.js";
import { prisma } from "../src/lib/prisma.js";
import { generateEmailVerificationToken } from "../src/utils/token.js";
import { createEmailVerificationToken } from "../src/modules/auth/auth.repository.js";

async function runTests() {
  console.log("=== TaskFlow Milestone 4B.3 Verification Endpoints Tests ===");

  // Start ephemeral HTTP server
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, resolve));
  const port = (server.address() as AddressInfo).port;
  const baseUrl = `http://127.0.0.1:${port}`;

  const createdUserIds: string[] = [];

  async function createTestUser(verified: boolean = false) {
    const timestamp = Date.now() + Math.floor(Math.random() * 1000000);
    const user = await prisma.user.create({
      data: {
        name: `Tester ${timestamp}`,
        email: `tester-${timestamp}@example.com`,
        passwordHash: "$argon2id$v=19$m=65536,t=3,p=4$dummyhashtest",
        emailVerifiedAt: verified ? new Date() : null,
      },
    });
    createdUserIds.push(user.id);
    return user;
  }

  try {
    // 1. Missing token returns 400
    console.log("\n[1] Testing POST /verify-email with missing token returns 400...");
    const missingRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({}),
    });
    assert.equal(missingRes.status, 400);
    const missingData = await missingRes.json();
    assert.equal(missingData.success, false);
    assert.equal(missingData.message, "Invalid input");
    console.log("  ✓ Missing token rejected with 400 Invalid input.");

    // 2. Invalid/unknown token returns 400
    console.log("\n[2] Testing POST /verify-email with invalid token returns 400...");
    const invalidRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: "nonexistent-token-value-12345" }),
    });
    assert.equal(invalidRes.status, 400);
    const invalidData = await invalidRes.json();
    assert.equal(invalidData.success, false);
    assert.equal(invalidData.message, "Invalid or expired verification token");
    console.log("  ✓ Unknown token rejected with 400 Invalid or expired verification token.");

    // 3. Expired token rejected
    console.log("\n[3] Testing POST /verify-email with expired token returns 400...");
    const userForExpired = await createTestUser();
    const expiredToken = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: expiredToken.tokenHash,
      expiresAt: new Date(Date.now() - 3600000), // 1 hour ago
      userId: userForExpired.id,
    });

    const expiredRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: expiredToken.rawToken }),
    });
    assert.equal(expiredRes.status, 400);
    const expiredData = await expiredRes.json();
    assert.equal(expiredData.message, "Invalid or expired verification token");
    console.log("  ✓ Expired token rejected with 400 Invalid or expired verification token.");

    // 4. Valid token verifies user
    console.log("\n[4] Testing POST /verify-email with valid token verifies user...");
    const validUser = await createTestUser();
    const validToken = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: validToken.tokenHash,
      expiresAt: new Date(Date.now() + 86400000), // 24 hours
      userId: validUser.id,
    });

    const validRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: validToken.rawToken }),
    });
    assert.equal(validRes.status, 200);
    const validData = await validRes.json();
    assert.equal(validData.success, true);
    assert.equal(validData.message, "Email verified successfully");

    // Verify database state
    const dbUserAfter = await prisma.user.findUnique({ where: { id: validUser.id } });
    assert.ok(dbUserAfter?.emailVerifiedAt !== null);

    const dbTokenAfter = await prisma.emailVerificationToken.findUnique({
      where: { tokenHash: validToken.tokenHash },
    });
    assert.ok(dbTokenAfter?.usedAt !== null);
    console.log("  ✓ Valid token verified user and marked token used in DB.");

    // 5. Already-used token rejected (replay prevention)
    console.log("\n[5] Testing POST /verify-email with already-used token returns 400...");
    const replayRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: validToken.rawToken }),
    });
    assert.equal(replayRes.status, 400);
    const replayData = await replayRes.json();
    assert.equal(replayData.message, "Invalid or expired verification token");
    console.log("  ✓ Already-used token rejected with 400 Invalid or expired verification token.");

    // 6. Already-verified user with a second unused token gets appropriate response
    console.log("\n[6] Testing POST /verify-email when user is already verified...");
    const alreadyVerifiedUser = await createTestUser(true); // already verified
    const tokenForVerified = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: tokenForVerified.tokenHash,
      expiresAt: new Date(Date.now() + 86400000),
      userId: alreadyVerifiedUser.id,
    });

    const alreadyVerifiedRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: tokenForVerified.rawToken }),
    });
    assert.equal(alreadyVerifiedRes.status, 200);
    const alreadyVerifiedData = await alreadyVerifiedRes.json();
    assert.equal(alreadyVerifiedData.success, true);
    assert.equal(alreadyVerifiedData.message, "Email is already verified");
    console.log("  ✓ Already-verified user receives clean 'Email is already verified' response.");

    // 7. Concurrent verification allows only one successful consumption
    console.log("\n[7] Testing concurrent verification requests on single token...");
    const concurrentUser = await createTestUser();
    const concurrentToken = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: concurrentToken.tokenHash,
      expiresAt: new Date(Date.now() + 86400000),
      userId: concurrentUser.id,
    });

    const [resA, resB] = await Promise.all([
      fetch(`${baseUrl}/api/v1/auth/verify-email`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: concurrentToken.rawToken }),
      }),
      fetch(`${baseUrl}/api/v1/auth/verify-email`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ token: concurrentToken.rawToken }),
      }),
    ]);

    const statuses = [resA.status, resB.status].sort();
    assert.deepEqual(statuses, [200, 400]);
    console.log("  ✓ Concurrency safe: exactly 1 request succeeded (200) and 1 failed (400).");

    // 8. GET renders confirmation page without changing database state
    console.log("\n[8] Testing GET /verify-email renders page without changing database state...");
    const getUser = await createTestUser();
    const getToken = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: getToken.tokenHash,
      expiresAt: new Date(Date.now() + 86400000),
      userId: getUser.id,
    });

    const getRes = await fetch(`${baseUrl}/api/v1/auth/verify-email?token=${getToken.rawToken}`);
    assert.equal(getRes.status, 200);
    const html = await getRes.text();

    // Check DB state did NOT change
    const checkDbUser = await prisma.user.findUnique({ where: { id: getUser.id } });
    assert.equal(checkDbUser?.emailVerifiedAt, null);

    const checkDbToken = await prisma.emailVerificationToken.findUnique({
      where: { tokenHash: getToken.tokenHash },
    });
    assert.equal(checkDbToken?.usedAt, null);
    console.log("  ✓ GET confirmation page did not change DB state (token unused, user unverified).");

    // 9. GET page contains no raw token in visible text
    console.log("\n[9] Testing GET page contains no raw token in visible HTML text...");
    // Visible text is text outside the script tag
    const scriptStart = html.indexOf("<script>");
    const visibleHtml = html.slice(0, scriptStart);
    assert.ok(!visibleHtml.includes(getToken.rawToken));
    assert.ok(html.includes("Confirm Email Verification"));
    assert.ok(html.includes("Verify Email"));
    console.log("  ✓ Raw token is not present in visible page text.");

    // 10. GET page response headers (Cache-Control, Referrer-Policy, CSP)
    console.log("\n[10] Testing GET response headers (no-store, no-referrer, CSP)...");
    const cacheControl = getRes.headers.get("cache-control") || "";
    assert.ok(cacheControl.includes("no-store"));
    const referrerPolicy = getRes.headers.get("referrer-policy") || "";
    assert.equal(referrerPolicy, "no-referrer");
    const csp = getRes.headers.get("content-security-policy") || "";
    assert.ok(csp.includes("default-src 'none'"));
    console.log("  ✓ Response contains Cache-Control: no-store, Referrer-Policy: no-referrer, and custom CSP.");

    // 11. HTML token embedding is safe against injection
    console.log("\n[11] Testing GET page token embedding with injection characters...");
    const maliciousToken = `</script><script>alert("PWNED")</script>`;
    const safeGetRes = await fetch(`${baseUrl}/api/v1/auth/verify-email?token=${encodeURIComponent(maliciousToken)}`);
    assert.equal(safeGetRes.status, 200);
    const safeHtml = await safeGetRes.text();
    // Verify that </script> tag was not formed inside the script
    assert.ok(!safeHtml.includes(`</script><script>alert("PWNED")`));
    assert.ok(safeHtml.includes(`\\u003c/script>\\u003cscript>`));
    console.log("  ✓ Script tag breakout prevented via safe Unicode escaping (\\u003c).");

    // 12. GET missing token query returns 400
    console.log("\n[12] Testing GET /verify-email without token query returns 400...");
    const missingGetRes = await fetch(`${baseUrl}/api/v1/auth/verify-email`);
    assert.equal(missingGetRes.status, 400);
    console.log("  ✓ GET without token query returns 400.");

    // 13. Existing registration, login, and /me routes still work
    console.log("\n[13] Testing existing authentication routes continue working...");
    const testRegEmail = `existing-check-${Date.now()}@example.com`;
    const regRes = await fetch(`${baseUrl}/api/v1/auth/register`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        name: "Existing Tester",
        email: testRegEmail,
        password: "Password123!",
      }),
    });
    assert.equal(regRes.status, 201);
    const regData = await regRes.json();
    assert.equal(regData.success, true);
    createdUserIds.push(regData.data.user.id);

    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        email: testRegEmail,
        password: "Password123!",
      }),
    });
    assert.equal(loginRes.status, 200);
    const loginData = await loginRes.json();
    const token = loginData.data.accessToken;

    const meRes = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { Authorization: `Bearer ${token}` },
    });
    assert.equal(meRes.status, 200);
    const meData = await meRes.json();
    assert.equal(meData.data.user.email, testRegEmail);
    console.log("  ✓ Existing register, login, and GET /me endpoints function correctly.");

    console.log("\n============================================================");
    console.log("ALL TESTS PASSED SUCCESSFULLY! Milestone 4B.3 Verified.");
    console.log("============================================================");
  } finally {
    // Teardown
    await new Promise<void>((resolve) => server.close(() => resolve()));
    for (const userId of createdUserIds) {
      await prisma.user.delete({ where: { id: userId } }).catch(() => {});
    }
    await prisma.$disconnect();
  }
}

runTests().catch((err) => {
  console.error("Test execution failed:", err);
  prisma.$disconnect();
  process.exit(1);
});
