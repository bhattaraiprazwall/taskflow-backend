import crypto from "node:crypto";
import { prisma } from "../src/lib/prisma.js";
import {
  generateEmailVerificationToken,
  hashToken,
} from "../src/utils/token.js";
import {
  createEmailVerificationToken,
  findEmailVerificationTokenByHash,
  invalidateUserVerificationTokens,
  verifyUserEmailTransaction,
  TokenConsumptionError,
} from "../src/modules/auth/auth.repository.js";

async function runTests() {
  console.log("=== TaskFlow Milestone 4B.1 Token Infrastructure Tests ===");

  // 1. Verify token length, format, entropy, and uniqueness
  console.log("\n[1] Testing token generation length, format, and uniqueness...");
  const generatedTokens = new Set<string>();
  const generatedHashes = new Set<string>();

  for (let i = 0; i < 500; i++) {
    const { rawToken, tokenHash } = generateEmailVerificationToken();
    if (rawToken.length !== 64 || !/^[0-9a-f]{64}$/.test(rawToken)) {
      throw new Error(`Invalid raw token format or length: ${rawToken}`);
    }
    if (tokenHash.length !== 64 || !/^[0-9a-f]{64}$/.test(tokenHash)) {
      throw new Error(`Invalid token hash format or length: ${tokenHash}`);
    }
    generatedTokens.add(rawToken);
    generatedHashes.add(tokenHash);
  }

  if (generatedTokens.size !== 500 || generatedHashes.size !== 500) {
    throw new Error("Duplicate token or hash detected in batch generation!");
  }
  console.log("  ✓ 500 tokens generated: all 64 hex characters, 100% unique.");

  // 2. Verify SHA-256 hash consistency
  console.log("\n[2] Testing SHA-256 hash consistency...");
  const sample = generateEmailVerificationToken();
  const manualHash = crypto.createHash("sha256").update(sample.rawToken).digest("hex");
  const helperHash = hashToken(sample.rawToken);

  if (sample.tokenHash !== manualHash || sample.tokenHash !== helperHash) {
    throw new Error("SHA-256 hash consistency mismatch!");
  }
  console.log("  ✓ Hash matches native node:crypto sha256 output perfectly.");

  // Prepare a test user in database
  const testEmail = `token-infra-test-${Date.now()}@example.com`;
  const dummyPasswordHash = "$argon2id$v=19$m=65536,t=3,p=4$dummyhashtest";
  const user = await prisma.user.create({
    data: {
      name: "Token Infra Tester",
      email: testEmail,
      passwordHash: dummyPasswordHash,
    },
  });
  console.log(`\nCreated test user: ${user.id} (${user.email})`);

  try {
    // 3. Verify only tokenHash is persisted (never rawToken)
    console.log("\n[3] Testing persistence: only tokenHash stored in DB...");
    const { rawToken, tokenHash } = generateEmailVerificationToken();
    const expiresAt = new Date(Date.now() + 24 * 60 * 60 * 1000); // 24 hours later

    const tokenRecord = await createEmailVerificationToken({
      tokenHash,
      expiresAt,
      userId: user.id,
    });

    if (!tokenRecord.id || tokenRecord.tokenHash !== tokenHash) {
      throw new Error("Token persistence failed!");
    }

    // Direct DB check for absence of raw token
    const dbRecord = await prisma.emailVerificationToken.findUnique({
      where: { id: tokenRecord.id },
    });
    if (!dbRecord || (dbRecord as any).rawToken) {
      throw new Error("Raw token was somehow found in DB record!");
    }
    console.log("  ✓ Token persisted successfully with tokenHash. Raw token is not stored.");

    // 4. Verify findEmailVerificationTokenByHash retrieves safe user (no passwordHash)
    console.log("\n[4] Testing findEmailVerificationTokenByHash safe projection...");
    const found = await findEmailVerificationTokenByHash(tokenHash);
    if (!found) {
      throw new Error("Token could not be found by hash!");
    }
    if (!found.user || found.user.email !== testEmail) {
      throw new Error("Associated user not correctly retrieved!");
    }
    if ("passwordHash" in found.user || (found.user as any).passwordHash) {
      throw new Error("SECURITY VIOLATION: passwordHash exposed in repository lookup!");
    }
    console.log("  ✓ Lookup returned token and safe user profile without passwordHash.");

    // 5. Testing invalidation of unused tokens
    console.log("\n[5] Testing invalidateUserVerificationTokens...");
    // Create another pending token
    const pending2 = generateEmailVerificationToken();
    await createEmailVerificationToken({
      tokenHash: pending2.tokenHash,
      expiresAt,
      userId: user.id,
    });

    const invalidatedCount = await invalidateUserVerificationTokens(user.id);
    if (invalidatedCount < 2) {
      throw new Error(`Expected at least 2 tokens invalidated, got ${invalidatedCount}`);
    }

    const checkInvalidated = await prisma.emailVerificationToken.findMany({
      where: { userId: user.id },
    });
    for (const t of checkInvalidated) {
      if (!t.usedAt) {
        throw new Error("Found token with null usedAt after invalidation!");
      }
    }
    console.log(`  ✓ Successfully marked ${invalidatedCount} tokens as used without deleting history.`);

    // 6. Testing rejection of expired tokens
    console.log("\n[6] Testing rejection of expired tokens in verifyUserEmailTransaction...");
    const expiredSample = generateEmailVerificationToken();
    const expiredRecord = await createEmailVerificationToken({
      tokenHash: expiredSample.tokenHash,
      expiresAt: new Date(Date.now() - 3600000), // 1 hour in the past
      userId: user.id,
    });

    let expiredFailed = false;
    try {
      await verifyUserEmailTransaction({
        tokenId: expiredRecord.id,
        userId: user.id,
        verifiedAt: new Date(),
      });
    } catch (err) {
      if (err instanceof TokenConsumptionError) {
        expiredFailed = true;
      } else {
        throw err;
      }
    }
    if (!expiredFailed) {
      throw new Error("Expired token was accepted! Expected TokenConsumptionError.");
    }
    console.log("  ✓ Expired token rejected with TokenConsumptionError as expected.");

    // 7. Testing normal successful consumption & replay prevention
    console.log("\n[7] Testing single successful consumption and replay prevention...");
    const validSample = generateEmailVerificationToken();
    const validRecord = await createEmailVerificationToken({
      tokenHash: validSample.tokenHash,
      expiresAt: new Date(Date.now() + 86400000),
      userId: user.id,
    });

    const verifiedAt = new Date();
    const consumed = await verifyUserEmailTransaction({
      tokenId: validRecord.id,
      userId: user.id,
      verifiedAt,
    });

    if (!consumed) {
      throw new Error("Token consumption returned false!");
    }

    const updatedUser = await prisma.user.findUnique({ where: { id: user.id } });
    if (!updatedUser?.emailVerifiedAt) {
      throw new Error("User emailVerifiedAt was not updated!");
    }
    console.log("  ✓ Token consumed: User.emailVerifiedAt set to:", updatedUser.emailVerifiedAt);

    // Replay attempt on same token
    let replayBlocked = false;
    try {
      await verifyUserEmailTransaction({
        tokenId: validRecord.id,
        userId: user.id,
        verifiedAt: new Date(),
      });
    } catch (err) {
      if (err instanceof TokenConsumptionError) {
        replayBlocked = true;
      }
    }
    if (!replayBlocked) {
      throw new Error("Replay attack succeeded! Token should not be consumable twice.");
    }
    console.log("  ✓ Replay attempt blocked with TokenConsumptionError.");

    // 8. Testing concurrency safety (race condition test)
    console.log("\n[8] Testing concurrency: parallel consumption attempts on single token...");
    const concurrentSample = generateEmailVerificationToken();
    const concurrentRecord = await createEmailVerificationToken({
      tokenHash: concurrentSample.tokenHash,
      expiresAt: new Date(Date.now() + 86400000),
      userId: user.id,
    });

    // Fire 2 parallel requests simultaneously
    const results = await Promise.allSettled([
      verifyUserEmailTransaction({
        tokenId: concurrentRecord.id,
        userId: user.id,
        verifiedAt: new Date(),
      }),
      verifyUserEmailTransaction({
        tokenId: concurrentRecord.id,
        userId: user.id,
        verifiedAt: new Date(),
      }),
    ]);

    const successes = results.filter((r) => r.status === "fulfilled");
    const failures = results.filter((r) => r.status === "rejected");

    if (successes.length !== 1 || failures.length !== 1) {
      throw new Error(
        `Concurrency failure! Expected exactly 1 success and 1 failure, got ${successes.length} successes and ${failures.length} failures.`
      );
    }

    const rejectedError = (failures[0] as PromiseRejectedResult).reason;
    if (!(rejectedError instanceof TokenConsumptionError)) {
      throw new Error(`Unexpected error type in concurrent failure: ${rejectedError}`);
    }
    console.log("  ✓ Concurrency safe: exactly 1 request succeeded and 1 was rejected with TokenConsumptionError.");

    console.log("\n========================================================");
    console.log("ALL TESTS PASSED SUCCESSFULLY! Milestone 4B.1 Verified.");
    console.log("========================================================");
  } finally {
    // Teardown test user and cascade-deleted tokens
    await prisma.user.delete({ where: { id: user.id } }).catch(() => {});
    console.log("Cleaned up test user and tokens.");
    await prisma.$disconnect();
  }
}

runTests().catch((err) => {
  console.error("Test execution failed:", err);
  prisma.$disconnect();
  process.exit(1);
});
