import assert from "node:assert/strict";
import crypto from "node:crypto";
import { prisma } from "../src/lib/prisma.js";
import {
  generatePasswordResetToken,
  hashToken,
} from "../src/utils/token.js";
import {
  createPasswordResetToken,
  findPasswordResetTokenByHash,
  invalidateUserPasswordResetTokens,
  consumePasswordResetTokenTransaction,
  PasswordResetTokenConsumptionError,
} from "../src/modules/auth/auth.repository.js";

async function runTests() {
  console.log("=== TaskFlow Milestone 4C.1 Password Reset Token Infrastructure Tests ===");

  // 1 & 2. Token generation produces unique 64-hex (256-bit / 32-byte) tokens
  console.log("\n[1] Testing password reset token uniqueness, format, and 256-bit entropy...");
  const generatedTokens = new Set<string>();
  const generatedHashes = new Set<string>();

  for (let i = 0; i < 500; i++) {
    const { rawToken, tokenHash } = generatePasswordResetToken();
    assert.equal(rawToken.length, 64, "Raw token must be 64 hex chars (32 bytes)");
    assert.match(rawToken, /^[0-9a-f]{64}$/);
    assert.equal(tokenHash.length, 64, "Token hash must be 64 hex chars (SHA-256)");
    assert.match(tokenHash, /^[0-9a-f]{64}$/);
    assert.notEqual(rawToken, tokenHash);
    generatedTokens.add(rawToken);
    generatedHashes.add(tokenHash);
  }

  assert.equal(generatedTokens.size, 500, "All 500 raw tokens must be unique");
  assert.equal(generatedHashes.size, 500, "All 500 token hashes must be unique");
  console.log("  ✓ 500 password reset tokens generated: 64 hex chars (32 bytes), 100% unique.");

  // 3. SHA-256 hashing consistency
  console.log("\n[2] Testing SHA-256 hash consistency...");
  const sample = generatePasswordResetToken();
  const manualHash = crypto.createHash("sha256").update(sample.rawToken).digest("hex");
  const helperHash = hashToken(sample.rawToken);
  assert.equal(sample.tokenHash, manualHash);
  assert.equal(sample.tokenHash, helperHash);
  console.log("  ✓ Hash matches native node:crypto SHA-256 output.");

  // Create primary and secondary test users in PostgreSQL
  const timestamp = Date.now();
  const primaryUser = await prisma.user.create({
    data: {
      name: "Reset Infra Primary",
      email: `reset-infra-primary-${timestamp}@example.com`,
      passwordHash: "$argon2id$v=19$m=65536,t=3,p=4$dummyhashtest",
    },
  });
  const otherUser = await prisma.user.create({
    data: {
      name: "Reset Infra Other",
      email: `reset-infra-other-${timestamp}@example.com`,
      passwordHash: "$argon2id$v=19$m=65536,t=3,p=4$dummyhashtest",
    },
  });

  try {
    // 4. Only tokenHash is persisted (never rawToken)
    console.log("\n[3] Testing persistence: only tokenHash is stored in DB...");
    const { rawToken, tokenHash } = generatePasswordResetToken();
    const expiresAt = new Date(Date.now() + 60 * 60 * 1000); // 1 hour

    const persisted = await createPasswordResetToken({
      tokenHash,
      expiresAt,
      userId: primaryUser.id,
    });
    assert.ok(persisted.id);
    assert.equal(persisted.tokenHash, tokenHash);
    assert.equal(persisted.usedAt, null);

    const dbRecord = await prisma.passwordResetToken.findUnique({
      where: { id: persisted.id },
    });
    assert.ok(dbRecord);
    assert.equal((dbRecord as Record<string, unknown>).rawToken, undefined);
    assert.notEqual(dbRecord.tokenHash, rawToken);
    console.log("  ✓ Token persisted with tokenHash only; raw token not stored.");

    // 5. Lookup returns expected safe fields (no passwordHash)
    console.log("\n[4] Testing findPasswordResetTokenByHash safe user projection...");
    const found = await findPasswordResetTokenByHash(tokenHash);
    assert.ok(found);
    assert.equal(found.id, persisted.id);
    assert.equal(found.userId, primaryUser.id);
    assert.equal(found.user.email, primaryUser.email);
    assert.equal(found.user.name, primaryUser.name);
    assert.equal("passwordHash" in found.user, false);
    assert.equal(await findPasswordResetTokenByHash("0".repeat(64)), null);
    console.log("  ✓ Lookup returned token and safe user fields without passwordHash.");

    // 6. Expired tokens cannot be consumed
    console.log("\n[5] Testing rejection of expired tokens...");
    const expiredSample = generatePasswordResetToken();
    const expiredRecord = await createPasswordResetToken({
      tokenHash: expiredSample.tokenHash,
      expiresAt: new Date(Date.now() - 60 * 1000), // 1 minute ago
      userId: primaryUser.id,
    });

    await assert.rejects(
      () =>
        consumePasswordResetTokenTransaction({
          tokenId: expiredRecord.id,
          userId: primaryUser.id,
          consumedAt: new Date(),
        }),
      PasswordResetTokenConsumptionError
    );
    const expiredAfter = await prisma.passwordResetToken.findUnique({
      where: { id: expiredRecord.id },
    });
    assert.equal(expiredAfter?.usedAt, null);
    console.log("  ✓ Expired token rejected with PasswordResetTokenConsumptionError.");

    // 8. Tokens belonging to another user cannot be consumed
    console.log("\n[6] Testing rejection when token belongs to another user...");
    await assert.rejects(
      () =>
        consumePasswordResetTokenTransaction({
          tokenId: persisted.id,
          userId: otherUser.id,
          consumedAt: new Date(),
        }),
      PasswordResetTokenConsumptionError
    );
    const stillUnused = await prisma.passwordResetToken.findUnique({
      where: { id: persisted.id },
    });
    assert.equal(stillUnused?.usedAt, null, "Token owned by primaryUser must remain unused");
    console.log("  ✓ Cross-user token consumption blocked; token remains unused.");

    // 7. Single consumption succeeds and used tokens cannot be replayed
    console.log("\n[7] Testing single consumption and replay prevention...");
    const consumedAt = new Date();
    const consumed = await consumePasswordResetTokenTransaction({
      tokenId: persisted.id,
      userId: primaryUser.id,
      consumedAt,
    });
    assert.equal(consumed, true);

    const usedRecord = await prisma.passwordResetToken.findUnique({
      where: { id: persisted.id },
    });
    assert.ok(usedRecord?.usedAt !== null);

    await assert.rejects(
      () =>
        consumePasswordResetTokenTransaction({
          tokenId: persisted.id,
          userId: primaryUser.id,
          consumedAt: new Date(),
        }),
      PasswordResetTokenConsumptionError
    );
    console.log("  ✓ Token consumed once and replay blocked with PasswordResetTokenConsumptionError.");

    // 9. Previous unused tokens can be invalidated
    console.log("\n[8] Testing invalidateUserPasswordResetTokens...");
    const pending1 = generatePasswordResetToken();
    const pending2 = generatePasswordResetToken();
    await createPasswordResetToken({
      tokenHash: pending1.tokenHash,
      expiresAt,
      userId: primaryUser.id,
    });
    await createPasswordResetToken({
      tokenHash: pending2.tokenHash,
      expiresAt,
      userId: primaryUser.id,
    });

    const invalidatedCount = await invalidateUserPasswordResetTokens(primaryUser.id);
    assert.ok(invalidatedCount >= 2, "Expected at least 2 unused tokens invalidated");

    const allTokens = await prisma.passwordResetToken.findMany({
      where: { userId: primaryUser.id },
    });
    for (const t of allTokens) {
      assert.ok(t.usedAt !== null, "Every token should have usedAt populated after invalidation");
    }
    console.log(`  ✓ Marked ${invalidatedCount} unused password reset tokens as used without deleting history.`);

    // 10. Concurrent consumption allows exactly one successful request
    console.log("\n[9] Testing concurrent consumption allows exactly one winner...");
    const concSample = generatePasswordResetToken();
    const concRecord = await createPasswordResetToken({
      tokenHash: concSample.tokenHash,
      expiresAt: new Date(Date.now() + 60 * 60 * 1000),
      userId: primaryUser.id,
    });

    const results = await Promise.allSettled([
      consumePasswordResetTokenTransaction({
        tokenId: concRecord.id,
        userId: primaryUser.id,
        consumedAt: new Date(),
      }),
      consumePasswordResetTokenTransaction({
        tokenId: concRecord.id,
        userId: primaryUser.id,
        consumedAt: new Date(),
      }),
    ]);

    const fulfilled = results.filter((r) => r.status === "fulfilled");
    const rejected = results.filter((r) => r.status === "rejected");

    assert.equal(fulfilled.length, 1, "Exactly one concurrent request must succeed");
    assert.equal(rejected.length, 1, "Exactly one concurrent request must fail");
    assert.ok(
      (rejected[0] as PromiseRejectedResult).reason instanceof PasswordResetTokenConsumptionError,
      "Rejected concurrent request must throw PasswordResetTokenConsumptionError"
    );
    console.log("  ✓ Concurrency safe: 1 succeeded and 1 rejected with PasswordResetTokenConsumptionError.");

    console.log("\n=================================================================");
    console.log("ALL TESTS PASSED SUCCESSFULLY! Milestone 4C.1 Verified.");
    console.log("=================================================================");
  } finally {
    await prisma.user.delete({ where: { id: primaryUser.id } }).catch(() => {});
    await prisma.user.delete({ where: { id: otherUser.id } }).catch(() => {});
    await prisma.$disconnect();
  }
}

runTests().catch((err) => {
  console.error("Test execution failed:", err);
  prisma.$disconnect();
  process.exit(1);
});
