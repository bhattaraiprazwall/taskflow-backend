import { prisma } from "../../lib/prisma.js";
import type { Prisma } from "../../generated/prisma/client.js";

export interface SafeUser {
  id: string;
  name: string;
  email: string;
  emailVerifiedAt: Date | null;
  createdAt: Date;
}

export interface UserWithPassword extends SafeUser {
  passwordHash: string;
}

export async function findUserByEmail(email: string) {
  return prisma.user.findUnique({
    where: { email },
    select: { id: true },
  });
}

export async function findUserById(id: string): Promise<SafeUser | null> {
  return prisma.user.findUnique({
    where: { id },
    select: {
      id: true,
      name: true,
      email: true,
      emailVerifiedAt: true,
      createdAt: true,
    },
  });
}

export async function findUserWithPasswordByEmail(
  email: string
): Promise<UserWithPassword | null> {
  return prisma.user.findUnique({
    where: { email },
    select: {
      id: true,
      name: true,
      email: true,
      passwordHash: true,
      emailVerifiedAt: true,
      createdAt: true,
    },
  });
}

export async function createUserWithVerificationToken(data: {
  name: string;
  email: string;
  passwordHash: string;
  tokenHash: string;
  expiresAt: Date;
}): Promise<SafeUser> {
  return prisma.$transaction(async (tx) => {
    const user = await tx.user.create({
      data: {
        name: data.name,
        email: data.email,
        passwordHash: data.passwordHash,
        emailVerificationLastSentAt: new Date(),
      },
      select: {
        id: true,
        name: true,
        email: true,
        emailVerifiedAt: true,
        createdAt: true,
      },
    });

    await tx.emailVerificationToken.create({
      data: {
        tokenHash: data.tokenHash,
        expiresAt: data.expiresAt,
        userId: user.id,
      },
    });

    return user;
  });
}


export async function createRefreshSession(data: {
  tokenHash: string;
  expiresAt: Date;
  userId: string;
}) {
  return prisma.refreshSession.create({
    data,
  });
}

export async function findRefreshSessionByTokenHash(tokenHash: string) {
  return prisma.refreshSession.findUnique({
    where: { tokenHash },
    select: {
      id: true,
      expiresAt: true,
      revokedAt: true,
      userId: true,
      user: {
        select: {
          id: true,
          name: true,
          email: true,
          emailVerifiedAt: true,
          createdAt: true,
        },
      },
    },
  });
}

export async function rotateRefreshSession(params: {
  sessionId: string;
  now: Date;
  newSession: {
    tokenHash: string;
    expiresAt: Date;
    userId: string;
  };
}): Promise<boolean> {
  return prisma.$transaction(async (tx) => {
    const result = await tx.refreshSession.updateMany({
      where: {
        id: params.sessionId,
        revokedAt: null,
        expiresAt: { gt: params.now },
      },
      data: {
        revokedAt: params.now,
        lastUsedAt: params.now,
      },
    });

    if (result.count !== 1) {
      return false;
    }

    await tx.refreshSession.create({
      data: params.newSession,
    });

    return true;
  });
}

export async function revokeRefreshSessionByTokenHash(
  tokenHash: string,
  revokedAt: Date = new Date()
): Promise<number> {
  const result = await prisma.refreshSession.updateMany({
    where: {
      tokenHash,
      revokedAt: null,
    },
    data: {
      revokedAt,
    },
  });

  return result.count;
}

export class TokenConsumptionError extends Error {
  constructor(message: string = "Invalid, expired, or already used verification token") {
    super(message);
    this.name = "TokenConsumptionError";
  }
}

export interface EmailVerificationTokenWithUser {
  id: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  userId: string;
  createdAt: Date;
  user: SafeUser;
}

export async function createEmailVerificationToken(data: {
  tokenHash: string;
  expiresAt: Date;
  userId: string;
}) {
  return prisma.emailVerificationToken.create({
    data,
  });
}

export async function findEmailVerificationTokenByHash(
  tokenHash: string
): Promise<EmailVerificationTokenWithUser | null> {
  return prisma.emailVerificationToken.findUnique({
    where: { tokenHash },
    select: {
      id: true,
      tokenHash: true,
      expiresAt: true,
      usedAt: true,
      userId: true,
      createdAt: true,
      user: {
        select: {
          id: true,
          name: true,
          email: true,
          emailVerifiedAt: true,
          createdAt: true,
        },
      },
    },
  });
}

export async function invalidateUserVerificationTokens(
  userId: string,
  now: Date = new Date()
): Promise<number> {
  const result = await prisma.emailVerificationToken.updateMany({
    where: {
      userId,
      usedAt: null,
    },
    data: {
      usedAt: now,
    },
  });

  return result.count;
}

export async function verifyUserEmailTransaction(params: {
  tokenId: string;
  userId: string;
  verifiedAt: Date;
}): Promise<boolean> {
  return prisma.$transaction(async (tx) => {
    // Canonical lock order: EmailVerificationToken -> User.
    // Must match claimVerificationResendAndCreateToken() to prevent deadlocks.
    const result = await tx.emailVerificationToken.updateMany({
      where: {
        id: params.tokenId,
        userId: params.userId,
        usedAt: null,
        expiresAt: { gt: params.verifiedAt },
      },
      data: {
        usedAt: params.verifiedAt,
      },
    });

    if (result.count !== 1) {
      throw new TokenConsumptionError(
        "Verification token is invalid, expired, or has already been used"
      );
    }

    await tx.user.update({
      where: { id: params.userId },
      data: {
        emailVerifiedAt: params.verifiedAt,
      },
    });

    return true;
  });
}

export interface UserForVerificationResend {
  id: string;
  name: string;
  email: string;
  emailVerifiedAt: Date | null;
  emailVerificationLastSentAt: Date | null;
}

export async function findUserForVerificationResend(
  email: string
): Promise<UserForVerificationResend | null> {
  return prisma.user.findUnique({
    where: { email },
    select: {
      id: true,
      name: true,
      email: true,
      emailVerifiedAt: true,
      emailVerificationLastSentAt: true,
    },
  });
}

class ResendCooldownNotClaimedError extends Error {
  constructor() {
    super("Resend cooldown not claimed or account ineligible");
    this.name = "ResendCooldownNotClaimedError";
  }
}

export async function claimVerificationResendAndCreateToken(params: {
  userId: string;
  cutoffTime: Date;
  now: Date;
  tokenHash: string;
  expiresAt: Date;
}): Promise<boolean> {
  try {
    return await prisma.$transaction(async (tx) => {
      // 1. Canonical lock order: lock EmailVerificationToken rows FIRST
      //    (matches verifyUserEmailTransaction() to prevent PostgreSQL lock-order deadlocks).
      await tx.emailVerificationToken.updateMany({
        where: {
          userId: params.userId,
          usedAt: null,
        },
        data: {
          usedAt: params.now,
        },
      });

      // 2. Conditionally claim the resend cooldown on User SECOND.
      const result = await tx.user.updateMany({
        where: {
          id: params.userId,
          emailVerifiedAt: null,
          OR: [
            { emailVerificationLastSentAt: null },
            { emailVerificationLastSentAt: { lte: params.cutoffTime } },
          ],
        },
        data: {
          emailVerificationLastSentAt: params.now,
        },
      });

      // Roll back step 1 token invalidation if user is ineligible or inside cooldown.
      if (result.count !== 1) {
        throw new ResendCooldownNotClaimedError();
      }

      // 3. Persist new token only after cooldown claim succeeds.
      await tx.emailVerificationToken.create({
        data: {
          tokenHash: params.tokenHash,
          expiresAt: params.expiresAt,
          userId: params.userId,
        },
      });

      return true;
    });
  } catch (error) {
    if (error instanceof ResendCooldownNotClaimedError) {
      return false;
    }
    throw error;
  }
}

export class PasswordResetTokenConsumptionError extends Error {
  constructor(
    message: string = "Invalid, expired, or already used password reset token"
  ) {
    super(message);
    this.name = "PasswordResetTokenConsumptionError";
  }
}

export interface PasswordResetTokenWithUser {
  id: string;
  tokenHash: string;
  expiresAt: Date;
  usedAt: Date | null;
  userId: string;
  createdAt: Date;
  user: SafeUser;
}

export async function createPasswordResetToken(data: {
  tokenHash: string;
  expiresAt: Date;
  userId: string;
}) {
  return prisma.passwordResetToken.create({
    data,
  });
}

export async function findPasswordResetTokenByHash(
  tokenHash: string
): Promise<PasswordResetTokenWithUser | null> {
  return prisma.passwordResetToken.findUnique({
    where: { tokenHash },
    select: {
      id: true,
      tokenHash: true,
      expiresAt: true,
      usedAt: true,
      userId: true,
      createdAt: true,
      user: {
        select: {
          id: true,
          name: true,
          email: true,
          emailVerifiedAt: true,
          createdAt: true,
        },
      },
    },
  });
}

export async function invalidateUserPasswordResetTokens(
  userId: string,
  now: Date = new Date()
): Promise<number> {
  const result = await prisma.passwordResetToken.updateMany({
    where: {
      userId,
      usedAt: null,
    },
    data: {
      usedAt: now,
    },
  });

  return result.count;
}

async function consumePasswordResetTokenInTx(
  tx: Prisma.TransactionClient,
  params: {
    tokenId: string;
    userId: string;
    consumedAt: Date;
  }
): Promise<void> {
  const result = await tx.passwordResetToken.updateMany({
    where: {
      id: params.tokenId,
      userId: params.userId,
      usedAt: null,
      expiresAt: { gt: params.consumedAt },
    },
    data: {
      usedAt: params.consumedAt,
    },
  });

  if (result.count !== 1) {
    throw new PasswordResetTokenConsumptionError(
      "Password reset token is invalid, expired, or has already been used"
    );
  }
}

/**
 * Atomically consumes a password reset token inside a Prisma transaction.
 *
 * Canonical lock order for PasswordResetToken + User transactions (Milestones 4C/4D):
 * PasswordResetToken rows MUST be locked FIRST, followed by User row SECOND.
 * Keeping this order across both token issuance/invalidation and password reset
 * execution prevents PostgreSQL lock-order deadlocks (40P01).
 */
export async function consumePasswordResetTokenTransaction(params: {
  tokenId: string;
  userId: string;
  consumedAt: Date;
}): Promise<boolean> {
  return prisma.$transaction(async (tx) => {
    await consumePasswordResetTokenInTx(tx, params);
    return true;
  });
}

/**
 * Atomically consumes the password reset token, updates User.passwordHash,
 * and revokes all active RefreshSession rows for the user in one transaction.
 *
 * Lock order: PasswordResetToken -> User (FOR NO KEY UPDATE on passwordHash) -> RefreshSession.
 */
export async function resetPasswordTransaction(params: {
  tokenId: string;
  userId: string;
  passwordHash: string;
  consumedAt: Date;
}): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await consumePasswordResetTokenInTx(tx, {
      tokenId: params.tokenId,
      userId: params.userId,
      consumedAt: params.consumedAt,
    });

    await tx.user.update({
      where: { id: params.userId },
      data: { passwordHash: params.passwordHash },
    });

    await tx.refreshSession.updateMany({
      where: {
        userId: params.userId,
        revokedAt: null,
      },
      data: {
        revokedAt: params.consumedAt,
      },
    });
  });
}

export interface UserForPasswordReset {
  id: string;
  name: string;
  email: string;
}

export async function findUserForPasswordReset(
  email: string
): Promise<UserForPasswordReset | null> {
  return prisma.user.findUnique({
    where: { email },
    select: {
      id: true,
      name: true,
      email: true,
    },
  });
}

/**
 * Atomically invalidates prior unused password reset tokens for the user
 * and persists a fresh hashed token in a single transaction.
 */
export async function issuePasswordResetTokenTransaction(params: {
  userId: string;
  now: Date;
  tokenHash: string;
  expiresAt: Date;
}): Promise<void> {
  await prisma.$transaction(async (tx) => {
    await tx.passwordResetToken.updateMany({
      where: {
        userId: params.userId,
        usedAt: null,
      },
      data: {
        usedAt: params.now,
      },
    });

    await tx.passwordResetToken.create({
      data: {
        tokenHash: params.tokenHash,
        expiresAt: params.expiresAt,
        userId: params.userId,
      },
    });
  });
}



