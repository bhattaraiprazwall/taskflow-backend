import argon2 from "argon2";
import * as authRepository from "./auth.repository.js";
import type {
  RegisterInput,
  LoginInput,
  RefreshInput,
  LogoutInput,
  ResendVerificationInput,
  ForgotPasswordInput,
  ResetPasswordInput,
} from "./auth.schema.js";
import type { SafeUser } from "./auth.repository.js";
import { HttpError } from "../../middleware/error-handler.js";
import { Prisma } from "../../generated/prisma/client.js";
import {
  generateAccessToken,
  generateRefreshToken,
  generateEmailVerificationToken,
  generatePasswordResetToken,
  hashToken,
} from "../../utils/token.js";
import { env } from "../../config/env.js";
import {
  sendVerificationEmail,
  sendPasswordResetEmail,
} from "./auth.email.js";

export interface RegisterResult {
  user: SafeUser;
  emailSent: boolean;
}

export async function register(input: RegisterInput): Promise<RegisterResult> {
  const existingUser = await authRepository.findUserByEmail(input.email);
  if (existingUser) {
    throw new HttpError("Email is already registered", 409);
  }

  const passwordHash = await argon2.hash(input.password, {
    type: argon2.argon2id,
  });

  const { rawToken, tokenHash } = generateEmailVerificationToken();
  const expiresAt = new Date(
    Date.now() + env.EMAIL_VERIFICATION_TOKEN_TTL_HOURS * 60 * 60 * 1000
  );

  let user: SafeUser;
  try {
    user = await authRepository.createUserWithVerificationToken({
      name: input.name,
      email: input.email,
      passwordHash,
      tokenHash,
      expiresAt,
    });
  } catch (error) {
    // Handle database unique-constraint race condition (e.g. concurrent registration with same email)
    if (
      error instanceof Prisma.PrismaClientKnownRequestError &&
      error.code === "P2002"
    ) {
      throw new HttpError("Email is already registered", 409);
    }
    throw error;
  }

  let emailSent = false;
  try {
    await sendVerificationEmail(user.email, user.name, rawToken);
    emailSent = true;
  } catch (_emailError) {
    // Graceful degradation: do not delete or roll back the user or token.
    emailSent = false;
  }

  return { user, emailSent };
}


export interface LoginResult {
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
  user: SafeUser;
}

const DUMMY_PASSWORD_HASH_PROMISE = argon2.hash("dummy-timing-guard", {
  type: argon2.argon2id,
});

export async function login(input: LoginInput): Promise<LoginResult> {
  const user = await authRepository.findUserWithPasswordByEmail(input.email);
  if (!user) {
    // Perform equivalent Argon2id work to mitigate user-enumeration timing side-channels.
    await argon2.verify(await DUMMY_PASSWORD_HASH_PROMISE, input.password);
    throw new HttpError("Invalid email or password", 401);
  }

  const isPasswordValid = await argon2.verify(user.passwordHash, input.password);
  if (!isPasswordValid) {
    throw new HttpError("Invalid email or password", 401);
  }

  const accessToken = generateAccessToken(user.id);
  const { rawToken, tokenHash } = generateRefreshToken();

  const expiresAt = new Date(
    Date.now() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000
  );

  await authRepository.createRefreshSession({
    tokenHash,
    expiresAt,
    userId: user.id,
  });

  const { passwordHash: _, ...safeUser } = user;

  return {
    accessToken,
    refreshToken: rawToken,
    tokenType: "Bearer",
    expiresIn: env.ACCESS_TOKEN_TTL_SECONDS,
    user: safeUser,
  };
}

export interface RefreshResult {
  accessToken: string;
  refreshToken: string;
  tokenType: string;
  expiresIn: number;
}

export async function refresh(input: RefreshInput): Promise<RefreshResult> {
  const tokenHash = hashToken(input.refreshToken);
  const session = await authRepository.findRefreshSessionByTokenHash(tokenHash);

  if (!session) {
    throw new HttpError("Invalid or expired refresh token", 401);
  }

  const now = new Date();
  if (session.revokedAt !== null || session.expiresAt <= now) {
    throw new HttpError("Invalid or expired refresh token", 401);
  }

  const { rawToken, tokenHash: newRefreshTokenHash } = generateRefreshToken();
  const newExpiresAt = new Date(
    now.getTime() + env.REFRESH_TOKEN_TTL_DAYS * 24 * 60 * 60 * 1000
  );

  const rotated = await authRepository.rotateRefreshSession({
    sessionId: session.id,
    now,
    newSession: {
      tokenHash: newRefreshTokenHash,
      expiresAt: newExpiresAt,
      userId: session.userId,
    },
  });

  if (!rotated) {
    throw new HttpError("Invalid or expired refresh token", 401);
  }

  const accessToken = generateAccessToken(session.userId);

  return {
    accessToken,
    refreshToken: rawToken,
    tokenType: "Bearer",
    expiresIn: env.ACCESS_TOKEN_TTL_SECONDS,
  };
}

export async function getCurrentUser(userId: string): Promise<SafeUser> {
  const user = await authRepository.findUserById(userId);
  if (!user) {
    throw new HttpError("User not found or deactivated", 401);
  }
  return user;
}

export async function logout(input: LogoutInput): Promise<void> {
  const tokenHash = hashToken(input.refreshToken);
  await authRepository.revokeRefreshSessionByTokenHash(tokenHash);
}

export interface VerifyEmailResult {
  alreadyVerified: boolean;
}

export async function verifyEmail(rawToken: string): Promise<VerifyEmailResult> {
  const tokenHash = hashToken(rawToken);
  const tokenRecord = await authRepository.findEmailVerificationTokenByHash(tokenHash);

  if (!tokenRecord) {
    throw new HttpError("Invalid or expired verification token", 400);
  }

  if (tokenRecord.usedAt !== null) {
    throw new HttpError("Invalid or expired verification token", 400);
  }

  const now = new Date();
  if (tokenRecord.expiresAt <= now) {
    throw new HttpError("Invalid or expired verification token", 400);
  }

  if (tokenRecord.user.emailVerifiedAt !== null) {
    return { alreadyVerified: true };
  }

  try {
    await authRepository.verifyUserEmailTransaction({
      tokenId: tokenRecord.id,
      userId: tokenRecord.userId,
      verifiedAt: now,
    });
  } catch (error) {
    if (error instanceof authRepository.TokenConsumptionError) {
      throw new HttpError("Invalid or expired verification token", 400);
    }
    throw error;
  }

  return { alreadyVerified: false };
}

export async function resendVerification(
  input: ResendVerificationInput
): Promise<void> {
  let user: authRepository.UserForVerificationResend | null;
  try {
    user = await authRepository.findUserForVerificationResend(input.email);
  } catch (error) {
    console.error(
      "Resend verification user lookup failed:",
      error instanceof Error ? error.message : "Unknown database error"
    );
    throw new HttpError("Internal server error", 500);
  }

  if (!user || user.emailVerifiedAt !== null) {
    return;
  }

  const now = new Date();
  const cutoffTime = new Date(
    now.getTime() - env.EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS * 1000
  );

  const { rawToken, tokenHash } = generateEmailVerificationToken();
  const expiresAt = new Date(
    now.getTime() + env.EMAIL_VERIFICATION_TOKEN_TTL_HOURS * 60 * 60 * 1000
  );

  let claimed: boolean;
  try {
    claimed = await authRepository.claimVerificationResendAndCreateToken({
      userId: user.id,
      cutoffTime,
      now,
      tokenHash,
      expiresAt,
    });
  } catch (error) {
    // Mask raw database/Prisma error details from API responses regardless of NODE_ENV.
    console.error(
      "Resend verification transaction failed:",
      error instanceof Error ? error.message : "Unknown database error"
    );
    throw new HttpError("Internal server error", 500);
  }

  if (!claimed) {
    return;
  }

  try {
    await sendVerificationEmail(user.email, user.name, rawToken);
  } catch (_emailError) {
    // Keep newly persisted token and cooldown.
    // Safe error swallowing; retryable after cooldown expires.
  }
}

export async function forgotPassword(
  input: ForgotPasswordInput
): Promise<void> {
  let user: authRepository.UserForPasswordReset | null;
  try {
    user = await authRepository.findUserForPasswordReset(input.email);
  } catch (error) {
    console.error(
      "Forgot password user lookup failed:",
      error instanceof Error ? error.name : "DatabaseError"
    );
    throw new HttpError("Internal server error", 500);
  }

  if (!user) {
    return;
  }

  const now = new Date();
  const { rawToken, tokenHash } = generatePasswordResetToken();
  const expiresAt = new Date(
    now.getTime() + env.PASSWORD_RESET_TOKEN_TTL_MINUTES * 60 * 1000
  );

  try {
    await authRepository.issuePasswordResetTokenTransaction({
      userId: user.id,
      now,
      tokenHash,
      expiresAt,
    });
  } catch (error) {
    console.error(
      "Forgot password token issuance failed:",
      error instanceof Error ? error.name : "DatabaseError"
    );
    throw new HttpError("Internal server error", 500);
  }

  try {
    await sendPasswordResetEmail(user.email, user.name, rawToken);
  } catch (_emailError) {
    // Graceful degradation: keep persisted token; never expose SMTP or config failures.
  }
}

export async function resetPassword(input: ResetPasswordInput): Promise<void> {
  const tokenHash = hashToken(input.token);

  let tokenRecord: authRepository.PasswordResetTokenWithUser | null;
  try {
    tokenRecord = await authRepository.findPasswordResetTokenByHash(tokenHash);
  } catch (error) {
    console.error(
      "Reset password token lookup failed:",
      error instanceof Error ? error.name : "DatabaseError"
    );
    throw new HttpError("Internal server error", 500);
  }

  const now = new Date();
  if (
    !tokenRecord ||
    tokenRecord.usedAt !== null ||
    tokenRecord.expiresAt <= now
  ) {
    throw new HttpError("Invalid or expired password reset token", 400);
  }

  const passwordHash = await argon2.hash(input.newPassword, {
    type: argon2.argon2id,
  });

  try {
    await authRepository.resetPasswordTransaction({
      tokenId: tokenRecord.id,
      userId: tokenRecord.userId,
      passwordHash,
      consumedAt: now,
    });
  } catch (error) {
    if (error instanceof authRepository.PasswordResetTokenConsumptionError) {
      throw new HttpError("Invalid or expired password reset token", 400);
    }
    console.error(
      "Reset password transaction failed:",
      error instanceof Error ? error.name : "DatabaseError"
    );
    throw new HttpError("Internal server error", 500);
  }
}



