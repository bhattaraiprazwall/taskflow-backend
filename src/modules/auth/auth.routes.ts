import { Router } from "express";
import { validateBody, validateQuery } from "../../middleware/validate.js";
import { authenticate } from "../../middleware/authenticate.js";
import {
  resendRateLimiter,
  forgotPasswordRateLimiter,
  loginRateLimiter,
  registerRateLimiter,
  resetPasswordRateLimiter,
  sessionTokenRateLimiter,
  verifyEmailRateLimiter,
} from "../../middleware/rate-limiter.js";
import {
  registerSchema,
  loginSchema,
  refreshSchema,
  logoutSchema,
  verifyEmailSchema,
  verifyEmailQuerySchema,
  resendVerificationSchema,
  forgotPasswordSchema,
  resetPasswordSchema,
} from "./auth.schema.js";
import * as authController from "./auth.controller.js";

const router = Router();

router.post(
  "/register",
  registerRateLimiter,
  validateBody(registerSchema),
  authController.register
);
router.post(
  "/login",
  loginRateLimiter,
  validateBody(loginSchema),
  authController.login
);
router.post(
  "/refresh",
  sessionTokenRateLimiter,
  validateBody(refreshSchema),
  authController.refresh
);
router.post(
  "/logout",
  sessionTokenRateLimiter,
  validateBody(logoutSchema),
  authController.logout
);
router.post(
  "/verify-email",
  verifyEmailRateLimiter,
  validateBody(verifyEmailSchema),
  authController.verifyEmail
);
router.get(
  "/verify-email",
  validateQuery(verifyEmailQuerySchema),
  authController.renderVerifyEmailPage
);
router.post(
  "/resend-verification",
  resendRateLimiter,
  validateBody(resendVerificationSchema),
  authController.resendVerification
);
router.post(
  "/forgot-password",
  forgotPasswordRateLimiter,
  validateBody(forgotPasswordSchema),
  authController.forgotPassword
);
router.post(
  "/reset-password",
  resetPasswordRateLimiter,
  validateBody(resetPasswordSchema),
  authController.resetPassword
);
router.get("/me", authenticate, authController.getMe);

export const authRoutes = router;
