import { env } from "../../config/env.js";
import { sendEmail } from "../../services/email.service.js";
import type { SendEmailOptions, SendEmailResult } from "../../services/email.service.js";

export function escapeHtml(str: string): string {
  return str
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

export function buildVerificationUrl(rawToken: string, baseUrl?: string): string {
  const base = baseUrl || env.APP_BASE_URL;
  const url = new URL("/api/v1/auth/verify-email", base);
  url.searchParams.set("token", rawToken);
  return url.toString();
}

export function buildPasswordResetUrl(rawToken: string, baseUrl?: string): string {
  const base = baseUrl !== undefined ? baseUrl : env.PASSWORD_RESET_DEEP_LINK_BASE;
  if (!base || base.trim() === "") {
    throw new Error(
      "Password reset deep link base URL is not configured: PASSWORD_RESET_DEEP_LINK_BASE must be set"
    );
  }

  let url: URL;
  try {
    url = new URL(base);
  } catch {
    throw new Error("Invalid password reset deep link base URL configuration");
  }

  url.searchParams.set("token", rawToken);
  return url.toString();
}

export interface VerificationEmailContent {
  subject: string;
  text: string;
  html: string;
}

export type PasswordResetEmailContent = VerificationEmailContent;

export function renderVerificationEmail(
  name: string,
  verificationUrl: string,
  ttlHours: number = env.EMAIL_VERIFICATION_TOKEN_TTL_HOURS
): VerificationEmailContent {
  const safeName = escapeHtml(name.trim());
  const safeUrl = escapeHtml(verificationUrl);
  const hourText = ttlHours === 1 ? "1 hour" : `${ttlHours} hours`;

  const subject = "Verify your TaskFlow email address";

  const text = `Hi ${name.trim()},

Thank you for signing up for TaskFlow! Please verify your email address to complete your account setup.

Verify your email by clicking the following link or pasting it into your browser:
${verificationUrl}

This link will expire in ${hourText}.

If you did not create a TaskFlow account, you can safely ignore this email.

Best regards,
The TaskFlow Team`;

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Verify your email address</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.6;
      color: #333333;
      margin: 0;
      padding: 0;
      background-color: #f4f6f8;
    }
    .container {
      max-width: 600px;
      margin: 40px auto;
      background: #ffffff;
      border-radius: 8px;
      overflow: hidden;
      box-shadow: 0 4px 6px rgba(0, 0, 0, 0.05);
    }
    .header {
      background-color: #2563eb;
      padding: 24px;
      text-align: center;
      color: #ffffff;
    }
    .header h1 {
      margin: 0;
      font-size: 24px;
      font-weight: 600;
    }
    .content {
      padding: 32px 24px;
    }
    .button-container {
      text-align: center;
      margin: 32px 0;
    }
    .button {
      display: inline-block;
      background-color: #2563eb;
      color: #ffffff !important;
      text-decoration: none;
      padding: 12px 32px;
      border-radius: 6px;
      font-weight: 600;
      font-size: 16px;
    }
    .fallback {
      margin-top: 24px;
      padding-top: 16px;
      border-top: 1px solid #e5e7eb;
      font-size: 13px;
      color: #6b7280;
      word-break: break-all;
    }
    .footer {
      background-color: #f9fafb;
      padding: 16px 24px;
      text-align: center;
      font-size: 12px;
      color: #9ca3af;
      border-top: 1px solid #e5e7eb;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>TaskFlow</h1>
    </div>
    <div class="content">
      <p>Hi ${safeName},</p>
      <p>Thank you for signing up for TaskFlow! Please verify your email address to complete your account setup and activate your account.</p>
      <div class="button-container">
        <a href="${safeUrl}" class="button" target="_blank" rel="noopener noreferrer">Verify Email</a>
      </div>
      <p>This verification link will expire in <strong>${hourText}</strong>.</p>
      <div class="fallback">
        <p>If the button above does not work, copy and paste the following link into your web browser:</p>
        <p><a href="${safeUrl}">${safeUrl}</a></p>
      </div>
    </div>
    <div class="footer">
      <p>If you did not create an account with TaskFlow, please disregard this email.</p>
      <p>&copy; ${new Date().getFullYear()} TaskFlow. All rights reserved.</p>
    </div>
  </div>
</body>
</html>`;

  return { subject, text, html };
}

export async function sendVerificationEmail(
  to: string,
  name: string,
  rawToken: string,
  mailer: (options: SendEmailOptions) => Promise<SendEmailResult> = sendEmail
): Promise<void> {
  const verificationUrl = buildVerificationUrl(rawToken);
  const { subject, text, html } = renderVerificationEmail(name, verificationUrl);

  await mailer({
    to,
    subject,
    text,
    html,
  });
}

export function renderPasswordResetEmail(
  name: string,
  resetUrl: string,
  ttlMinutes: number = env.PASSWORD_RESET_TOKEN_TTL_MINUTES
): PasswordResetEmailContent {
  const trimmedName = name.trim();
  const safeName = escapeHtml(trimmedName);
  const safeUrl = escapeHtml(resetUrl);
  const minuteText = ttlMinutes === 1 ? "1 minute" : `${ttlMinutes} minutes`;

  const subject = "Reset your TaskFlow password";

  const text = `Hi ${trimmedName},

We received a request to reset the password for your TaskFlow account.

Reset your password by clicking the following link or pasting it into your browser:
${resetUrl}

This link will expire in ${minuteText}.

For your security, never share this link with anyone. TaskFlow will never ask you for this link.

If you did not request a password reset, you can safely ignore this email and your password will remain unchanged.

Best regards,
The TaskFlow Team`;

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Reset your password</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.6;
      color: #333333;
      margin: 0;
      padding: 0;
      background-color: #f4f6f8;
    }
    .container {
      max-width: 600px;
      margin: 40px auto;
      background: #ffffff;
      border-radius: 8px;
      overflow: hidden;
      box-shadow: 0 4px 6px rgba(0, 0, 0, 0.05);
    }
    .header {
      background-color: #2563eb;
      padding: 24px;
      text-align: center;
      color: #ffffff;
    }
    .header h1 {
      margin: 0;
      font-size: 24px;
      font-weight: 600;
    }
    .content {
      padding: 32px 24px;
    }
    .button-container {
      text-align: center;
      margin: 32px 0;
    }
    .button {
      display: inline-block;
      background-color: #2563eb;
      color: #ffffff !important;
      text-decoration: none;
      padding: 12px 32px;
      border-radius: 6px;
      font-weight: 600;
      font-size: 16px;
    }
    .security-note {
      background-color: #fef3c7;
      border: 1px solid #fcd34d;
      color: #92400e;
      padding: 12px 16px;
      border-radius: 6px;
      font-size: 13px;
      margin: 20px 0;
    }
    .fallback {
      margin-top: 24px;
      padding-top: 16px;
      border-top: 1px solid #e5e7eb;
      font-size: 13px;
      color: #6b7280;
      word-break: break-all;
    }
    .footer {
      background-color: #f9fafb;
      padding: 16px 24px;
      text-align: center;
      font-size: 12px;
      color: #9ca3af;
      border-top: 1px solid #e5e7eb;
    }
  </style>
</head>
<body>
  <div class="container">
    <div class="header">
      <h1>TaskFlow</h1>
    </div>
    <div class="content">
      <p>Hi ${safeName},</p>
      <p>We received a request to reset the password for your TaskFlow account. Click the button below to choose a new password.</p>
      <div class="button-container">
        <a href="${safeUrl}" class="button" target="_blank" rel="noopener noreferrer">Reset Password</a>
      </div>
      <p>This password reset link will expire in <strong>${minuteText}</strong>.</p>
      <div class="security-note">
        <strong>Security warning:</strong> Never share this link with anyone. TaskFlow will never ask you for your reset link or password.
      </div>
      <div class="fallback">
        <p>If the button above does not work, copy and paste the following link into your web browser:</p>
        <p><a href="${safeUrl}">${safeUrl}</a></p>
      </div>
    </div>
    <div class="footer">
      <p>If you did not request a password reset, you can safely ignore this email and your password will remain unchanged.</p>
      <p>&copy; ${new Date().getFullYear()} TaskFlow. All rights reserved.</p>
    </div>
  </div>
</body>
</html>`;

  return { subject, text, html };
}

export async function sendPasswordResetEmail(
  to: string,
  name: string,
  rawToken: string,
  mailer: (options: SendEmailOptions) => Promise<SendEmailResult> = sendEmail,
  deepLinkBase?: string
): Promise<void> {
  const resetUrl = buildPasswordResetUrl(rawToken, deepLinkBase);
  const { subject, text, html } = renderPasswordResetEmail(name, resetUrl);

  await mailer({
    to,
    subject,
    text,
    html,
  });
}
