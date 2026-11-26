import type { Request, Response, NextFunction } from "express";
import * as authService from "./auth.service.js";
import { HttpError } from "../../middleware/error-handler.js";

export async function register(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const { user, emailSent } = await authService.register(req.body);
    res.status(201).json({
      success: true,
      message: emailSent
        ? "Account created successfully. A verification email has been sent."
        : "Account created successfully, but the verification email could not be sent at this time.",
      data: { user },
    });
  } catch (error) {
    next(error);
  }
}


export async function login(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const data = await authService.login(req.body);
    res.status(200).json({
      success: true,
      message: "Login successful",
      data,
    });
  } catch (error) {
    next(error);
  }
}

export async function refresh(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const data = await authService.refresh(req.body);
    res.status(200).json({
      success: true,
      message: "Token refreshed successfully",
      data,
    });
  } catch (error) {
    next(error);
  }
}

export async function getMe(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    if (!req.user?.id) {
      throw new HttpError("Unauthorized", 401);
    }
    const user = await authService.getCurrentUser(req.user.id);
    res.status(200).json({
      success: true,
      data: { user },
    });
  } catch (error) {
    next(error);
  }
}

export async function logout(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    await authService.logout(req.body);
    res.status(200).json({
      success: true,
      message: "Logged out successfully",
    });
  } catch (error) {
    next(error);
  }
}

export async function verifyEmail(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    const result = await authService.verifyEmail(req.body.token);
    res.status(200).json({
      success: true,
      message: result.alreadyVerified
        ? "Email is already verified"
        : "Email verified successfully",
    });
  } catch (error) {
    next(error);
  }
}

export function renderVerifyEmailPage(
  req: Request,
  res: Response
): void {
  const token = req.query.token as string;
  const safeTokenJson = JSON.stringify(token).replace(/</g, "\\u003c");

  res.setHeader("Cache-Control", "no-store, no-cache, must-revalidate");
  res.setHeader("Pragma", "no-cache");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'"
  );
  res.setHeader("Content-Type", "text/html; charset=utf-8");

  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <title>Verify Email - TaskFlow</title>
  <style>
    body {
      font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Helvetica, Arial, sans-serif;
      line-height: 1.6;
      color: #1f2937;
      background-color: #f3f4f6;
      margin: 0;
      padding: 20px;
      display: flex;
      justify-content: center;
      align-items: center;
      min-height: 100vh;
      box-sizing: border-box;
    }
    .card {
      background: #ffffff;
      max-width: 440px;
      width: 100%;
      border-radius: 12px;
      box-shadow: 0 10px 15px -3px rgba(0, 0, 0, 0.1), 0 4px 6px -2px rgba(0, 0, 0, 0.05);
      padding: 32px;
      text-align: center;
    }
    .logo {
      font-size: 28px;
      font-weight: 700;
      color: #2563eb;
      margin-bottom: 12px;
    }
    h1 {
      font-size: 20px;
      font-weight: 600;
      color: #111827;
      margin: 0 0 12px 0;
    }
    p {
      color: #4b5563;
      font-size: 14px;
      margin: 0 0 24px 0;
    }
    button {
      background-color: #2563eb;
      color: #ffffff;
      border: none;
      padding: 12px 28px;
      font-size: 16px;
      font-weight: 600;
      border-radius: 8px;
      cursor: pointer;
      width: 100%;
      transition: background-color 0.15s ease-in-out;
    }
    button:hover:not(:disabled) {
      background-color: #1d4ed8;
    }
    button:disabled {
      opacity: 0.6;
      cursor: not-allowed;
    }
    .feedback {
      margin-top: 20px;
      padding: 12px;
      border-radius: 6px;
      font-size: 14px;
      display: none;
    }
    .feedback.success {
      display: block;
      background-color: #ecfdf5;
      color: #065f46;
      border: 1px solid #a7f3d0;
    }
    .feedback.error {
      display: block;
      background-color: #fef2f2;
      color: #991b1b;
      border: 1px solid #fecaca;
    }
  </style>
</head>
<body>
  <div class="card">
    <div class="logo">TaskFlow</div>
    <h1>Confirm Email Verification</h1>
    <p>Click the button below to confirm and activate your TaskFlow account.</p>
    <button id="verifyBtn" type="button">Verify Email</button>
    <div id="feedback" class="feedback"></div>
  </div>
  <script>
    (function() {
      var token = ${safeTokenJson};
      var btn = document.getElementById('verifyBtn');
      var feedback = document.getElementById('feedback');

      btn.addEventListener('click', function() {
        btn.disabled = true;
        btn.textContent = 'Verifying...';
        feedback.className = 'feedback';
        feedback.style.display = 'none';

        fetch('/api/v1/auth/verify-email', {
          method: 'POST',
          headers: {
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({ token: token })
        })
        .then(function(res) {
          return res.json().then(function(data) {
            return { ok: res.ok, data: data };
          });
        })
        .then(function(result) {
          if (result.ok) {
            btn.style.display = 'none';
            feedback.className = 'feedback success';
            feedback.textContent = result.data.message || 'Email verified successfully! You can now log in to the TaskFlow app.';
          } else {
            btn.disabled = false;
            btn.textContent = 'Verify Email';
            feedback.className = 'feedback error';
            feedback.textContent = result.data.message || 'Verification failed. The link may be invalid or expired.';
          }
        })
        .catch(function() {
          btn.disabled = false;
          btn.textContent = 'Verify Email';
          feedback.className = 'feedback error';
          feedback.textContent = 'A network error occurred. Please try again.';
        });
      });
    })();
  </script>
</body>
</html>`;

  res.send(html);
}

export async function resendVerification(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    await authService.resendVerification(req.body);
    res.status(200).json({
      success: true,
      message:
        "If an unverified account exists for this email, a verification email will be sent.",
    });
  } catch (error) {
    next(error);
  }
}

export async function forgotPassword(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    await authService.forgotPassword(req.body);
    res.status(200).json({
      success: true,
      message:
        "If an account exists for this email, a password reset email will be sent.",
    });
  } catch (error) {
    next(error);
  }
}

export async function resetPassword(
  req: Request,
  res: Response,
  next: NextFunction
): Promise<void> {
  try {
    await authService.resetPassword(req.body);
    res.status(200).json({
      success: true,
      message: "Password has been reset successfully",
    });
  } catch (error) {
    next(error);
  }
}




