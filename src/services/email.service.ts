import { getTransporter } from "../lib/mailer.js";
import { validateSmtpConfig } from "../config/env.js";

export interface SendEmailOptions {
  to: string;
  subject: string;
  text: string;
  html?: string;
}

export interface SendEmailResult {
  messageId: string;
  accepted: string[];
  rejected: string[];
}

export async function sendEmail(
  options: SendEmailOptions
): Promise<SendEmailResult> {
  const config = validateSmtpConfig();
  const transporter = getTransporter();

  let info;
  try {
    info = await transporter.sendMail({
      from: config.from,
      to: options.to,
      subject: options.subject,
      text: options.text,
      html: options.html,
    });
  } catch (_error) {
    throw new Error(
      "Email delivery failed. Please check SMTP service availability and settings."
    );
  }

  if (!info.accepted || info.accepted.length === 0) {
    throw new Error("Email was not accepted by the SMTP server.");
  }

  return {
    messageId: info.messageId,
    accepted: info.accepted.map(String),
    rejected: (info.rejected || []).map(String),
  };
}
