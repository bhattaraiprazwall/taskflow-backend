import nodemailer from "nodemailer";
import type { Transporter } from "nodemailer";
import { validateSmtpConfig } from "../config/env.js";

let cachedTransporter: Transporter | null = null;

export function getTransporter(): Transporter {
  if (cachedTransporter) {
    return cachedTransporter;
  }

  const config = validateSmtpConfig();

  cachedTransporter = nodemailer.createTransport({
    host: config.host,
    port: config.port,
    secure: config.secure,
    auth: {
      user: config.user,
      pass: config.pass,
    },
    pool: true,
    maxConnections: 5,
    maxMessages: 100,
  });

  return cachedTransporter;
}

export async function verifyEmailConnection(): Promise<boolean> {
  const transporter = getTransporter();
  try {
    await transporter.verify();
    return true;
  } catch (_error) {
    throw new Error(
      "SMTP connection verification failed. Please check host, port, and credentials."
    );
  }
}

export async function closeTransporter(): Promise<void> {
  if (cachedTransporter) {
    cachedTransporter.close();
    cachedTransporter = null;
  }
}

export function setTransporter(transporter: Transporter | null): void {
  cachedTransporter = transporter;
}

