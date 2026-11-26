import { verifyEmailConnection, closeTransporter } from "../src/lib/mailer.js";
import { sendEmail } from "../src/services/email.service.js";
import { env, validateSmtpConfig } from "../src/config/env.js";

function maskEmail(email: string): string {
  const [localPart, domain] = email.split("@");
  if (!localPart || !domain) return "***";
  if (localPart.length <= 2) {
    return `${localPart[0]}***@${domain}`;
  }
  return `${localPart.slice(0, 2)}***${localPart.slice(-1)}@${domain}`;
}

async function main() {
  console.log("=== TaskFlow Email Service Verification ===");

  try {
    validateSmtpConfig();
  } catch (_configError) {
    console.error(
      "⚠️  SMTP configuration is incomplete in .env. To enable email features, configure:\n" +
        "   SMTP_USER=your_email@gmail.com\n" +
        "   SMTP_PASS=your_16_char_app_password\n" +
        "   (Optionally SMTP_HOST, SMTP_PORT, SMTP_SECURE, EMAIL_FROM)"
    );
    process.exit(1);
  }

  const maskedUser = env.SMTP_USER ? maskEmail(env.SMTP_USER) : "Not configured";

  console.log(`SMTP Host: ${env.SMTP_HOST}`);
  console.log(`SMTP Port: ${env.SMTP_PORT}`);
  console.log(`SMTP Secure: ${env.SMTP_SECURE}`);
  console.log(`SMTP User: ${maskedUser}`);

  try {
    console.log("\n1. Verifying SMTP connection handshake...");
    await verifyEmailConnection();
    console.log("✅ SMTP connection verified successfully!");

    const recipient = process.argv[2];
    if (recipient) {
      console.log(`\n2. Sending test email to ${maskEmail(recipient)}...`);
      const result = await sendEmail({
        to: recipient,
        subject: "TaskFlow SMTP Test Email",
        text: "This is a test email sent from the TaskFlow backend.",
        html: "<p>This is a <strong>test email</strong> sent from the <strong>TaskFlow</strong> backend.</p>",
      });
      console.log(`✅ Test email delivered successfully! Message ID: ${result.messageId}`);
    } else {
      console.log("\n💡 Note: No recipient email provided. To send a live test email, run:");
      console.log("   pnpm exec tsx scripts/verify-email.ts your_email@example.com");
    }
  } catch (error) {
    const sanitizedMessage =
      error instanceof Error ? error.message : "SMTP operation failed";
    console.error("❌ Email verification failed:", sanitizedMessage);
    process.exit(1);
  } finally {
    await closeTransporter();
  }
}

main().catch((_err) => {
  console.error("Fatal error: Email verification encountered an unexpected failure");
  process.exit(1);
});
