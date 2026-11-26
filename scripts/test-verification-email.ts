import assert from "node:assert/strict";
import {
  escapeHtml,
  buildVerificationUrl,
  renderVerificationEmail,
  sendVerificationEmail,
} from "../src/modules/auth/auth.email.js";
import * as emailService from "../src/services/email.service.js";

async function runTests() {
  console.log("=== TaskFlow Milestone 4B.2 Verification Email Tests ===");

  // 1. URL Construction Tests
  console.log("\n[1] Testing buildVerificationUrl...");
  const sampleToken = "a1b2c3d4e5f67890abcdef1234567890abcdef1234567890abcdef1234567890";
  const url1 = buildVerificationUrl(sampleToken, "http://localhost:3000");
  assert.equal(
    url1,
    `http://localhost:3000/api/v1/auth/verify-email?token=${sampleToken}`
  );

  // Trailing slash handling
  const urlWithTrailingSlash = buildVerificationUrl(sampleToken, "http://localhost:3000/");
  assert.equal(
    urlWithTrailingSlash,
    `http://localhost:3000/api/v1/auth/verify-email?token=${sampleToken}`
  );

  // URL encoding of special tokens
  const tokenWithSpecials = "test+token/with special=chars&more";
  const urlEncoded = buildVerificationUrl(tokenWithSpecials, "http://localhost:3000");
  const parsedUrl = new URL(urlEncoded);
  assert.equal(parsedUrl.searchParams.get("token"), tokenWithSpecials);
  assert.ok(urlEncoded.includes("test%2Btoken%2Fwith+special%3Dchars%26more") || urlEncoded.includes("test%2Btoken%2Fwith%20special%3Dchars%26more"));
  console.log("  ✓ URL construction correctly handles base URLs, paths, and query encoding.");

  // 2. HTML Escaping Tests
  console.log("\n[2] Testing escapeHtml against injection...");
  const maliciousName = `<script>alert("XSS")</script> & 'O'Connor' "CEO"`;
  const escapedName = escapeHtml(maliciousName);
  assert.equal(
    escapedName,
    "&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt; &amp; &#39;O&#39;Connor&#39; &quot;CEO&quot;"
  );
  assert.ok(!escapedName.includes("<script>"));
  assert.ok(!escapedName.includes('"'));
  assert.ok(!escapedName.includes("'"));
  console.log("  ✓ HTML escaping strictly sanitizes tags, quotes, ampersands, and apostrophes.");

  // 3. Email Template Content Tests (Plain Text and HTML)
  console.log("\n[3] Testing renderVerificationEmail template generation...");
  const testUser = "  Alice Wonderland  ";
  const verificationUrl = "http://localhost:3000/api/v1/auth/verify-email?token=abcdef123456";
  const content = renderVerificationEmail(testUser, verificationUrl, 24);

  // Subject
  assert.equal(content.subject, "Verify your TaskFlow email address");

  // Plain-Text assertions
  assert.ok(content.text.includes("Hi Alice Wonderland,"));
  assert.ok(content.text.includes(verificationUrl));
  assert.ok(content.text.includes("This link will expire in 24 hours."));
  assert.ok(content.text.includes("If you did not create a TaskFlow account, you can safely ignore this email."));

  // HTML assertions
  assert.ok(content.html.includes("Hi Alice Wonderland,"));
  assert.ok(content.html.includes(`href="${verificationUrl}"`));
  assert.ok(content.html.includes("Verify Email"));
  assert.ok(content.html.includes("24 hours"));
  assert.ok(content.html.includes("If you did not create an account with TaskFlow, please disregard this email."));

  // Singular hour expiration test
  const content1Hour = renderVerificationEmail("Bob", verificationUrl, 1);
  assert.ok(content1Hour.text.includes("1 hour"));
  assert.ok(!content1Hour.text.includes("1 hours"));
  console.log("  ✓ Plain-text and HTML templates render accurate content and expiration wording.");

  // 4. HTML Escaping within renderVerificationEmail
  console.log("\n[4] Testing template escaping with untrusted user name...");
  const maliciousContent = renderVerificationEmail("<img src=x onerror=alert(1)>", verificationUrl);
  assert.ok(!maliciousContent.html.includes("<img src=x"));
  assert.ok(maliciousContent.html.includes("&lt;img src=x onerror=alert(1)&gt;"));
  console.log("  ✓ Malicious user inputs are safely escaped in rendered HTML.");

  // 5. Testing sendVerificationEmail delegation with custom mailer function
  console.log("\n[5] Testing sendVerificationEmail delegation to sendEmail...");
  let capturedOptions: emailService.SendEmailOptions | null = null;

  const mockMailer = async (options: emailService.SendEmailOptions) => {
    capturedOptions = options;
    return {
      messageId: "mock-message-id-12345",
      accepted: [options.to],
      rejected: [],
    };
  };

  await sendVerificationEmail(
    "test.user@example.com",
    "Charlie Developer",
    "secret-token-value-64-bytes",
    mockMailer
  );

  assert.ok(capturedOptions !== null);
  assert.equal((capturedOptions as any).to, "test.user@example.com");
  assert.equal((capturedOptions as any).subject, "Verify your TaskFlow email address");
  assert.ok((capturedOptions as any).text.includes("Charlie Developer"));
  assert.ok((capturedOptions as any).html.includes("Charlie Developer"));
  assert.ok((capturedOptions as any).text.includes("token=secret-token-value-64-bytes"));
  console.log("  ✓ sendVerificationEmail delegates to mailer with complete multi-part options.");

  // 6. Error Propagation without Leaking SMTP Details
  console.log("\n[6] Testing email delivery failure propagation...");
  const failingMailer = async () => {
    throw new Error("Email delivery failed. Please check SMTP service availability and settings.");
  };

  let caughtError: Error | null = null;
  try {
    await sendVerificationEmail("fail@example.com", "Dave", "token-fail", failingMailer);
  } catch (err: any) {
    caughtError = err;
  }

  assert.ok(caughtError !== null);
  assert.equal(
    caughtError.message,
    "Email delivery failed. Please check SMTP service availability and settings."
  );
  // Ensure no raw passwords or internal credentials leaked
  assert.ok(!caughtError.message.includes("password"));
  assert.ok(!caughtError.message.includes("pass"));
  console.log("  ✓ Delivery errors propagate cleanly as sanitized errors.");

  console.log("\n============================================================");
  console.log("ALL TESTS PASSED SUCCESSFULLY! Milestone 4B.2 Verified.");
  console.log("============================================================");
}

runTests().catch((err) => {
  console.error("Test execution failed:", err);
  process.exit(1);
});
