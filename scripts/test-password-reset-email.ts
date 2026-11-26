import assert from "node:assert/strict";
import { env, envSchema } from "../src/config/env.js";
import {
  buildPasswordResetUrl,
  renderPasswordResetEmail,
  sendPasswordResetEmail,
} from "../src/modules/auth/auth.email.js";
import type { SendEmailOptions } from "../src/services/email.service.js";

function logLine(msg: string): void {
  process.stdout.write(`${msg}\n`);
}

async function runTests() {
  logLine("=== TaskFlow Milestone 4C.2 Password Reset Email & Deep Link Tests ===");

  const capturedLogs: string[] = [];
  const origLog = console.log;
  const origError = console.error;
  const origWarn = console.warn;
  const capture = (...args: unknown[]) => {
    capturedLogs.push(
      args.map((a) => (typeof a === "string" ? a : JSON.stringify(a))).join(" ")
    );
  };
  console.log = capture;
  console.error = capture;
  console.warn = capture;

  try {
    // 1. HTTPS deep-link URL construction
    logLine("\n[1] Testing HTTPS App Link URL construction...");
    assert.equal(env.PASSWORD_RESET_TOKEN_TTL_MINUTES, 30);

    const sampleToken = "b".repeat(64);
    const httpsUrl = buildPasswordResetUrl(
      sampleToken,
      "https://app.example.com/reset-password"
    );
    assert.equal(
      httpsUrl,
      `https://app.example.com/reset-password?token=${sampleToken}`
    );
    logLine("  ✓ HTTPS App Link URL constructed accurately.");

    // 2. Custom URI scheme URL construction
    logLine("\n[2] Testing custom URI scheme deep-link construction...");
    const customSchemeUrl = buildPasswordResetUrl(
      sampleToken,
      "app-scheme://reset-password"
    );
    assert.equal(customSchemeUrl, `app-scheme://reset-password?token=${sampleToken}`);

    const customSchemeWithPath = buildPasswordResetUrl(
      sampleToken,
      "com.example.app://auth/reset-password"
    );
    assert.equal(
      customSchemeWithPath,
      `com.example.app://auth/reset-password?token=${sampleToken}`
    );
    logLine("  ✓ Custom URI scheme URLs constructed accurately.");

    // 3. Token query parameter encoding & 4. Preservation of existing query parameters
    logLine("\n[3] Testing token query encoding and preservation of existing query parameters...");
    const specialToken = "reset+token/with special=chars&more";
    const httpsWithQuery = buildPasswordResetUrl(
      specialToken,
      "https://app.example.com/reset-password?source=email&lang=en"
    );
    const parsedHttps = new URL(httpsWithQuery);
    assert.equal(parsedHttps.searchParams.get("source"), "email");
    assert.equal(parsedHttps.searchParams.get("lang"), "en");
    assert.equal(parsedHttps.searchParams.get("token"), specialToken);
    assert.ok(httpsWithQuery.includes("reset%2Btoken%2Fwith"));

    const customWithQuery = buildPasswordResetUrl(
      specialToken,
      "app-scheme://reset-password?flow=mobile"
    );
    const parsedCustom = new URL(customWithQuery);
    assert.equal(parsedCustom.searchParams.get("flow"), "mobile");
    assert.equal(parsedCustom.searchParams.get("token"), specialToken);
    logLine("  ✓ Existing query parameters preserved and token properly URL-encoded.");

    // 5. Missing deep-link configuration fails safely
    logLine("\n[4] Testing missing deep-link configuration fails safely...");
    assert.throws(
      () => buildPasswordResetUrl(sampleToken, ""),
      /Password reset deep link base URL is not configured/
    );

    let mailerInvoked = false;
    await assert.rejects(
      () =>
        sendPasswordResetEmail(
          "user@example.com",
          "Alice",
          sampleToken,
          async (opts) => {
            mailerInvoked = true;
            return { messageId: "x", accepted: [opts.to], rejected: [] };
          },
          ""
        ),
      /Password reset deep link base URL is not configured/
    );
    assert.equal(mailerInvoked, false, "Mailer must not be called when deep link is missing");
    logLine("  ✓ Missing deep-link configuration fails safely before rendering or sending.");

    // 6. Invalid configured URL rejected by buildPasswordResetUrl and envSchema
    logLine("\n[5] Testing invalid PASSWORD_RESET_DEEP_LINK_BASE rejection...");
    assert.throws(
      () => buildPasswordResetUrl(sampleToken, "not-a-valid-url"),
      /Invalid password reset deep link base URL configuration/
    );
    assert.throws(
      () => buildPasswordResetUrl(sampleToken, "/relative/reset-password"),
      /Invalid password reset deep link base URL configuration/
    );

    const baseValidEnv = {
      DATABASE_URL: "postgresql://user:pass@localhost:5432/db",
      ACCESS_TOKEN_SECRET: "a".repeat(32),
    };
    assert.equal(envSchema.safeParse(baseValidEnv).success, true);
    assert.equal(
      envSchema.safeParse({ ...baseValidEnv, PASSWORD_RESET_DEEP_LINK_BASE: "" }).success,
      true
    );
    assert.equal(
      envSchema.safeParse({
        ...baseValidEnv,
        PASSWORD_RESET_DEEP_LINK_BASE: "https://app.example.com/reset-password",
      }).success,
      true
    );
    assert.equal(
      envSchema.safeParse({
        ...baseValidEnv,
        PASSWORD_RESET_DEEP_LINK_BASE: "app-scheme://reset-password",
      }).success,
      true
    );
    assert.equal(
      envSchema.safeParse({
        ...baseValidEnv,
        PASSWORD_RESET_DEEP_LINK_BASE: "not-a-valid-url",
      }).success,
      false
    );
    logLine("  ✓ Invalid URLs rejected by both buildPasswordResetUrl and envSchema.");

    // 7. Existing template, HTML escaping, and mocked mailer delivery
    logLine("\n[6] Testing password-reset template, escaping, and mocked delivery...");
    const content = renderPasswordResetEmail("  Alice Reset  ", httpsUrl);
    assert.equal(content.subject, "Reset your TaskFlow password");
    assert.ok(content.text.includes("Hi Alice Reset,"));
    assert.ok(content.text.includes(httpsUrl));
    assert.ok(content.text.includes("This link will expire in 30 minutes."));
    assert.ok(content.text.includes("never share this link with anyone"));
    assert.ok(content.text.includes("safely ignore this email"));

    assert.ok(content.html.includes(`href="${httpsUrl}"`));
    assert.ok(content.html.includes("30 minutes"));
    assert.ok(content.html.includes("Never share this link with anyone."));

    const singular = renderPasswordResetEmail("Bob", httpsUrl, 1);
    assert.ok(singular.text.includes("1 minute."));
    assert.ok(!singular.text.includes("1 minutes"));

    const malicious = renderPasswordResetEmail(`<script>alert("XSS")</script> & 'O'Connor'`, httpsUrl);
    assert.equal(malicious.html.includes("<script>alert"), false);
    assert.ok(
      malicious.html.includes(
        "&lt;script&gt;alert(&quot;XSS&quot;)&lt;/script&gt; &amp; &#39;O&#39;Connor&#39;"
      )
    );

    let capturedOptions: SendEmailOptions | null = null;
    const mockMailer = async (options: SendEmailOptions) => {
      capturedOptions = options;
      return {
        messageId: "mock-reset-msg-id",
        accepted: [options.to],
        rejected: [],
      };
    };

    const secretRawToken = "c9f0".repeat(16);
    await sendPasswordResetEmail(
      "reset.user@example.com",
      "Charlie Reset",
      secretRawToken,
      mockMailer,
      "app-scheme://reset-password?source=email"
    );

    assert.ok(capturedOptions !== null);
    assert.equal((capturedOptions as SendEmailOptions).to, "reset.user@example.com");
    assert.equal((capturedOptions as SendEmailOptions).subject, "Reset your TaskFlow password");
    assert.ok(
      (capturedOptions as SendEmailOptions).text.includes(
        `app-scheme://reset-password?source=email&token=${secretRawToken}`
      )
    );
    assert.ok(
      (capturedOptions as SendEmailOptions).html?.includes(
        `app-scheme://reset-password?source=email&amp;token=${secretRawToken}`
      )
    );
    logLine("  ✓ Template rendering, HTML escaping, and mocked mailer delivery verified.");

    // 8. Confirm no raw token, complete reset URL, or email body appears in logs
    logLine("\n[7] Verifying zero logging of raw tokens, reset URLs, or email bodies...");
    const combinedLogs = capturedLogs.join("\n");
    assert.equal(combinedLogs.includes(sampleToken), false);
    assert.equal(combinedLogs.includes(secretRawToken), false);
    assert.equal(combinedLogs.includes("reset-password?"), false);
    assert.equal(combinedLogs.includes("We received a request to reset the password"), false);
    logLine("  ✓ Zero raw tokens, reset URLs, or email bodies logged.");

    logLine("\n========================================================================");
    logLine("ALL TESTS PASSED SUCCESSFULLY! Milestone 4C.2 Deep-Link Update Verified.");
    logLine("========================================================================");
  } finally {
    console.log = origLog;
    console.error = origError;
    console.warn = origWarn;
  }
}

runTests().catch((err) => {
  process.stderr.write(`Test execution failed: ${String(err)}\n`);
  process.exit(1);
});
