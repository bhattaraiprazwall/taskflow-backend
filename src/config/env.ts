import dotenv from "dotenv";
import { z } from "zod";

dotenv.config();

// Support alternative naming conventions from .env
if (!process.env.SMTP_PASS && process.env.SMTP_APP_PASSWORD) {
  process.env.SMTP_PASS = process.env.SMTP_APP_PASSWORD;
}
if (!process.env.EMAIL_FROM && process.env.EMAIL_FROM_NAME && process.env.SMTP_USER) {
  process.env.EMAIL_FROM = `"${process.env.EMAIL_FROM_NAME}" <${process.env.SMTP_USER}>`;
}

export const envSchema = z.object({
  NODE_ENV: z.enum(["development", "production", "test"]).default("development"),
  PORT: z.coerce.number().int().positive().default(3000),
  DATABASE_URL: z.string().min(1, "DATABASE_URL is required"),
  ACCESS_TOKEN_SECRET: z.string().min(32, "ACCESS_TOKEN_SECRET must be at least 32 characters"),
  ACCESS_TOKEN_TTL_SECONDS: z.coerce.number().int().positive().default(900),
  REFRESH_TOKEN_TTL_DAYS: z.coerce.number().int().positive().default(30),
  EMAIL_VERIFICATION_TOKEN_TTL_HOURS: z.coerce.number().int().positive().default(24),
  EMAIL_VERIFICATION_RESEND_COOLDOWN_SECONDS: z.coerce.number().int().positive().default(300),
  PASSWORD_RESET_TOKEN_TTL_MINUTES: z.coerce.number().int().positive().default(30),
  APP_BASE_URL: z.string().url("APP_BASE_URL must be a valid URL").default("http://localhost:3000"),
  PASSWORD_RESET_DEEP_LINK_BASE: z
    .string()
    .trim()
    .optional()
    .transform((val) => (val === "" ? undefined : val))
    .refine(
      (val) => {
        if (val === undefined) return true;
        try {
          const parsedUrl = new URL(val);
          return Boolean(parsedUrl.protocol);
        } catch {
          return false;
        }
      },
      { message: "PASSWORD_RESET_DEEP_LINK_BASE must be a valid absolute URL" }
    ),

  // Optional comma-separated list of allowed CORS origins (e.g. for web clients).
  // When unset, non-browser requests without an Origin header are allowed and browser origins are blocked.
  CORS_ALLOWED_ORIGINS: z.string().trim().optional(),

  // Reverse proxy trust configuration (never allows `true`).
  // Use "false" (default), an integer hop count (e.g. "1"), or trusted proxy CIDR/subnet.
  TRUST_PROXY: z
    .string()
    .trim()
    .default("false")
    .refine((val) => val.toLowerCase() !== "true", {
      message: "TRUST_PROXY cannot be 'true'; specify an exact hop count (e.g. '1') or trusted subnet",
    })
    .transform((val): boolean | number | string => {
      if (val.toLowerCase() === "false") return false;
      if (/^\d+$/.test(val)) return Number(val);
      return val;
    }),

  // SMTP configuration (optional in dev/test; required in production)
  SMTP_HOST: z.string().default("smtp.gmail.com"),
  SMTP_PORT: z.coerce.number().int().positive().default(465),
  SMTP_SECURE: z
    .enum(["true", "false"])
    .default("true")
    .transform((val) => val === "true"),
  SMTP_USER: z.string().trim().optional(),
  SMTP_PASS: z.string().trim().optional(),
  EMAIL_FROM: z.string().trim().optional(),
}).superRefine((data, ctx) => {
  if (data.NODE_ENV !== "production") {
    return;
  }

  if (data.ACCESS_TOKEN_SECRET === "replace_with_a_secure_random_secret_at_least_32_chars") {
    ctx.addIssue({
      code: "custom",
      path: ["ACCESS_TOKEN_SECRET"],
      message: "ACCESS_TOKEN_SECRET must not use the .env.example placeholder in production",
    });
  }

  const parsedAppUrl = new URL(data.APP_BASE_URL);
  if (
    parsedAppUrl.protocol !== "https:" ||
    parsedAppUrl.hostname === "localhost" ||
    parsedAppUrl.hostname === "127.0.0.1"
  ) {
    ctx.addIssue({
      code: "custom",
      path: ["APP_BASE_URL"],
      message: "APP_BASE_URL must be an HTTPS non-localhost URL in production",
    });
  }

  if (!data.PASSWORD_RESET_DEEP_LINK_BASE) {
    ctx.addIssue({
      code: "custom",
      path: ["PASSWORD_RESET_DEEP_LINK_BASE"],
      message: "PASSWORD_RESET_DEEP_LINK_BASE is required in production",
    });
  } else {
    const parsedResetUrl = new URL(data.PASSWORD_RESET_DEEP_LINK_BASE);
    if (
      parsedResetUrl.protocol === "http:" ||
      parsedResetUrl.hostname === "localhost" ||
      parsedResetUrl.hostname === "127.0.0.1"
    ) {
      ctx.addIssue({
        code: "custom",
        path: ["PASSWORD_RESET_DEEP_LINK_BASE"],
        message:
          "PASSWORD_RESET_DEEP_LINK_BASE must use HTTPS or a custom app URI scheme (never http:// or localhost) in production",
      });
    }
  }

  if (
    data.CORS_ALLOWED_ORIGINS &&
    data.CORS_ALLOWED_ORIGINS.split(",")
      .map((o) => o.trim())
      .includes("*")
  ) {
    ctx.addIssue({
      code: "custom",
      path: ["CORS_ALLOWED_ORIGINS"],
      message: "CORS_ALLOWED_ORIGINS must not contain wildcard '*' in production",
    });
  }

  if (!data.SMTP_USER || !data.SMTP_PASS) {
    ctx.addIssue({
      code: "custom",
      path: ["SMTP_USER"],
      message: "SMTP_USER and SMTP_PASS are required in production",
    });
  }
});

const parsed = envSchema.safeParse(process.env);

if (!parsed.success) {
  console.error("Invalid environment variables:", parsed.error.format());
  process.exit(1);
}

export const env = parsed.data;
export type Env = z.infer<typeof envSchema>;

export interface SmtpConfig {
  host: string;
  port: number;
  secure: boolean;
  user: string;
  pass: string;
  from: string;
}

export function validateSmtpConfig(): SmtpConfig {
  if (!env.SMTP_USER || !env.SMTP_PASS) {
    throw new Error(
      "Incomplete SMTP configuration: SMTP_USER and SMTP_PASS must be configured in environment variables"
    );
  }

  return {
    host: env.SMTP_HOST,
    port: env.SMTP_PORT,
    secure: env.SMTP_SECURE,
    user: env.SMTP_USER,
    pass: env.SMTP_PASS,
    from: env.EMAIL_FROM || `TaskFlow <${env.SMTP_USER}>`,
  };
}
