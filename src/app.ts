import express from "express";
import helmet from "helmet";
import cors from "cors";
import { healthRoutes } from "./modules/health/health.routes.js";
import { authRoutes } from "./modules/auth/auth.routes.js";
import { taskRoutes } from "./modules/tasks/task.routes.js";
import { notFoundHandler } from "./middleware/not-found.js";
import { errorHandler } from "./middleware/error-handler.js";
import { env } from "./config/env.js";

export function createCorsOptions(corsAllowedOrigins?: string): cors.CorsOptions {
  const allowedOrigins = (corsAllowedOrigins ?? "")
    .split(",")
    .map((origin) => origin.trim())
    .filter(Boolean);

  return {
    origin: (origin, callback) => {
      // Allow non-browser clients without an Origin header (e.g. Flutter mobile app, curl).
      if (!origin) {
        callback(null, true);
        return;
      }
      // Strictly match configured origins; never fall back to wildcard `*`.
      callback(null, allowedOrigins.includes(origin));
    },
  };
}

export function createApp(corsAllowedOrigins: string | undefined = env.CORS_ALLOWED_ORIGINS) {
  const instance = express();

  // Proxy trust configuration (derived from TRUST_PROXY env, defaulting to `false`):
  // Never allows `true` so spoofed `X-Forwarded-For` headers cannot bypass IP rate limiting.
  instance.set("trust proxy", env.TRUST_PROXY);

  // Security and utility middleware
  instance.use(helmet());
  instance.use(cors(createCorsOptions(corsAllowedOrigins)));
  instance.use(express.json({ limit: "10kb" }));

  // API Routes
  instance.use("/api/v1/health", healthRoutes);
  instance.use("/api/v1/auth", authRoutes);
  instance.use("/api/v1/tasks", taskRoutes);

  // Centralized 404 and error handling
  instance.use(notFoundHandler);
  instance.use(errorHandler);

  return instance;
}

const app = createApp();

export { app };
