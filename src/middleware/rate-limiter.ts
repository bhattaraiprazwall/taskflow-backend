import type { Request, Response, NextFunction } from "express";

/**
 * Zero-dependency in-memory sliding-window IP rate limiter.
 *
 * IMPORTANT PRODUCTION LIMITATION:
 * Because state is stored in process memory, this rate limiter is strictly
 * per-process. When deploying multiple backend instances behind a load balancer,
 * an in-memory limiter alone is NOT sufficient; a shared store (e.g., Redis)
 * must be used so rate-limit counters are enforced globally across instances.
 *
 * PROXY / IP HEADER TRUST:
 * Client IP resolution relies strictly on Express `req.ip` (governed by the
 * application's `trust proxy` setting) or `req.socket.remoteAddress`, and never
 * reads arbitrary forwarded headers (such as `X-Forwarded-For`) directly.
 */

export interface RateLimiterOptions {
  windowMs: number;
  max: number;
  message?: string;
  /** Maximum number of distinct active IP keys tracked simultaneously (default: 10,000). */
  maxEntries?: number;
  /** Interval in ms to sweep inactive/expired IP entries (default: min(windowMs, 60_000)). */
  cleanupIntervalMs?: number;
}

const DEFAULT_MAX_ENTRIES = 10_000;

const allLimiters: Array<Map<string, number[]>> = [];

export function resetAllRateLimiters(): void {
  for (const limiter of allLimiters) {
    limiter.clear();
  }
}

/**
 * Prune expired timestamps for all tracked IPs and remove entries with no active timestamps.
 */
function pruneExpiredEntries(
  requests: Map<string, number[]>,
  windowStart: number
): void {
  for (const [key, timestamps] of requests.entries()) {
    const validTimestamps = timestamps.filter((t) => t > windowStart);
    if (validTimestamps.length === 0) {
      requests.delete(key);
    } else if (validTimestamps.length !== timestamps.length) {
      requests.set(key, validTimestamps);
    }
  }
}

/**
 * Create a bounded sliding-window rate limiter middleware keyed by client IP.
 */
export function createRateLimiter(options: RateLimiterOptions) {
  const requests = new Map<string, number[]>();
  const maxEntries = options.maxEntries ?? DEFAULT_MAX_ENTRIES;
  const message = options.message || "Too many requests. Please try again later.";
  const cleanupIntervalMs =
    options.cleanupIntervalMs ?? Math.min(options.windowMs, 60_000);

  allLimiters.push(requests);

  // Periodic sweep prevents inactive IPs from remaining in memory across idle periods.
  // `.unref()` ensures this timer never blocks Node.js shutdown or CLI/test exit.
  if (cleanupIntervalMs > 0) {
    const sweepTimer = setInterval(() => {
      pruneExpiredEntries(requests, Date.now() - options.windowMs);
    }, cleanupIntervalMs);
    sweepTimer.unref();
  }

  return (req: Request, res: Response, next: NextFunction): void => {
    // Never read raw X-Forwarded-For / Forwarded headers directly; rely on Express `req.ip`
    // (controlled by `app.set("trust proxy", ...)`) or the direct TCP peer address.
    const ip = req.ip || req.socket.remoteAddress || "unknown";
    const now = Date.now();
    const windowStart = now - options.windowMs;

    const existing = requests.get(ip);
    const validTimestamps = existing
      ? existing.filter((t) => t > windowStart)
      : [];

    // Remove inactive IP entry immediately if all recorded timestamps have expired.
    if (existing && validTimestamps.length === 0) {
      requests.delete(ip);
    }

    if (validTimestamps.length >= options.max) {
      // Persist pruned timestamps so expired entries are not retained.
      requests.set(ip, validTimestamps);
      res.status(429).json({
        success: false,
        message,
      });
      return;
    }

    // Bound memory growth: if tracking a new IP and the map reached capacity,
    // prune all expired entries first; if still full, fail closed with 429.
    if (!requests.has(ip) && requests.size >= maxEntries) {
      pruneExpiredEntries(requests, windowStart);
      if (requests.size >= maxEntries) {
        res.status(429).json({
          success: false,
          message,
        });
        return;
      }
    }

    validTimestamps.push(now);
    requests.set(ip, validTimestamps);
    next();
  };
}

export const resendRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 requests per 15 minutes per IP
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});

export const forgotPasswordRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 5, // 5 requests per 15 minutes per IP
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});

export const loginRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 requests per 15 minutes per IP
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});

export const registerRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 requests per 15 minutes per IP
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});

export const resetPasswordRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 10, // 10 requests per 15 minutes per IP
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});

export const sessionTokenRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20, // 20 requests per 15 minutes per IP for refresh/logout
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});

export const verifyEmailRateLimiter = createRateLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutes
  max: 20, // 20 requests per 15 minutes per IP
  maxEntries: 10_000,
  message: "Too many requests. Please try again later.",
});
