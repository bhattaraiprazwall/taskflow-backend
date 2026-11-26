import { app } from "./app.js";
import { env } from "./config/env.js";
import { prisma } from "./lib/prisma.js";
import { closeTransporter } from "./lib/mailer.js";

const server = app.listen(env.PORT, () => {
  console.log(`TaskFlow API server running on port ${env.PORT} [${env.NODE_ENV}]`);
});

let isShuttingDown = false;

async function shutdown(signal: string): Promise<void> {
  if (isShuttingDown) {
    return;
  }
  isShuttingDown = true;
  console.log(`Received ${signal}. Gracefully shutting down...`);

  const forceExitTimer = setTimeout(() => {
    console.error("Forced shutdown after timeout.");
    process.exit(1);
  }, 10_000);
  forceExitTimer.unref();

  try {
    await new Promise<void>((resolve, reject) => {
      server.close((err) => (err ? reject(err) : resolve()));
    });
    await closeTransporter();
    await prisma.$disconnect();
    process.exit(0);
  } catch (err) {
    console.error("Error during graceful shutdown:", err instanceof Error ? err.name : err);
    process.exit(1);
  }
}

process.on("SIGINT", () => {
  void shutdown("SIGINT");
});
process.on("SIGTERM", () => {
  void shutdown("SIGTERM");
});
