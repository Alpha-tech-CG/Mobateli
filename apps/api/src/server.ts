import { loadConfig } from "./config.js";
import { startDbKeepAlive } from "@codegate/db";
import { flushTelemetry, initTelemetry } from "./lib/telemetry/index.js";

async function main() {
  const config = loadConfig();
  // Telemetry first: the Prisma and undici instrumentations must be in place
  // before the app (and its clients) are loaded. No-op when unconfigured.
  await initTelemetry(config);
  const { buildApp } = await import("./app.js");
  const app = await buildApp(config);

  // Keep the DB connection warm (Docker/NAT idle-drop mitigation).
  startDbKeepAlive();

  const shutdown = async (signal: string) => {
    app.log.info({ signal }, "shutting down");
    await app.close();
    await flushTelemetry();
    process.exit(0);
  };
  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));

  try {
    await app.listen({ port: config.API_PORT, host: "0.0.0.0" });
  } catch (err) {
    app.log.error(err);
    process.exit(1);
  }
}

void main();
