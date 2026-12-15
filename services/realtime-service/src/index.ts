import { logJson } from "./auth.js";
import { loadConfig } from "./config.js";
import { createRealtimeServer } from "./server.js";

async function main(): Promise<void> {
  const cfg = loadConfig();
  const handle = await createRealtimeServer(cfg);
  logJson("info", "realtime-service listening", {
    host: cfg.host,
    port: handle.port(),
    kafka_enabled: cfg.kafkaEnabled,
  });

  const shutdown = async (sig: string): Promise<void> => {
    logJson("info", "Shutting down realtime-service", { signal: sig });
    await handle.close();
    process.exit(0);
  };

  process.on("SIGINT", () => void shutdown("SIGINT"));
  process.on("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err: unknown) => {
  logJson("error", "Fatal realtime-service startup failure", {
    error: err instanceof Error ? err.message : String(err),
  });
  process.exit(1);
});
