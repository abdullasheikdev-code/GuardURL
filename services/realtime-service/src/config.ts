import { config as loadDotenv } from "dotenv";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const repoRoot = path.resolve(__dirname, "../../..");

loadDotenv({ path: path.join(repoRoot, ".env"), override: false });

export interface RealtimeConfig {
  host: string;
  port: number;
  jwtSecret: string;
  corsOrigins: string[];
  kafkaEnabled: boolean;
  kafkaBootstrap: string;
  kafkaGroupId: string;
  kafkaTopic: string;
  historyPerTenant: number;
}

const DEFAULT_PLACEHOLDER_JWT = "guardurl-dev-jwt-secret-change-in-production-32b";

export function loadConfig(): RealtimeConfig {
  const envMode = (process.env.GUARDURL_ENV ?? process.env.NODE_ENV ?? "development").toLowerCase();
  const configuredSecret = process.env.JWT_SECRET?.trim() || "";
  if (
    envMode === "production" &&
    (configuredSecret.length < 32 || configuredSecret === DEFAULT_PLACEHOLDER_JWT)
  ) {
    throw new Error(
      "JWT_SECRET must be configured (>= 32 characters and non-placeholder) when running in production.",
    );
  }
  const jwtSecret = configuredSecret || DEFAULT_PLACEHOLDER_JWT;
  const corsRaw =
    process.env.REALTIME_CORS_ORIGINS ?? "http://127.0.0.1:3000,http://localhost:3000";

  return {
    host: process.env.REALTIME_HOST ?? "127.0.0.1",
    port: Number(process.env.PORT ?? process.env.REALTIME_PORT ?? "8090"),
    jwtSecret,
    corsOrigins: corsRaw
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean),
    kafkaEnabled: (process.env.KAFKA_REALTIME_ENABLED ?? "false").toLowerCase() === "true",
    kafkaBootstrap: process.env.KAFKA_BOOTSTRAP ?? "127.0.0.1:9092",
    kafkaGroupId: process.env.KAFKA_REALTIME_GROUP_ID ?? "guardurl-realtime-service",
    kafkaTopic: "url.verdict.final",
    historyPerTenant: Number(process.env.REALTIME_HISTORY_LIMIT ?? "50"),
  };
}
