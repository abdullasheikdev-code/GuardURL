import { Kafka, type Consumer } from "kafkajs";
import { logJson } from "./auth.js";
import type { RealtimeConfig } from "./config.js";
import type { TenantVerdictHub } from "./hub.js";
import { validateVerdictFinalEvent, type UrlVerdictFinalEvent } from "./verdict.js";

export interface KafkaConsumerHandle {
  mode: () => "connected" | "standby" | "error";
  stop: () => Promise<void>;
}

/**
 * Starts the Kafka consumer for url.verdict.final when KAFKA_REALTIME_ENABLED=true.
 * Falls back gracefully to "standby" when disabled so local development works without Docker.
 */
export async function startKafkaVerdictConsumer(
  cfg: RealtimeConfig,
  hub: TenantVerdictHub,
): Promise<KafkaConsumerHandle> {
  let state: "connected" | "standby" | "error" = "standby";
  if (!cfg.kafkaEnabled) {
    logJson("info", "Kafka consumer in standby (KAFKA_REALTIME_ENABLED=false)", {
      topic: cfg.kafkaTopic,
    });
    return {
      mode: () => state,
      stop: async () => {},
    };
  }

  const kafka = new Kafka({
    clientId: "guardurl-realtime-service",
    brokers: cfg.kafkaBootstrap.split(",").map((b) => b.trim()).filter(Boolean),
    retry: { retries: 3 },
  });

  const consumer: Consumer = kafka.consumer({ groupId: cfg.kafkaGroupId });
  try {
    await consumer.connect();
    await consumer.subscribe({ topic: cfg.kafkaTopic, fromBeginning: false });
    state = "connected";
    logJson("info", "Kafka consumer connected", {
      topic: cfg.kafkaTopic,
      group_id: cfg.kafkaGroupId,
    });

    await consumer.run({
      eachMessage: async ({ message }) => {
        if (!message.value) return;
        let parsed: unknown;
        try {
          parsed = JSON.parse(message.value.toString("utf-8"));
        } catch {
          logJson("warn", "Dropped unparseable Kafka message on url.verdict.final");
          return;
        }
        const errors = validateVerdictFinalEvent(parsed);
        if (errors) {
          logJson("warn", "Dropped schema-invalid url.verdict.final event", {
            error_count: errors.length,
          });
          return;
        }
        hub.broadcast(parsed as UrlVerdictFinalEvent);
      },
    });
  } catch (err) {
    state = "error";
    logJson("warn", "Kafka broker unreachable; realtime-service continuing in standby", {
      reason: err instanceof Error ? err.message : "unknown",
    });
  }

  return {
    mode: () => state,
    stop: async () => {
      try {
        await consumer.disconnect();
      } catch {
        // ignore shutdown disconnect errors
      }
    },
  };
}
