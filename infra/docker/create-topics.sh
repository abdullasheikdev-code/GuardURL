#!/usr/bin/env bash
# Idempotent Apache Kafka (KRaft) topic initialization for GuardURL.
#
# Message Key Convention (docs/ARCHITECTURE.md Section 3):
#   All events MUST be keyed by "<tenant_id>:<url_hash>" (tenant_id + url_hash)
#   to preserve per-tenant, per-URL ordering across partitions.

set -euo pipefail

BOOTSTRAP="${KAFKA_BOOTSTRAP_INTERNAL:-${KAFKA_BOOTSTRAP:-127.0.0.1:9092}}"
KAFKA_TOPICS="${KAFKA_TOPICS_BIN:-/opt/kafka/bin/kafka-topics.sh}"
REPLICATION_FACTOR="${KAFKA_REPLICATION_FACTOR:-1}"

create_topic() {
  local topic="$1"
  local partitions="$2"
  local retention_ms="$3"

  echo "[kafka-init] Ensuring topic '${topic}' (partitions=${partitions}, rf=${REPLICATION_FACTOR}, retention.ms=${retention_ms})..."
  "${KAFKA_TOPICS}" \
    --bootstrap-server "${BOOTSTRAP}" \
    --create \
    --if-not-exists \
    --topic "${topic}" \
    --partitions "${partitions}" \
    --replication-factor "${REPLICATION_FACTOR}" \
    --config "retention.ms=${retention_ms}"
}

SEVEN_DAYS_MS=604800000
FOURTEEN_DAYS_MS=1209600000
THIRTY_DAYS_MS=2592000000

# Primary pipeline topics (6 partitions for scan pipeline, 3 for feedback)
create_topic "url.scan.requested" 6 "${SEVEN_DAYS_MS}"
create_topic "url.enrichment.completed" 6 "${SEVEN_DAYS_MS}"
create_topic "url.sandbox.completed" 6 "${SEVEN_DAYS_MS}"
create_topic "url.vision.completed" 6 "${SEVEN_DAYS_MS}"
create_topic "url.verdict.final" 6 "${SEVEN_DAYS_MS}"
create_topic "feedback.labels" 3 "${THIRTY_DAYS_MS}"

# Dead-letter queues (*.dlq) per topic
create_topic "url.scan.requested.dlq" 3 "${FOURTEEN_DAYS_MS}"
create_topic "url.enrichment.completed.dlq" 3 "${FOURTEEN_DAYS_MS}"
create_topic "url.sandbox.completed.dlq" 3 "${FOURTEEN_DAYS_MS}"
create_topic "url.vision.completed.dlq" 3 "${FOURTEEN_DAYS_MS}"
create_topic "url.verdict.final.dlq" 3 "${FOURTEEN_DAYS_MS}"
create_topic "feedback.labels.dlq" 3 "${THIRTY_DAYS_MS}"

echo "[kafka-init] Current topics on ${BOOTSTRAP}:"
"${KAFKA_TOPICS}" --bootstrap-server "${BOOTSTRAP}" --list | sort
