import http from "k6/http";
import { check } from "k6";

// GuardURL SLA Targets from docs/ARCHITECTURE.md:
//   - inference-service fast path: < 25 ms p99
//   - control-plane end-to-end: < 40 ms p99
export const options = {
  vus: 10,
  duration: "20s",
  thresholds: {
    "http_req_duration{target:inference}": ["p(99)<25"],
    "http_req_duration{target:gateway}": ["p(99)<40"],
    http_req_failed: ["rate<0.01"],
  },
};

const INFERENCE_URL = __ENV.INFERENCE_URL || "http://127.0.0.1:8001/v1/scan";
const GATEWAY_URL = __ENV.GATEWAY_URL || "http://127.0.0.1:8085/api/v1/scan";
const API_KEY = __ENV.GUARDURL_API_KEY || "";

export default function () {
  if (!API_KEY) {
    throw new Error("Set GUARDURL_API_KEY env var before running k6 load test.");
  }
  const payload = JSON.stringify({ url: "https://docs.python.org/3/" });
  const params = {
    headers: {
      "Content-Type": "application/json",
      "X-API-Key": API_KEY,
    },
    tags: { target: "inference" },
  };
  const rInf = http.post(INFERENCE_URL, payload, params);
  check(rInf, { "inference 200": (r) => r.status === 200 });

  const rGw = http.post(GATEWAY_URL, payload, { ...params, tags: { target: "gateway" } });
  check(rGw, { "gateway 200": (r) => r.status === 200 });
}
