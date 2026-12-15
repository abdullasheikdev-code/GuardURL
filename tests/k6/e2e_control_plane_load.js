import http from "k6/http";
import { check } from "k6";
import { Trend, Rate } from "k6/metrics";

const controlPlaneLatency = new Trend("guardurl_control_plane_e2e_ms", true);
const authOrServerErrors = new Rate("guardurl_gateway_errors");

const GATEWAY_URL = __ENV.GUARDURL_CONTROL_PLANE_URL || "http://127.0.0.1:8085";

export const options = {
  scenarios: {
    gateway_e2e: {
      executor: "ramping-vus",
      startVUs: 2,
      stages: [
        { duration: "10s", target: 8 },
        { duration: "20s", target: 20 },
        { duration: "10s", target: 0 },
      ],
      gracefulRampDown: "5s",
    },
  },
  thresholds: {
    // docs/ARCHITECTURE.md design principle: <40ms p99 end to end through the control plane
    http_req_duration: ["p(99)<40", "p(95)<25"],
    http_req_failed: ["rate<0.01"],
    guardurl_control_plane_e2e_ms: ["p(99)<40"],
    guardurl_gateway_errors: ["rate<0.01"],
  },
};

const URLS = [
  "https://docs.python.org/3/library/urllib.parse.html",
  "http://paypal.verify-account-01.xyz/login/update?session=88412",
  "http://27.222.189.170:53218/i",
  "https://github.com/features",
];

export function setup() {
  const res = http.post(
    `${GATEWAY_URL}/api/v1/auth/session`,
    JSON.stringify({ demo_profile: "soc_admin" }),
    { headers: { "Content-Type": "application/json" } },
  );
  check(res, { "gateway session issued": (r) => r.status === 200 });
  return { token: res.json("access_token") };
}

export default function (data) {
  const url = URLS[(__VU + __ITER) % URLS.length];
  const res = http.post(
    `${GATEWAY_URL}/api/v1/scans/check`,
    JSON.stringify({ url, include_features: false }),
    {
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${data.token}`,
      },
    },
  );
  const ok = check(res, {
    "status 200": (r) => r.status === 200,
    "verdict present": (r) => Boolean(r.json("verdict")),
  });
  authOrServerErrors.add(!ok);
  if (ok) {
    controlPlaneLatency.add(Number(res.json("control_plane_ms") || 0));
  }
}
