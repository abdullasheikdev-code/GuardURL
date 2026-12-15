import http from "k6/http";
import { check } from "k6";
import { Trend, Rate } from "k6/metrics";

const serviceInternalLatency = new Trend("guardurl_service_internal_ms", true);
const authFailures = new Rate("guardurl_auth_or_server_errors");

const BASE_URL = __ENV.GUARDURL_INFERENCE_URL || "http://127.0.0.1:8001";

export const options = {
  scenarios: {
    fast_path_load: {
      executor: "ramping-vus",
      startVUs: 2,
      stages: [
        { duration: "10s", target: 10 },
        { duration: "20s", target: 25 },
        { duration: "10s", target: 0 },
      ],
      gracefulRampDown: "5s",
    },
  },
  thresholds: {
    // docs/ARCHITECTURE.md design principle: <25ms p99 at inference-service
    http_req_duration: ["p(99)<25", "p(95)<15"],
    http_req_failed: ["rate<0.01"],
    guardurl_service_internal_ms: ["p(99)<25"],
    guardurl_auth_or_server_errors: ["rate<0.01"],
  },
};

const SAMPLE_URLS = [
  "https://docs.python.org/3/library/urllib.parse.html",
  "http://paypal.verify-account-01.xyz/login/update?session=88412",
  "http://27.222.189.170:53218/i",
  "https://turingpc.vercel.app/produtos/417040/gift-card-netshoes-30-reais",
  "https://github.com/fastapi/fastapi",
  "https://xn--pple-login-21.xyz/account/secure/update?id=11",
];

export function setup() {
  const apiKey = __ENV.GUARDURL_API_KEY;
  const payload = apiKey
    ? JSON.stringify({ api_key: apiKey })
    : JSON.stringify({ demo_profile: "soc_admin" });

  const authRes = http.post(`${BASE_URL}/v1/auth/session`, payload, {
    headers: { "Content-Type": "application/json" },
  });
  check(authRes, { "auth session minted": (r) => r.status === 200 });
  const token = authRes.json("access_token");

  // Warm cache entries prior to steady-state load evaluation
  for (const url of SAMPLE_URLS) {
    http.post(`${BASE_URL}/v1/scan`, JSON.stringify({ url, include_features: false }), {
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${token}`,
      },
    });
  }
  return { token };
}

export default function (data) {
  const idx = __VU * 100000 + __ITER;
  const url =
    idx % 10 < 7
      ? SAMPLE_URLS[idx % SAMPLE_URLS.length]
      : `https://tenant-edge-${idx}.example-corp.org/verify/item/${idx}`;

  const res = http.post(
    `${BASE_URL}/v1/scan`,
    JSON.stringify({ url, include_features: false }),
    {
      headers: {
        "Content-Type": "application/json",
        Authorization: `Bearer ${data.token}`,
      },
    },
  );

  const ok = check(res, {
    "status is 200": (r) => r.status === 200,
    "verdict present": (r) => Boolean(r.json("verdict")),
  });
  authFailures.add(!ok);
  if (ok) {
    serviceInternalLatency.add(Number(res.json("latency_ms.total")));
  }
}
