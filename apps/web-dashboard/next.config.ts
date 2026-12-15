import type { NextConfig } from "next";

const workbenchApiOrigin = process.env.GUARDURL_WORKBENCH_API_URL ?? "http://127.0.0.1:8000";
const inferenceApiOrigin = process.env.GUARDURL_INFERENCE_API_URL ?? "http://127.0.0.1:8001";
const controlPlaneOrigin = process.env.GUARDURL_CONTROL_PLANE_URL ?? "http://127.0.0.1:8085";
const realtimeOrigin = process.env.GUARDURL_REALTIME_URL ?? "http://127.0.0.1:8090";
const copilotOrigin = process.env.GUARDURL_COPILOT_URL ?? "http://127.0.0.1:8095";

const nextConfig: NextConfig = {
  reactStrictMode: true,
  output: process.env.NEXT_STANDALONE === "true" ? "standalone" : undefined,
  async rewrites() {
    return [
      {
        source: "/api/v1/:path*",
        destination: `${workbenchApiOrigin}/api/v1/:path*`,
      },
      {
        source: "/fastpath/:path*",
        destination: `${inferenceApiOrigin}/:path*`,
      },
      {
        source: "/gateway/:path*",
        destination: `${controlPlaneOrigin}/:path*`,
      },
      {
        source: "/realtime/:path*",
        destination: `${realtimeOrigin}/:path*`,
      },
      {
        source: "/copilot/:path*",
        destination: `${copilotOrigin}/:path*`,
      },
    ];
  },
};

export default nextConfig;
