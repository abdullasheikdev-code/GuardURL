import { NextResponse } from "next/server";

const WORKBENCH_ORIGIN = (
  process.env.GUARDURL_WORKBENCH_API_URL?.trim() || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

export async function GET(
  req: Request,
  context: { params: Promise<{ jobId: string }> },
): Promise<Response> {
  try {
    const { jobId } = await context.params;
    const auth = req.headers.get("authorization");
    const upstream = await fetch(
      `${WORKBENCH_ORIGIN}/api/v1/deep-scan/status/${encodeURIComponent(jobId)}`,
      {
        method: "GET",
        headers: auth ? { Authorization: auth } : {},
        cache: "no-store",
        signal: AbortSignal.timeout(10_000),
      },
    );
    const text = await upstream.text();
    return new Response(text, {
      status: upstream.status,
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Deep scan status unreachable";
    return NextResponse.json({ detail: message }, { status: 502 });
  }
}
