import { NextResponse } from "next/server";

const WORKBENCH_ORIGIN = (
  process.env.GUARDURL_WORKBENCH_API_URL?.trim() || "http://127.0.0.1:8000"
).replace(/\/+$/, "");

export async function POST(req: Request): Promise<Response> {
  try {
    const auth = req.headers.get("authorization");
    const rawBody = await req.text();
    const upstream = await fetch(`${WORKBENCH_ORIGIN}/api/v1/deep-scan`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        ...(auth ? { Authorization: auth } : {}),
      },
      body: rawBody,
      cache: "no-store",
      signal: AbortSignal.timeout(15_000),
    });
    const text = await upstream.text();
    return new Response(text, {
      status: upstream.status,
      headers: { "Content-Type": "application/json" },
    });
  } catch (err) {
    const message = err instanceof Error ? err.message : "Deep verification service unreachable";
    return NextResponse.json({ detail: message }, { status: 502 });
  }
}
