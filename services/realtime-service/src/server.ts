import http from "node:http";
import cors from "cors";
import express, { type Request, type Response } from "express";
import { Server as SocketIOServer } from "socket.io";
import { AuthError, logJson, verifyToken, type VerifiedPrincipal } from "./auth.js";
import type { RealtimeConfig } from "./config.js";
import { TenantVerdictHub, tenantRoom } from "./hub.js";
import { startKafkaVerdictConsumer, type KafkaConsumerHandle } from "./kafka.js";
import { validateVerdictFinalEvent, type UrlVerdictFinalEvent } from "./verdict.js";

export interface RealtimeServerHandle {
  server: http.Server;
  io: SocketIOServer;
  hub: TenantVerdictHub;
  port: () => number;
  close: () => Promise<void>;
}

function extractRequestToken(req: Request): string | undefined {
  const header = req.header("authorization");
  if (header) return header;
  // EventSource in browsers cannot set custom Authorization headers; token query param is still
  // cryptographically verified and tenant_id is read solely from the verified JWT claims.
  if (typeof req.query.token === "string" && req.query.token.trim()) {
    return req.query.token.trim();
  }
  return undefined;
}

export async function createRealtimeServer(cfg: RealtimeConfig): Promise<RealtimeServerHandle> {
  const app = express();
  const hub = new TenantVerdictHub(cfg.historyPerTenant);
  let kafkaHandle: KafkaConsumerHandle = { mode: () => "standby", stop: async () => {} };

  app.use(
    cors({
      origin: cfg.corsOrigins.includes("*") ? true : cfg.corsOrigins,
      credentials: true,
    }),
  );
  app.use(express.json({ limit: "256kb" }));

  app.get("/health", (_req: Request, res: Response) => {
    res.json({
      status: "ok",
      service: "realtime-service",
      kafka_mode: kafkaHandle.mode(),
      ...hub.stats(),
    });
  });

  app.get("/api/v1/feed", (req: Request, res: Response) => {
    try {
      const principal = verifyToken(extractRequestToken(req), cfg.jwtSecret);
      res.json({
        tenant_id: principal.tenant_id,
        tenant_slug: principal.tenant_slug,
        events: hub.getHistory(principal.tenant_id),
      });
    } catch (err) {
      const code = err instanceof AuthError ? err.statusCode : 401;
      res.status(code).json({ detail: err instanceof Error ? err.message : "Unauthorized" });
    }
  });

  /**
   * Server-Sent Events stream scoped strictly to the authenticated token's tenant_id.
   */
  app.get("/api/v1/events", (req: Request, res: Response) => {
    let principal: VerifiedPrincipal;
    try {
      principal = verifyToken(extractRequestToken(req), cfg.jwtSecret);
    } catch (err) {
      const code = err instanceof AuthError ? err.statusCode : 401;
      res.status(code).json({ detail: err instanceof Error ? err.message : "Unauthorized" });
      return;
    }

    res.setHeader("Content-Type", "text/event-stream");
    res.setHeader("Cache-Control", "no-cache, no-transform");
    res.setHeader("Connection", "keep-alive");
    res.setHeader("X-Accel-Buffering", "no");
    res.flushHeaders();

    res.write(
      `event: connected\ndata: ${JSON.stringify({
        tenant_id: principal.tenant_id,
        tenant_slug: principal.tenant_slug,
        kafka_mode: kafkaHandle.mode(),
      })}\n\n`,
    );

    const unregister = hub.registerSseClient(principal.tenant_id, res);
    const heartbeat = setInterval(() => {
      if (!res.writableEnded) {
        res.write(`: heartbeat ${new Date().toISOString()}\n\n`);
      }
    }, 25_000);

    req.on("close", () => {
      clearInterval(heartbeat);
      unregister();
    });
  });

  /**
   * Authenticated verdict publish endpoint for local/non-Kafka live relay.
   * Enforces tenant_id strictly from the verified JWT — forged tenant_id is rejected with 403.
   */
  app.post("/api/v1/publish", (req: Request, res: Response) => {
    let principal: VerifiedPrincipal;
    try {
      principal = verifyToken(extractRequestToken(req), cfg.jwtSecret);
    } catch (err) {
      const code = err instanceof AuthError ? err.statusCode : 401;
      res.status(code).json({ detail: err instanceof Error ? err.message : "Unauthorized" });
      return;
    }

    const body = req.body as Record<string, unknown> | undefined;
    if (!body || typeof body !== "object") {
      res.status(400).json({ detail: "Request body must be a JSON object" });
      return;
    }
    if (body.tenant_id !== undefined && body.tenant_id !== principal.tenant_id) {
      res.status(403).json({ detail: "tenant_id mismatch: token tenant does not match event tenant" });
      return;
    }

    const candidate = { ...body, tenant_id: principal.tenant_id };
    const errors = validateVerdictFinalEvent(candidate);
    if (errors) {
      res.status(422).json({ detail: "Event failed url.verdict.final validation", errors });
      return;
    }

    const validated = candidate as unknown as UrlVerdictFinalEvent;
    hub.broadcast(validated);
    logJson("info", "Broadcasted verdict to tenant room", {
      tenant_id: principal.tenant_id,
      scan_id: validated.scan_id,
      verdict: validated.verdict,
      url: validated.raw_url,
    });
    res.status(202).json({ accepted: true, event_id: validated.event_id });
  });

  const server = http.createServer(app);
  const io = new SocketIOServer(server, {
    cors: {
      origin: cfg.corsOrigins.includes("*") ? true : cfg.corsOrigins,
      credentials: true,
    },
    path: "/socket.io",
  });

  io.use((socket, next) => {
    const authToken =
      (typeof socket.handshake.auth?.token === "string" ? socket.handshake.auth.token : undefined) ??
      (typeof socket.handshake.headers.authorization === "string"
        ? socket.handshake.headers.authorization
        : undefined);
    try {
      const principal = verifyToken(authToken, cfg.jwtSecret);
      socket.data.principal = principal;
      next();
    } catch (err) {
      next(new Error(err instanceof Error ? err.message : "Unauthorized"));
    }
  });

  io.on("connection", (socket) => {
    const principal = socket.data.principal as VerifiedPrincipal;
    const room = tenantRoom(principal.tenant_id);
    void socket.join(room);
    socket.emit("connected", {
      tenant_id: principal.tenant_id,
      tenant_slug: principal.tenant_slug,
      kafka_mode: kafkaHandle.mode(),
    });
    socket.emit("history", hub.getHistory(principal.tenant_id));
  });

  hub.attachSocketServer(io);
  kafkaHandle = await startKafkaVerdictConsumer(cfg, hub);

  await new Promise<void>((resolve) => {
    server.listen(cfg.port, cfg.host, () => resolve());
  });

  const addr = server.address();
  const boundPort = typeof addr === "object" && addr ? addr.port : cfg.port;

  return {
    server,
    io,
    hub,
    port: () => boundPort,
    close: async () => {
      await kafkaHandle.stop();
      await new Promise<void>((resolve) => io.close(() => resolve()));
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
