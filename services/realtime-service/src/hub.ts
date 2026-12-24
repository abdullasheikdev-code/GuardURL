import type { Response } from "express";
import type { Server as SocketIOServer } from "socket.io";
import type { UrlVerdictFinalEvent } from "./verdict.js";

export function tenantRoom(tenantId: string): string {
  return `tenant:${tenantId}`;
}

export class TenantVerdictHub {
  private readonly historyLimit: number;
  private readonly historyByTenant = new Map<string, UrlVerdictFinalEvent[]>();
  private readonly sseClients = new Map<string, Set<Response>>();
  private io: SocketIOServer | null = null;
  private deliveredCount = 0;

  constructor(historyLimit = 50) {
    this.historyLimit = Math.max(1, historyLimit);
  }

  attachSocketServer(io: SocketIOServer): void {
    this.io = io;
  }

  registerSseClient(tenantId: string, res: Response): () => void {
    let set = this.sseClients.get(tenantId);
    if (!set) {
      set = new Set();
      this.sseClients.set(tenantId, set);
    }
    set.add(res);
    return () => {
      const clients = this.sseClients.get(tenantId);
      if (!clients) return;
      clients.delete(res);
      if (clients.size === 0) {
        this.sseClients.delete(tenantId);
      }
    };
  }

  /**
   * Broadcasts a validated final verdict strictly to the event's tenant room (Socket.IO + SSE)
   * and appends it to that tenant's bounded ring buffer.
   */
  broadcast(event: UrlVerdictFinalEvent): void {
    const list = this.historyByTenant.get(event.tenant_id) ?? [];
    const deduped = list.filter(
      (item) => item.event_id !== event.event_id && item.scan_id !== event.scan_id,
    );
    deduped.unshift(event);
    if (deduped.length > this.historyLimit) {
      deduped.length = this.historyLimit;
    }
    this.historyByTenant.set(event.tenant_id, deduped);
    this.deliveredCount += 1;

    if (this.io) {
      this.io.to(tenantRoom(event.tenant_id)).emit("verdict", event);
    }

    const sseSet = this.sseClients.get(event.tenant_id);
    if (sseSet && sseSet.size > 0) {
      const frame = `event: verdict\nid: ${event.event_id}\ndata: ${JSON.stringify(event)}\n\n`;
      for (const client of sseSet) {
        if (!client.writableEnded) {
          client.write(frame);
        }
      }
    }
  }

  getHistory(tenantId: string): UrlVerdictFinalEvent[] {
    return [...(this.historyByTenant.get(tenantId) ?? [])];
  }

  stats(): { total_verdicts_broadcast: number; active_sse_clients: number; active_tenants: number } {
    let activeSse = 0;
    for (const set of this.sseClients.values()) {
      activeSse += set.size;
    }
    return {
      total_verdicts_broadcast: this.deliveredCount,
      active_sse_clients: activeSse,
      active_tenants: this.historyByTenant.size,
    };
  }
}
