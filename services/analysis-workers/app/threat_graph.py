"""Global Threat Intelligence Graph linking domains, IPs, ASNs, TLS certs, redirects, and brands.

Explicitly enforces:
  1. **Zero guilt-by-CDN:** Shared CDN/cloud hosting (Cloudflare, Fastly, Akamai, CloudFront, etc.)
     is flagged ``shared_cdn_suppressed=True`` with low edge weight so multi-tenant CDN co-hosting
     never creates false campaign attribution.
  2. **Strict tenant isolation:** Tenant-private scan observations (``tenant_id != None``) are
     only visible to that tenant; global public feeds (``tenant_id=None``) are shared safely.
  3. **Explainable edges:** Every correlation cites source, evidence text, and confidence.
"""

from __future__ import annotations

from collections import defaultdict, deque
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

_SHARED_CDN_KEYWORDS = (
    "cloudflare",
    "fastly",
    "akamai",
    "cloudfront",
    "amazon",
    "aws",
    "google cloud",
    "google llc",
    "azure",
    "microsoft",
    "vercel",
    "netlify",
    "shopify",
    "incapsula",
    "imperva",
)

_HIGH_SPECIFICITY_MIN_WEIGHT = 0.65


@dataclass(frozen=True, slots=True)
class GraphNode:
    node_id: str
    node_type: str
    node_value: str
    tenant_id: str | None
    is_shared_cdn: bool
    metadata: dict[str, Any]


@dataclass(frozen=True, slots=True)
class GraphEdge:
    src: str
    dst: str
    edge_type: str
    weight: float
    shared_cdn_suppressed: bool
    confidence: int
    evidence: str
    source: str
    tenant_id: str | None
    observed_at: str


def _is_shared_cdn_infra(label: str) -> bool:
    low = (label or "").strip().lower()
    return any(kw in low for kw in _SHARED_CDN_KEYWORDS)


class ThreatIntelGraph:
    """In-memory tenant-aware Threat Intelligence Graph & campaign correlator."""

    def __init__(self) -> None:
        self._nodes: dict[str, GraphNode] = {}
        self._edges: list[GraphEdge] = []
        self._adj: dict[str, list[GraphEdge]] = defaultdict(list)

    def _node_key(self, node_type: str, node_value: str) -> str:
        return f"{node_type}:{node_value.strip().lower()}"

    def add_node(
        self,
        *,
        node_type: str,
        node_value: str,
        tenant_id: str | None,
        is_shared_cdn: bool = False,
        metadata: dict[str, Any] | None = None,
    ) -> str:
        clean_val = node_value.strip().lower()
        key = self._node_key(node_type, clean_val)
        existing = self._nodes.get(key)
        # Global node (None) takes visibility precedence; otherwise merge same-tenant metadata cleanly
        resolved_tenant = None if (existing and existing.tenant_id is None) else tenant_id
        self._nodes[key] = GraphNode(
            node_id=key,
            node_type=node_type,
            node_value=clean_val,
            tenant_id=resolved_tenant,
            is_shared_cdn=is_shared_cdn or bool(existing and existing.is_shared_cdn),
            metadata={**(existing.metadata if existing else {}), **(metadata or {})},
        )
        return key

    def add_edge(
        self,
        *,
        src_type: str,
        src_val: str,
        dst_type: str,
        dst_val: str,
        edge_type: str,
        weight: float,
        confidence: int,
        evidence: str,
        source: str,
        tenant_id: str | None,
        shared_cdn_suppressed: bool = False,
    ) -> None:
        src_id = self.add_node(
            node_type=src_type,
            node_value=src_val,
            tenant_id=tenant_id,
        )
        dst_id = self.add_node(
            node_type=dst_type,
            node_value=dst_val,
            tenant_id=tenant_id,
            is_shared_cdn=shared_cdn_suppressed,
        )
        now_iso = datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")
        edge = GraphEdge(
            src=src_id,
            dst=dst_id,
            edge_type=edge_type,
            weight=round(float(weight), 3),
            shared_cdn_suppressed=shared_cdn_suppressed,
            confidence=int(confidence),
            evidence=evidence,
            source=source,
            tenant_id=tenant_id,
            observed_at=now_iso,
        )
        self._edges.append(edge)
        self._adj[src_id].append(edge)
        # Add reverse lookup copy for undirected discovery traversal while keeping direction noted
        rev = GraphEdge(
            src=dst_id,
            dst=src_id,
            edge_type=edge_type,
            weight=edge.weight,
            shared_cdn_suppressed=shared_cdn_suppressed,
            confidence=edge.confidence,
            evidence=evidence,
            source=source,
            tenant_id=tenant_id,
            observed_at=now_iso,
        )
        self._adj[dst_id].append(rev)

    def ingest_observation(
        self,
        *,
        tenant_id: str | None,
        domain: str,
        verdict: str,
        risk_score: int,
        enrichment_data: dict[str, Any] | None = None,
        matched_brand: str | None = None,
        visual_dhash: str | None = None,
        source: str = "analysis_workers",
    ) -> str:
        """Ingest DNS, ASN, TLS, redirect, brand, and visual indicators into the graph."""
        enr = enrichment_data or {}
        clean_dom = domain.strip().lower()
        dom_id = self.add_node(
            node_type="DOMAIN",
            node_value=clean_dom,
            tenant_id=tenant_id,
            metadata={"verdict": verdict, "risk_score": int(risk_score)},
        )

        dns_info = enr.get("dns") or {}
        asn_hint = str(dns_info.get("asn_org") or dns_info.get("asn") or enr.get("asn_org") or "")
        cdn_infra = _is_shared_cdn_infra(asn_hint)

        for ip in (dns_info.get("addresses") or []):
            ip_s = str(ip).strip()
            if not ip_s:
                continue
            self.add_edge(
                src_type="DOMAIN",
                src_val=clean_dom,
                dst_type="IP",
                dst_val=ip_s,
                edge_type="RESOLVES_TO_IP",
                weight=0.10 if cdn_infra else 0.78,
                confidence=90,
                evidence=(
                    f"DNS A/AAAA resolution to shared CDN IP {ip_s} ({asn_hint}); campaign correlation suppressed"
                    if cdn_infra
                    else f"DNS A/AAAA resolution to dedicated IP {ip_s}"
                ),
                source=source,
                tenant_id=tenant_id,
                shared_cdn_suppressed=cdn_infra,
            )

        if asn_hint:
            self.add_edge(
                src_type="DOMAIN",
                src_val=clean_dom,
                dst_type="ASN",
                dst_val=asn_hint,
                edge_type="ANNOUNCED_BY_ASN",
                weight=0.10 if cdn_infra else 0.45,
                confidence=80,
                evidence=f"Hosted on ASN/provider '{asn_hint}'",
                source=source,
                tenant_id=tenant_id,
                shared_cdn_suppressed=cdn_infra,
            )

        tls_info = enr.get("tls") or {}
        cert_fp = str(tls_info.get("fingerprint_sha256") or tls_info.get("serial") or "").strip()
        if cert_fp:
            # Wildcard shared CDN certs (e.g. Cloudflare Universal SSL) also get suppressed if cdn_infra
            self.add_edge(
                src_type="DOMAIN",
                src_val=clean_dom,
                dst_type="TLS_CERT",
                dst_val=cert_fp,
                edge_type="USES_TLS_CERT",
                weight=0.15 if cdn_infra else 0.88,
                confidence=95,
                evidence=f"Serves TLS certificate fingerprint/serial {cert_fp[:24]}",
                source=source,
                tenant_id=tenant_id,
                shared_cdn_suppressed=cdn_infra,
            )

        redir_info = enr.get("redirects") or {}
        for hop in (redir_info.get("hops") or []):
            hop_url = str(hop.get("url") or "")
            hop_host = (urlsplit(hop_url).hostname or "").strip().lower()
            if hop_host and hop_host != clean_dom:
                self.add_edge(
                    src_type="DOMAIN",
                    src_val=clean_dom,
                    dst_type="REDIRECT_TARGET",
                    dst_val=hop_host,
                    edge_type="REDIRECTS_TO",
                    weight=0.82,
                    confidence=90,
                    evidence=f"HTTP/JS redirect chain points to host {hop_host}",
                    source=source,
                    tenant_id=tenant_id,
                )

        if matched_brand:
            self.add_edge(
                src_type="DOMAIN",
                src_val=clean_dom,
                dst_type="BRAND",
                dst_val=matched_brand,
                edge_type="TARGETS_BRAND",
                weight=0.68,
                confidence=82,
                evidence=f"Detected impersonation/brand targeting against '{matched_brand}'",
                source=source,
                tenant_id=tenant_id,
            )

        if visual_dhash:
            self.add_edge(
                src_type="DOMAIN",
                src_val=clean_dom,
                dst_type="VISUAL_DHASH",
                dst_val=visual_dhash,
                edge_type="SHARES_VISUAL_TEMPLATE",
                weight=0.90,
                confidence=90,
                evidence=f"Rendered page shares visual template dHash {visual_dhash}",
                source=source,
                tenant_id=tenant_id,
            )

        return dom_id

    def _edge_visible(self, edge: GraphEdge, tenant_id: str | None) -> bool:
        return edge.tenant_id is None or (tenant_id is not None and edge.tenant_id == tenant_id)

    def _node_visible(self, node: GraphNode, tenant_id: str | None) -> bool:
        return node.tenant_id is None or (tenant_id is not None and node.tenant_id == tenant_id)

    def related_domains(
        self,
        domain: str,
        *,
        tenant_id: str | None,
        max_hops: int = 2,
        include_suppressed_cdn: bool = False,
    ) -> dict[str, Any]:
        """Find related domains with explicit relationship evidence and CDN suppression audit."""
        start_id = self._node_key("DOMAIN", domain)
        start_node = self._nodes.get(start_id)
        if not start_node or not self._node_visible(start_node, tenant_id):
            return {
                "query_domain": domain.lower(),
                "found": False,
                "related_domains": [],
                "suppressed_cdn_links": 0,
                "nodes": [],
                "edges": [],
            }

        visited_depth: dict[str, int] = {start_id: 0}
        queue: deque[tuple[str, int]] = deque([(start_id, 0)])
        collected_edges: list[dict[str, Any]] = []
        collected_nodes: dict[str, dict[str, Any]] = {start_id: asdict(start_node)}
        suppressed_count = 0

        while queue:
            cur, depth = queue.popleft()
            if depth >= max_hops:
                continue
            for edge in self._adj.get(cur, ()):
                if not self._edge_visible(edge, tenant_id):
                    continue
                if edge.shared_cdn_suppressed and not include_suppressed_cdn:
                    suppressed_count += 1
                    continue
                if edge.weight < _HIGH_SPECIFICITY_MIN_WEIGHT and not include_suppressed_cdn:
                    continue
                nxt = edge.dst
                nxt_node = self._nodes.get(nxt)
                if not nxt_node or not self._node_visible(nxt_node, tenant_id):
                    continue
                collected_nodes[nxt] = asdict(nxt_node)
                collected_edges.append(asdict(edge))
                if nxt not in visited_depth:
                    visited_depth[nxt] = depth + 1
                    queue.append((nxt, depth + 1))

        related = [
            {
                "domain": n["node_value"],
                "risk_score": n["metadata"].get("risk_score"),
                "verdict": n["metadata"].get("verdict"),
            }
            for nid, n in collected_nodes.items()
            if n["node_type"] == "DOMAIN" and nid != start_id
        ]
        return {
            "query_domain": domain.lower(),
            "found": True,
            "related_domains": related,
            "suppressed_cdn_links": suppressed_count,
            "nodes": list(collected_nodes.values()),
            "edges": collected_edges,
        }

    def detect_campaigns(
        self,
        *,
        tenant_id: str | None,
        min_domains: int = 2,
    ) -> list[dict[str, Any]]:
        """Cluster high-confidence non-CDN infrastructure components into explainable campaigns."""
        visited: set[str] = set()
        campaigns: list[dict[str, Any]] = []

        for nid, node in self._nodes.items():
            if node.node_type != "DOMAIN" or nid in visited or not self._node_visible(node, tenant_id):
                continue
            comp_nodes: list[GraphNode] = []
            comp_edges: list[GraphEdge] = []
            q: deque[str] = deque([nid])
            visited.add(nid)

            while q:
                cur = q.popleft()
                cnode = self._nodes[cur]
                comp_nodes.append(cnode)
                for edge in self._adj.get(cur, ()):
                    if not self._edge_visible(edge, tenant_id):
                        continue
                    if edge.shared_cdn_suppressed or edge.weight < _HIGH_SPECIFICITY_MIN_WEIGHT:
                        continue
                    comp_edges.append(edge)
                    if edge.dst not in visited:
                        dst_node = self._nodes.get(edge.dst)
                        if dst_node and self._node_visible(dst_node, tenant_id):
                            visited.add(edge.dst)
                            q.append(edge.dst)

            domains = sorted({n.node_value for n in comp_nodes if n.node_type == "DOMAIN"})
            if len(domains) >= min_domains:
                pivot_indicators = sorted(
                    {
                        f"{n.node_type}:{n.node_value}"
                        for n in comp_nodes
                        if n.node_type != "DOMAIN"
                    }
                )
                campaigns.append(
                    {
                        "campaign_id": f"cmp-{domains[0]}",
                        "domain_count": len(domains),
                        "domains": domains,
                        "shared_indicators": pivot_indicators,
                        "edge_count": len(comp_edges) // 2,
                    }
                )
        return sorted(campaigns, key=lambda c: int(c["domain_count"]), reverse=True)
