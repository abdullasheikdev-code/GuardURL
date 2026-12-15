export type ShieldVerdict = "ALLOW" | "WARN" | "BLOCK";

export interface ExtensionSettings {
  enabled: boolean;
  gatewayUrl: string;
  apiKey: string;
}

export interface ScanDecision {
  url: string;
  host: string;
  verdict: ShieldVerdict;
  riskScore100: number;
  summary: string;
  checkedAt: number;
  latencyMs?: number;
}

export const DEFAULT_SETTINGS: ExtensionSettings = {
  enabled: true,
  gatewayUrl: "http://127.0.0.1:8085",
  apiKey: "",
};
