import type { ScanDecision } from "./types.js";

const EXECUTABLE_OR_SCRIPT_EXTS = [
  ".exe",
  ".msi",
  ".scr",
  ".bat",
  ".cmd",
  ".ps1",
  ".vbs",
  ".hta",
  ".lnk",
  ".iso",
  ".img",
  ".apk",
  ".dll",
];

export interface DownloadRiskAssessment {
  riskyExtension: boolean;
  extension: string;
  shouldBlock: boolean;
  reason: string;
}

export function extractFileExtension(filenameOrUrl: string): string {
  const clean = filenameOrUrl.split("?")[0]?.split("#")[0]?.trim().toLowerCase() ?? "";
  const idx = clean.lastIndexOf(".");
  if (idx < 0) return "";
  return clean.slice(idx);
}

export function assessDownloadSafety(
  filename: string,
  sourceUrl: string,
  urlDecision: ScanDecision | null,
): DownloadRiskAssessment {
  const ext = extractFileExtension(filename) || extractFileExtension(sourceUrl);
  const riskyExtension = EXECUTABLE_OR_SCRIPT_EXTS.includes(ext);

  if (urlDecision?.verdict === "BLOCK") {
    return {
      riskyExtension,
      extension: ext,
      shouldBlock: true,
      reason: `Blocked download from malicious source (${urlDecision.host}).`,
    };
  }
  if (riskyExtension && urlDecision?.verdict === "WARN") {
    return {
      riskyExtension: true,
      extension: ext,
      shouldBlock: true,
      reason: `Blocked suspicious executable/script download (${ext}) from unverified source.`,
    };
  }
  return {
    riskyExtension,
    extension: ext,
    shouldBlock: false,
    reason: riskyExtension
      ? `Executable file type (${ext}) from verified source.`
      : "Download source cleared pre-screening.",
  };
}
