"use client";

import { useEffect, useRef, useState } from "react";
import {
  Download,
  Film,
  Maximize2,
  Pause,
  Play,
  RotateCcw,
  Sparkles,
  Upload,
  Zap,
} from "lucide-react";
import type { FastPathScanResponse } from "@/types/workbench";

interface ThreatCinemaStudioProps {
  latestScan: FastPathScanResponse | null;
  tenantSlug: string;
  role: string;
}

interface Chapter {
  id: number;
  title: string;
  subtitle: string;
  progress: number;
}

const CHAPTERS: Chapter[] = [
  { id: 0, title: "1. Access Verified", subtitle: "Workspace & Rate Quota", progress: 0.05 },
  { id: 1, title: "2. Known Threat Check", subtitle: "Instant Reputation Lookup", progress: 0.32 },
  { id: 2, title: "3. Link Inspection", subtitle: "25 Structural Signals", progress: 0.6 },
  { id: 3, title: "4. Policy & Audit", subtitle: "Verdict & Team Rules", progress: 0.85 },
];

type CanvasWithCapture = HTMLCanvasElement & {
  captureStream?: (fps?: number) => MediaStream;
};

export function ThreatCinemaStudio({
  latestScan,
  tenantSlug,
  role,
}: ThreatCinemaStudioProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const latestRef = useRef<FastPathScanResponse | null>(latestScan);
  const tenantRef = useRef<{ tenantSlug: string; role: string }>({ tenantSlug, role });

  const [playing, setPlaying] = useState<boolean>(true);
  const [speed, setSpeed] = useState<0.5 | 1 | 2>(1);
  const [chapterIdx, setChapterIdx] = useState<number>(0);
  const [customVideoSrc, setCustomVideoSrc] = useState<string | null>(null);
  const [customVideoName, setCustomVideoName] = useState<string | null>(null);
  const [recording, setRecording] = useState<boolean>(false);
  const [streamReady, setStreamReady] = useState<boolean>(false);

  const playingRef = useRef<boolean>(true);
  const speedRef = useRef<number>(1);
  const simPhaseRef = useRef<number>(0);
  const chapterIdxRef = useRef<number>(0);
  const progressSpanRef = useRef<HTMLSpanElement | null>(null);

  useEffect(() => {
    latestRef.current = latestScan;
  }, [latestScan]);

  useEffect(() => {
    tenantRef.current = { tenantSlug, role };
  }, [tenantSlug, role]);

  useEffect(() => {
    playingRef.current = playing;
  }, [playing]);

  useEffect(() => {
    speedRef.current = speed;
  }, [speed]);

  useEffect(() => {
    const videoEl = videoRef.current;
    if (customVideoSrc && videoEl) {
      videoEl.srcObject = null;
      videoEl.src = customVideoSrc;
      void videoEl.play().catch(() => undefined);
    }
  }, [customVideoSrc]);

  useEffect(() => {
    const canvas = canvasRef.current as CanvasWithCapture | null;
    const videoEl = videoRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let streamAttached = false;
    if (!customVideoSrc && videoEl && typeof canvas.captureStream === "function") {
      try {
        const stream = canvas.captureStream(30);
        videoEl.src = "";
        videoEl.srcObject = stream;
        void videoEl.play().catch(() => undefined);
        streamAttached = true;
        setStreamReady(true);
      } catch {
        setStreamReady(false);
      }
    }

    let rafId = 0;
    let lastTs = performance.now();

    const drawFrame = (now: number) => {
      const dt = Math.min(0.05, (now - lastTs) / 1000);
      lastTs = now;
      if (playingRef.current) {
        simPhaseRef.current = (simPhaseRef.current + dt * 0.11 * speedRef.current) % 1;
      }
      const p = simPhaseRef.current;
      const nextChapter = p < 0.25 ? 0 : p < 0.52 ? 1 : p < 0.78 ? 2 : 3;
      if (nextChapter !== chapterIdxRef.current) {
        chapterIdxRef.current = nextChapter;
        setChapterIdx(nextChapter);
      }
      if (progressSpanRef.current) {
        progressSpanRef.current.textContent = `${String(Math.round(p * 100))}%`;
      }

      const w = canvas.width;
      const h = canvas.height;
      const scan = latestRef.current;
      const auth = tenantRef.current;

      // Deep lush botanical emerald backdrop matching hero aesthetic
      ctx.fillStyle = "#061b12";
      ctx.fillRect(0, 0, w, h);

      const g1 = ctx.createRadialGradient(w * 0.22, h * 0.22, 10, w * 0.22, h * 0.22, 260);
      g1.addColorStop(0, "rgba(34, 197, 94, 0.34)");
      g1.addColorStop(1, "rgba(34, 197, 94, 0)");
      ctx.fillStyle = g1;
      ctx.fillRect(0, 0, w, h);

      const g2 = ctx.createRadialGradient(w * 0.82, h * 0.3, 10, w * 0.82, h * 0.3, 250);
      g2.addColorStop(0, "rgba(45, 212, 191, 0.24)");
      g2.addColorStop(1, "rgba(45, 212, 191, 0)");
      ctx.fillStyle = g2;
      ctx.fillRect(0, 0, w, h);

      ctx.strokeStyle = "rgba(167, 243, 208, 0.06)";
      ctx.lineWidth = 1;
      for (let gx = 40; gx < w; gx += 48) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, h);
        ctx.stroke();
      }
      for (let gy = 40; gy < h; gy += 48) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(w, gy);
        ctx.stroke();
      }

      // Header HUD bar
      ctx.fillStyle = "rgba(10, 41, 27, 0.85)";
      ctx.fillRect(28, 22, w - 56, 54);
      ctx.strokeStyle = "rgba(74, 222, 128, 0.28)";
      ctx.strokeRect(28, 22, w - 56, 54);

      ctx.fillStyle = "#ecfdf5";
      ctx.font = "bold 16px Inter, system-ui, sans-serif";
      ctx.fillText("GUARDURL REAL-TIME THREAT ENGINE", 46, 55);

      const humanVerdict = !scan
        ? "ACTIVE · REAL-TIME PROTECTION"
        : scan.verdict === "BLOCK"
          ? `THREAT BLOCKED · ${scan.latency_ms.total.toFixed(1)} ms`
          : scan.verdict === "ALLOW"
            ? `VERIFIED SAFE · ${scan.latency_ms.total.toFixed(1)} ms`
            : `HELD FOR REVIEW · ${scan.latency_ms.total.toFixed(1)} ms`;
      ctx.fillStyle =
        scan?.verdict === "BLOCK"
          ? "#fb7185"
          : scan?.verdict === "ALLOW"
            ? "#4ade80"
            : "#fbbf24";
      ctx.font = "bold 14px monospace";
      ctx.textAlign = "right";
      ctx.fillText(humanVerdict, w - 46, 54);
      ctx.textAlign = "left";

      // 4 Stage Pipeline Cards
      const nodes = [
        { title: "Workspace Gate", sub: `${auth.tenantSlug}`, accent: "#4ade80", x: 112 },
        { title: "Reputation Check", sub: scan?.bloom_hit ? "Known Threat Match" : "Verified Lookup", accent: "#2dd4bf", x: 318 },
        { title: "Link Inspection", sub: "25 Link Signals", accent: "#a3e635", x: 524 },
        { title: "Policy Decision", sub: scan?.policy_override ? "Rule Applied" : "Auto-Evaluated", accent: "#e5c97b", x: 730 },
      ];

      ctx.strokeStyle = "rgba(167, 243, 208, 0.25)";
      ctx.lineWidth = 3;
      ctx.beginPath();
      ctx.moveTo(112, 185);
      ctx.lineTo(730, 185);
      ctx.stroke();

      const pulseX = 112 + p * (730 - 112);
      const beamGrad = ctx.createLinearGradient(Math.max(112, pulseX - 110), 185, pulseX + 10, 185);
      beamGrad.addColorStop(0, "rgba(74, 222, 128, 0)");
      beamGrad.addColorStop(0.7, "#4ade80");
      beamGrad.addColorStop(1, "#a3e635");
      ctx.strokeStyle = beamGrad;
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.moveTo(Math.max(112, pulseX - 110), 185);
      ctx.lineTo(pulseX, 185);
      ctx.stroke();

      ctx.fillStyle = "#ffffff";
      ctx.beginPath();
      ctx.arc(pulseX, 185, 6.5, 0, Math.PI * 2);
      ctx.fill();

      nodes.forEach((node, idx) => {
        const active = Math.abs(pulseX - node.x) < 95 || idx === chapterIdxRef.current;
        const bx = node.x - 82;
        const by = 138;
        ctx.fillStyle = active ? "rgba(17, 65, 44, 0.96)" : "rgba(8, 33, 22, 0.88)";
        ctx.fillRect(bx, by, 164, 94);
        ctx.strokeStyle = active ? node.accent : "rgba(255, 255, 255, 0.14)";
        ctx.lineWidth = active ? 2 : 1;
        ctx.strokeRect(bx, by, 164, 94);

        ctx.fillStyle = node.accent;
        ctx.font = "bold 14px Inter, system-ui, sans-serif";
        ctx.fillText(node.title, bx + 14, by + 35);
        ctx.fillStyle = "#d1fae5";
        ctx.font = "12px monospace";
        ctx.fillText(node.sub.slice(0, 18), bx + 14, by + 63);
      });

      // Bottom Bento split
      ctx.fillStyle = "rgba(8, 33, 22, 0.9)";
      ctx.fillRect(28, 266, 480, 184);
      ctx.strokeStyle = "rgba(74, 222, 128, 0.2)";
      ctx.lineWidth = 1;
      ctx.strokeRect(28, 266, 480, 184);

      ctx.fillStyle = "#d1fae5";
      ctx.font = "bold 13px Inter, system-ui, sans-serif";
      ctx.fillText("LIVE SPEED & ACTIVITY PULSE", 46, 294);

      for (let i = 0; i < 36; i++) {
        const wave =
          0.45 +
          0.35 * Math.sin(p * Math.PI * 6 + i * 0.45) +
          0.2 * Math.cos(i * 0.9 - p * Math.PI * 4);
        const barH = Math.max(12, Math.min(110, wave * 96));
        const barX = 46 + i * 12.2;
        const barY = 430 - barH;
        const barGrad = ctx.createLinearGradient(barX, barY, barX, 430);
        barGrad.addColorStop(0, i % 3 === 0 ? "#a3e635" : i % 2 === 0 ? "#2dd4bf" : "#22c55e");
        barGrad.addColorStop(1, "rgba(6, 78, 59, 0.2)");
        ctx.fillStyle = barGrad;
        ctx.fillRect(barX, barY, 8, barH);
      }

      ctx.fillStyle = "rgba(8, 33, 22, 0.9)";
      ctx.fillRect(526, 266, w - 554, 184);
      ctx.strokeStyle = "rgba(74, 222, 128, 0.2)";
      ctx.strokeRect(526, 266, w - 554, 184);

      ctx.fillStyle = "#d1fae5";
      ctx.font = "bold 13px Inter, system-ui, sans-serif";
      ctx.fillText("THREAT RISK INDEX", 544, 294);

      const calProb = scan ? scan.calibrated_prob : 0.42;
      const riskScore100 = Math.round(calProb * 100);
      const meterColor =
        calProb >= 0.7 ? "#fb7185" : calProb <= 0.15 ? "#4ade80" : "#fbbf24";

      ctx.fillStyle = "#ffffff";
      ctx.font = "bold 36px monospace";
      ctx.fillText(`${String(riskScore100)} / 100`, 544, 344);

      ctx.fillStyle = "#a7f3d0";
      ctx.font = "12px monospace";
      ctx.fillText(
        scan ? `Host: ${scan.normalized_host.slice(0, 17)}` : "Waiting for link scan",
        544,
        376,
      );
      ctx.fillText(
        scan
          ? `Checked in ${scan.latency_ms.total.toFixed(1)} ms`
          : "Real-time isolated inspection",
        544,
        400,
      );

      // Precision circular threat dial on canvas instead of flat autofill bar
      const dialCx = w - 82;
      const dialCy = 368;
      const dialR = 38;
      ctx.strokeStyle = "rgba(167, 243, 208, 0.16)";
      ctx.lineWidth = 8;
      ctx.beginPath();
      ctx.arc(dialCx, dialCy, dialR, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = meterColor;
      ctx.lineWidth = 8;
      ctx.lineCap = "round";
      ctx.beginPath();
      ctx.arc(
        dialCx,
        dialCy,
        dialR,
        -Math.PI / 2,
        -Math.PI / 2 + Math.max(0.15, calProb) * Math.PI * 2,
      );
      ctx.stroke();
      ctx.lineCap = "butt";

      rafId = requestAnimationFrame(drawFrame);
    };

    rafId = requestAnimationFrame(drawFrame);
    return () => {
      cancelAnimationFrame(rafId);
      if (streamAttached && videoEl && videoEl.srcObject) {
        const tracks = (videoEl.srcObject as MediaStream).getTracks();
        tracks.forEach((t) => t.stop());
      }
    };
  }, [customVideoSrc]);

  const handleTogglePlay = () => {
    const next = !playing;
    setPlaying(next);
    const v = videoRef.current;
    if (v) {
      if (next) {
        void v.play().catch(() => undefined);
      } else {
        v.pause();
      }
    }
  };

  const handleUploadVideo = (files: FileList | null) => {
    const file = files?.[0];
    if (!file) return;
    const objUrl = URL.createObjectURL(file);
    setCustomVideoSrc(objUrl);
    setCustomVideoName(file.name);
    setPlaying(true);
  };

  const handleRecordClip = () => {
    const canvas = canvasRef.current as CanvasWithCapture | null;
    if (!canvas || typeof canvas.captureStream !== "function" || typeof MediaRecorder === "undefined") {
      return;
    }
    setRecording(true);
    const stream = canvas.captureStream(30);
    const recorder = new MediaRecorder(stream, { mimeType: "video/webm" });
    const chunks: Blob[] = [];
    recorder.ondataavailable = (ev: BlobEvent) => {
      if (ev.data.size > 0) chunks.push(ev.data);
    };
    recorder.onstop = () => {
      const blob = new Blob(chunks, { type: "video/webm" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = "guardurl-protection-flow.webm";
      a.click();
      URL.revokeObjectURL(url);
      setRecording(false);
    };
    recorder.start();
    window.setTimeout(() => {
      if (recorder.state === "recording") {
        recorder.stop();
      }
    }, 3000);
  };

  const handlePiP = async () => {
    const v = videoRef.current;
    const canvas = canvasRef.current as CanvasWithCapture | null;
    if (v && canvas && !customVideoSrc && !v.srcObject && typeof canvas.captureStream === "function") {
      try {
        v.srcObject = canvas.captureStream(30);
        await v.play();
      } catch {
        return;
      }
    }
    if (v && document.pictureInPictureEnabled && v.readyState >= 1) {
      try {
        if (document.pictureInPictureElement) {
          await document.exitPictureInPicture();
        } else {
          await v.requestPictureInPicture();
        }
      } catch {
        // Ignore if browser policy denies PiP
      }
    }
  };

  return (
    <div className="flex h-full flex-col justify-between rounded-3xl border border-emerald-300/20 bg-[#051a11]/90 p-4 text-white shadow-[0_24px_55px_-16px_rgba(0,0,0,0.65)] backdrop-blur-xl">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <div className="flex h-7 w-7 items-center justify-center rounded-xl bg-emerald-500/25 ring-1 ring-emerald-400/40">
            <Film className="h-3.5 w-3.5 text-emerald-300" />
          </div>
          <div>
            <div className="flex items-center gap-2 text-xs font-semibold text-white">
              <span>Live Shield Walkthrough</span>
              <span className="inline-flex items-center gap-1 rounded-full bg-emerald-400/20 px-2 py-0.5 text-[10px] font-semibold text-emerald-200">
                <Sparkles className="h-2.5 w-2.5" />
                HD Video
              </span>
            </div>
            <p className="text-[11px] text-emerald-200/70">
              {customVideoName
                ? `Playing: ${customVideoName}`
                : streamReady
                  ? "Live interactive video preview"
                  : "Animated protection visualizer"}
            </p>
          </div>
        </div>

        <div className="flex items-center gap-1.5">
          {customVideoSrc && (
            <button
              type="button"
              onClick={() => {
                setCustomVideoSrc(null);
                setCustomVideoName(null);
              }}
              className="inline-flex items-center gap-1 rounded-lg border border-white/15 bg-black/30 px-2 py-1 text-[11px] text-emerald-100 hover:bg-black/50"
            >
              <RotateCcw className="h-3 w-3" />
              <span>Live</span>
            </button>
          )}
          <label className="inline-flex cursor-pointer items-center gap-1 rounded-lg border border-white/15 bg-black/30 px-2 py-1 text-[11px] text-emerald-100 transition hover:bg-black/50">
            <Upload className="h-3 w-3 text-emerald-300" />
            <span>Load Clip</span>
            <input
              type="file"
              accept="video/mp4,video/webm,video/*"
              className="hidden"
              onChange={(e) => {
                handleUploadVideo(e.target.files);
              }}
            />
          </label>
          <button
            type="button"
            disabled={recording}
            onClick={handleRecordClip}
            title="Download 3s WebM preview"
            className="inline-flex items-center gap-1 rounded-lg border border-emerald-400/35 bg-emerald-500/20 px-2 py-1 text-[11px] font-medium text-emerald-100 transition hover:bg-emerald-500/30 disabled:opacity-50"
          >
            <Download className="h-3 w-3" />
            <span>{recording ? "Saving..." : "Save Clip"}</span>
          </button>
        </div>
      </div>

      <div className="relative aspect-video w-full overflow-hidden rounded-2xl border border-emerald-400/25 bg-[#04140d] shadow-inner">
        <canvas
          ref={canvasRef}
          width={842}
          height={474}
          className={customVideoSrc ? "hidden" : "h-full w-full object-cover"}
        />
        <video
          ref={videoRef}
          autoPlay
          loop
          muted
          playsInline
          controls={Boolean(customVideoSrc)}
          className={customVideoSrc ? "h-full w-full object-cover" : "hidden"}
        />
        {!customVideoSrc && (
          <div className="pointer-events-none absolute bottom-2 left-2.5 right-2.5 flex items-center justify-between rounded-xl border border-white/15 bg-[#041a10]/75 px-3 py-1.5 text-[11px] backdrop-blur-md">
            <span className="font-semibold text-emerald-300">
              {CHAPTERS[chapterIdx]?.title ?? "Protection Flow"}
            </span>
            <span className="hidden text-emerald-100/80 sm:inline">
              {CHAPTERS[chapterIdx]?.subtitle}
            </span>
          </div>
        )}
      </div>

      <div className="mt-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleTogglePlay}
              className="inline-flex h-8 w-8 items-center justify-center rounded-xl bg-gradient-to-r from-[#5ea826] to-[#10b981] text-white shadow-md transition hover:brightness-110"
              aria-label={playing ? "Pause video telemetry" : "Play video telemetry"}
            >
              {playing ? <Pause className="h-3.5 w-3.5" /> : <Play className="h-3.5 w-3.5" />}
            </button>

            <div className="flex items-center rounded-xl border border-white/15 bg-black/30 p-0.5 font-mono text-[11px]">
              {([0.5, 1, 2] as const).map((rate) => (
                <button
                  key={rate}
                  type="button"
                  onClick={() => {
                    setSpeed(rate);
                    if (videoRef.current && customVideoSrc) {
                      videoRef.current.playbackRate = rate;
                    }
                  }}
                  className={`rounded-lg px-2 py-0.5 transition ${
                    speed === rate
                      ? "bg-emerald-500/35 font-semibold text-white"
                      : "text-emerald-200/70 hover:text-white"
                  }`}
                >
                  {rate}x
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => {
                void handlePiP();
              }}
              className="inline-flex items-center gap-1 rounded-xl border border-white/15 bg-black/30 px-2.5 py-1 text-[11px] text-emerald-100 hover:bg-black/50"
            >
              <Maximize2 className="h-3 w-3" />
              <span>Pop-Out</span>
            </button>
          </div>

          <div className="flex items-center gap-1.5 font-mono text-[11px] text-emerald-200/80">
            <Zap className="h-3 w-3 text-lime-300" />
            <span ref={progressSpanRef}>0%</span>
          </div>
        </div>

        <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
          {CHAPTERS.map((ch) => {
            const active = chapterIdx === ch.id;
            return (
              <button
                key={ch.id}
                type="button"
                onClick={() => {
                  simPhaseRef.current = ch.progress;
                  setChapterIdx(ch.id);
                }}
                className={`rounded-xl border px-2 py-1.5 text-left transition ${
                  active
                    ? "border-emerald-300/60 bg-emerald-500/25 text-white"
                    : "border-white/10 bg-black/25 text-emerald-100/70 hover:border-white/25 hover:text-white"
                }`}
              >
                <div className="truncate text-[10px] font-semibold">{ch.title}</div>
                <div className="truncate text-[9px] text-emerald-200/65">{ch.subtitle}</div>
              </button>
            );
          })}
        </div>
      </div>
    </div>
  );
}
