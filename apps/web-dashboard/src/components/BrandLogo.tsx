"use client";

interface BrandLogoProps {
  compact?: boolean;
  darkSurface?: boolean;
}

export function BrandLogo({
  compact = false,
  darkSurface = false,
}: BrandLogoProps) {
  return (
    <div className="flex items-center gap-3 select-none">
      <div className="relative flex h-11 w-11 shrink-0 items-center justify-center rounded-2xl border border-[#c9a24d]/45 bg-gradient-to-br from-[#041a10] via-[#0a2f1e] to-[#0f472d] shadow-[0_10px_24px_-8px_rgba(6,44,28,0.55)]">
        <svg
          className="h-7 w-7"
          viewBox="0 0 48 48"
          fill="none"
          xmlns="http://www.w3.org/2000/svg"
          aria-hidden="true"
        >
          <defs>
            <linearGradient id="guardGoldRim" x1="8" y1="4" x2="40" y2="44" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#F5E19E" />
              <stop offset="50%" stopColor="#D4AF37" />
              <stop offset="100%" stopColor="#9E7621" />
            </linearGradient>
            <linearGradient id="guardEmeraldCore" x1="12" y1="10" x2="36" y2="38" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#6EE7B7" />
              <stop offset="55%" stopColor="#10B981" />
              <stop offset="100%" stopColor="#047857" />
            </linearGradient>
          </defs>

          <path
            d="M24 4L40 10.5V22.8C40 33.1 33.1 41.2 24 44.5C14.9 41.2 8 33.1 8 22.8V10.5L24 4Z"
            fill="#062116"
            stroke="url(#guardGoldRim)"
            strokeWidth="2"
          />
          <path
            d="M24 8.5L35.5 13.2V22.4C35.5 30.2 30.5 36.4 24 39.2C17.5 36.4 12.5 30.2 12.5 22.4V13.2L24 8.5Z"
            fill="#0A3321"
            stroke="#10B981"
            strokeOpacity="0.45"
            strokeWidth="1"
          />
          <path
            d="M17.2 24.1C17.2 20.6 20 17.8 23.5 17.8H26.4"
            stroke="url(#guardEmeraldCore)"
            strokeWidth="2.6"
            strokeLinecap="round"
          />
          <path
            d="M30.8 23.9C30.8 27.4 28 30.2 24.5 30.2H21.6"
            stroke="url(#guardGoldRim)"
            strokeWidth="2.6"
            strokeLinecap="round"
          />
          <circle cx="24" cy="24" r="2.7" fill="#F5E19E" />
        </svg>
      </div>

      {!compact && (
        <div className="leading-tight">
          <div className="flex items-center gap-2">
            <span
              className={`text-base font-extrabold tracking-tight ${
                darkSurface ? "text-white" : "text-[#062116]"
              }`}
            >
              Guard<span className="text-[#127a4b]">URL</span>
            </span>
            <span className="luxury-gold-badge">Enterprise</span>
          </div>
          <p
            className={`mt-0.5 text-[10px] font-semibold uppercase tracking-[0.16em] ${
              darkSurface ? "text-[#e5c97b]" : "text-[#7a6128]"
            }`}
          >
            Real-Time Web Threat Protection
          </p>
        </div>
      )}
    </div>
  );
}
