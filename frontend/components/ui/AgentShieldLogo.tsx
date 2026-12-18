"use client";

import React, { useId } from "react";

export function AgentShieldLogo({
  compact = false,
  size = "md",
  subtitle,
}: {
  compact?: boolean;
  size?: "sm" | "md" | "lg";
  subtitle?: string;
}) {
  const uid = useId().replace(/:/g, "");
  const gradId = `as-shield-${uid}`;
  const pulseId = `as-pulse-${uid}`;

  const iconBox =
    size === "lg" ? "h-10 w-10" : size === "sm" ? "h-7 w-7" : "h-8 w-8";
  const textSize =
    size === "lg" ? "text-base" : size === "sm" ? "text-xs" : "text-sm";

  return (
    <span className="inline-flex items-center gap-2.5">
      <span
        className={`${iconBox} relative flex shrink-0 items-center justify-center rounded-xl bg-[#10172A] shadow-sm ring-1 ring-[#356DF3]/35`}
      >
        <svg
          viewBox="0 0 36 36"
          fill="none"
          aria-hidden="true"
          className="h-5/6 w-5/6"
        >
          <defs>
            <linearGradient id={gradId} x1="4" y1="3" x2="32" y2="33" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#356DF3" />
              <stop offset="55%" stopColor="#17C8D4" />
              <stop offset="100%" stopColor="#7957E8" />
            </linearGradient>
            <linearGradient id={pulseId} x1="11" y1="12" x2="25" y2="24" gradientUnits="userSpaceOnUse">
              <stop offset="0%" stopColor="#FFFFFF" />
              <stop offset="100%" stopColor="#17C8D4" />
            </linearGradient>
          </defs>
          <path
            d="M18 3.5L6.5 8.2V17.4C6.5 24.6 11.4 30.8 18 32.8C24.6 30.8 29.5 24.6 29.5 17.4V8.2L18 3.5Z"
            fill={`url(#${gradId})`}
            fillOpacity="0.18"
            stroke={`url(#${gradId})`}
            strokeWidth="2.1"
            strokeLinejoin="round"
          />
          <path
            d="M18 11.5L13.5 19.5H17.4L16.5 24.5L22.5 16.5H18.4L19.5 11.5H18Z"
            fill={`url(#${pulseId})`}
          />
          <circle cx="18" cy="8.5" r="1.4" fill="#17C8D4" />
        </svg>
      </span>
      {!compact && (
        <span className="min-w-0 leading-tight">
          <span className="flex items-center gap-1.5">
            <span className={`font-semibold tracking-tight text-foreground ${textSize}`}>
              AgentShield
            </span>
            <span className="rounded bg-[#356DF3]/15 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-[#356DF3] dark:text-[#17C8D4]">
              AI
            </span>
          </span>
          {subtitle && (
            <span className="block truncate text-[11px] text-subtle">
              {subtitle}
            </span>
          )}
        </span>
      )}
    </span>
  );
}
