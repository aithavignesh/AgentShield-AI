"use client";

import React from "react";

export function AgentShieldLogo({
  compact = false,
  size = "md",
  subtitle,
  inverse = false,
}: {
  compact?: boolean;
  size?: "sm" | "md" | "lg";
  subtitle?: string;
  inverse?: boolean;
}) {
  const iconBox =
    size === "lg" ? "h-10 w-10 rounded-xl" : size === "sm" ? "h-7 w-7 rounded-lg" : "h-8 w-8 rounded-lg";
  const textSize =
    size === "lg" ? "text-base" : size === "sm" ? "text-xs" : "text-[15px]";

  return (
    <span className="inline-flex items-center gap-2.5">
      <span
        className={`${iconBox} relative flex shrink-0 items-center justify-center bg-[#C62828] shadow-sm`}
      >
        <svg
          viewBox="0 0 28 28"
          fill="none"
          aria-hidden="true"
          className="h-5 w-5"
        >
          <path
            d="M14 3.2L5.5 6.8V13.8C5.5 19.3 9.1 24.1 14 25.6C18.9 24.1 22.5 19.3 22.5 13.8V6.8L14 3.2Z"
            stroke="#FFFFFF"
            strokeWidth="2"
            strokeLinejoin="round"
            fill="#FFFFFF"
            fillOpacity="0.14"
          />
          <path
            d="M11.2 14.3L13.1 16.2L17.1 11.8"
            stroke="#FFFFFF"
            strokeWidth="2.1"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
      </span>
      {!compact && (
        <span className="min-w-0 leading-tight">
          <span className="flex items-center gap-1.5">
            <span
              className={`font-bold tracking-tight ${
                inverse ? "text-white" : "text-foreground"
              } ${textSize}`}
            >
              AgentShield
            </span>
            <span
              className={`rounded px-1.5 py-0.5 text-[10px] font-bold tracking-wide ${
                inverse
                  ? "bg-white/15 text-white"
                  : "bg-[#FEF2F2] text-[#991B1B] dark:bg-[#C62828]/20 dark:text-[#fca5a5]"
              }`}
            >
              AI
            </span>
          </span>
          {subtitle && (
            <span
              className={`block truncate text-[11px] ${
                inverse ? "text-neutral-300" : "text-subtle"
              }`}
            >
              {subtitle}
            </span>
          )}
        </span>
      )}
    </span>
  );
}
