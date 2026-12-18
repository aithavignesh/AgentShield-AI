"use client";

import React, { useEffect, useState } from "react";
import { clsx } from "clsx";
import { Check, Copy, Eye, EyeOff, Loader2, X } from "lucide-react";
import { twMerge } from "tailwind-merge";

export function cn(...inputs: Array<string | undefined | null | false>) {
  return twMerge(clsx(inputs));
}

export function Skeleton({ className }: { className?: string }) {
  return (
    <div
      className={cn("skeleton-shimmer rounded-lg", className)}
      aria-hidden="true"
    />
  );
}

export function MetricTileSkeleton() {
  return (
    <Card className="px-4 py-4">
      <div className="flex items-center justify-between gap-2">
        <Skeleton className="h-3.5 w-24" />
        <Skeleton className="h-6 w-6 rounded-lg" />
      </div>
      <div className="mt-3 flex items-baseline justify-between gap-2">
        <Skeleton className="h-7 w-16" />
        <Skeleton className="h-3 w-20" />
      </div>
    </Card>
  );
}

export function TableSkeleton({ rows = 5 }: { rows?: number }) {
  return (
    <div className="space-y-2.5 p-5">
      {Array.from({ length: rows }).map((_, i) => (
        <Skeleton key={i} className="h-10 w-full" />
      ))}
    </div>
  );
}

export function Card({
  className,
  children,
}: {
  className?: string;
  children: React.ReactNode;
}) {
  return (
    <div
      className={cn(
        "card-elevated min-w-0 rounded-xl border border-border bg-surface transition-all duration-150",
        className
      )}
    >
      {children}
    </div>
  );
}

export function SectionHeader({
  title,
  description,
  actions,
  className,
}: {
  title: string;
  description?: string;
  actions?: React.ReactNode;
  className?: string;
}) {
  return (
    <div
      className={cn(
        "flex flex-wrap items-center justify-between gap-3 border-b border-border px-5 py-3.5",
        className
      )}
    >
      <div>
        <h2 className="text-sm font-semibold tracking-tight text-foreground">{title}</h2>
        {description && (
          <p className="mt-0.5 text-xs text-muted">{description}</p>
        )}
      </div>
      {actions && <div className="flex items-center gap-2">{actions}</div>}
    </div>
  );
}

export function MetricTile({
  label,
  value,
  sublabel,
  icon,
  tone = "neutral",
  loading = false,
}: {
  label: string;
  value: string | number;
  sublabel?: string;
  icon?: React.ReactNode;
  tone?: "neutral" | "success" | "warning" | "danger" | "primary" | "violet" | "cyan";
  loading?: boolean;
}) {
  const toneIcon: Record<string, string> = {
    neutral: "text-muted bg-surface-subtle",
    primary: "text-[#C62828] bg-[#FEF2F2] dark:bg-[#C62828]/15 dark:text-[#fca5a5]",
    cyan: "text-[#17233B] bg-surface-subtle dark:text-neutral-200",
    violet: "text-[#991B1B] bg-[#FEF2F2] dark:bg-[#C62828]/15 dark:text-[#fca5a5]",
    success: "text-[#15803D] bg-[#15803D]/10 dark:text-[#4ade80]",
    warning: "text-[#D97706] bg-[#D97706]/10 dark:text-[#fbbf24]",
    danger: "text-[#C62828] bg-[#FEF2F2] dark:bg-[#C62828]/15 dark:text-[#f87171]",
  };
  if (loading) {
    return <MetricTileSkeleton />;
  }
  return (
    <Card className="px-4 py-4 hover:border-border-strong">
      <div className="flex items-center justify-between gap-2">
        <span className="text-xs font-medium text-muted">{label}</span>
        {icon && (
          <span
            className={cn(
              "inline-flex h-7 w-7 shrink-0 items-center justify-center rounded-lg",
              toneIcon[tone]
            )}
          >
            {icon}
          </span>
        )}
      </div>
      <div className="mt-2.5 flex items-baseline justify-between gap-2">
        <span className="tabular-nums text-2xl font-bold tracking-tight text-foreground">
          {value}
        </span>
        {sublabel && (
          <span className="truncate text-[11px] text-subtle">{sublabel}</span>
        )}
      </div>
    </Card>
  );
}

export function DecisionBadge({ decision }: { decision?: string | null }) {
  const d = (decision || "INFO").toUpperCase();
  const styles =
    d === "ALLOW" || d === "ALLOWED" || d === "APPROVED" || d === "ACTIVE" || d === "CONNECTED" || d === "HEALTHY" || d === "RESOLVED"
      ? "border-[#15803D]/25 bg-[#F0FDF4] text-[#15803D] dark:border-[#15803D]/35 dark:bg-[#15803D]/15 dark:text-[#4ade80]"
      : d === "BLOCK" || d === "BLOCKED" || d === "REJECTED" || d === "REVOKED" || d === "CRITICAL" || d === "HIGH" || d === "ERROR"
        ? "border-[#FECACA] bg-[#FEF2F2] text-[#C62828] dark:border-[#EF4444]/35 dark:bg-[#C62828]/18 dark:text-[#fca5a5]"
        : d === "REQUIRE_APPROVAL" || d === "APPROVAL_REQUIRED" || d === "PENDING" || d === "WARNING" || d === "MEDIUM" || d === "OAUTH_REQUIRED" || d === "RESTRICTED" || d === "INVESTIGATING"
          ? "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309] dark:border-[#D97706]/35 dark:bg-[#D97706]/15 dark:text-[#fbbf24]"
          : d === "INFO" || d === "OPEN" || d === "IDLE"
            ? "border-border bg-surface-subtle text-foreground"
            : "border-border bg-surface-subtle text-muted";

  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold tracking-wide whitespace-nowrap",
        styles
      )}
    >
      {d}
    </span>
  );
}

export function TrustBadge({ trust }: { trust?: string | null }) {
  const t = (trust || "UNKNOWN").toUpperCase();
  const styles =
    t === "TRUSTED"
      ? "border-[#15803D]/25 bg-[#F0FDF4] text-[#15803D] dark:bg-[#15803D]/15 dark:text-[#4ade80]"
      : t === "UNTRUSTED" || t === "TAINTED"
        ? "border-[#FECACA] bg-[#FEF2F2] text-[#C62828] dark:bg-[#C62828]/18 dark:text-[#fca5a5]"
        : "border-[#FDE68A] bg-[#FFFBEB] text-[#B45309] dark:bg-[#D97706]/15 dark:text-[#fbbf24]";

  return (
    <span
      className={cn(
        "inline-flex items-center rounded-md border px-2 py-0.5 text-[11px] font-semibold whitespace-nowrap",
        styles
      )}
    >
      {t}
    </span>
  );
}

export function Button({
  variant = "primary",
  size = "md",
  loading = false,
  className,
  children,
  disabled,
  ...props
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "secondary" | "danger" | "ghost" | "success";
  size?: "sm" | "md";
  loading?: boolean;
}) {
  const variants: Record<string, string> = {
    primary:
      "bg-[#C62828] text-white hover:bg-[#991B1B] border border-transparent shadow-sm",
    secondary:
      "bg-surface text-foreground hover:bg-surface-subtle border border-border-strong shadow-sm",
    danger:
      "bg-[#991B1B] text-white hover:bg-[#7F1D1D] border border-transparent shadow-sm",
    success:
      "bg-[#15803D] text-white hover:bg-[#166534] border border-transparent shadow-sm",
    ghost:
      "bg-transparent text-muted hover:text-foreground hover:bg-surface-subtle border border-transparent",
  };
  const sizes: Record<string, string> = {
    sm: "h-8 px-3 text-xs rounded-lg",
    md: "h-9 px-4 text-xs rounded-lg",
  };

  return (
    <button
      disabled={disabled || loading}
      className={cn(
        "inline-flex items-center justify-center gap-1.5 font-semibold transition-all duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#C62828] disabled:cursor-not-allowed disabled:opacity-50 whitespace-nowrap",
        variants[variant],
        sizes[size],
        className
      )}
      {...props}
    >
      {loading && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
      {children}
    </button>
  );
}

export function CopyButton({
  value,
  text,
  label = "Copy",
}: {
  value?: string;
  text?: string;
  label?: string;
}) {
  const [copied, setCopied] = useState(false);
  const copyTarget = value ?? text ?? "";

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(copyTarget);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard fallback ignored cleanly
    }
  };

  return (
    <Button type="button" variant="secondary" size="sm" onClick={handleCopy}>
      {copied ? (
        <>
          <Check className="h-3.5 w-3.5 text-[#15803D]" />
          <span>Copied</span>
        </>
      ) : (
        <>
          <Copy className="h-3.5 w-3.5" />
          <span>{label}</span>
        </>
      )}
    </Button>
  );
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel = "Confirm",
  variant = "danger",
  loading = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  description: string;
  confirmLabel?: string;
  variant?: "danger" | "primary";
  loading?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  useEffect(() => {
    if (!open) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onCancel();
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [open, onCancel]);

  if (!open) return null;

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-black/50 p-4 backdrop-blur-[1px]"
      role="dialog"
      aria-modal="true"
      aria-labelledby="confirm-dialog-title"
    >
      <Card className="w-full max-w-md p-5 shadow-xl">
        <div className="flex items-start justify-between gap-3">
          <h3 id="confirm-dialog-title" className="text-sm font-semibold text-foreground">
            {title}
          </h3>
          <button
            type="button"
            onClick={onCancel}
            aria-label="Close confirmation dialog"
            className="rounded p-1 text-muted hover:bg-surface-subtle hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <p className="mt-2 text-xs leading-relaxed text-muted">{description}</p>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="secondary" onClick={onCancel} disabled={loading}>
            Cancel
          </Button>
          <Button variant={variant} onClick={onConfirm} loading={loading}>
            {confirmLabel}
          </Button>
        </div>
      </Card>
    </div>
  );
}

export function RedactedText({ text }: { text: string }) {
  const [revealed, setRevealed] = useState(false);

  const redact = (raw: string) => {
    return raw
      .replace(/sk-[A-Za-z0-9_-]{8,}/g, "sk-••••••••")
      .replace(/ags_live_[A-Za-z0-9_-]{8,}/g, "ags_live_••••••••")
      .replace(/\b\d{2,3}-\d{2,7}(?:-\d{4})?\b/g, "•••-••••")
      .replace(/(Bearer\s+)[A-Za-z0-9._-]{8,}/gi, "$1••••••••");
  };

  const masked = redact(text);
  const hasSensitive = masked !== text;

  if (!hasSensitive) {
    return <span>{text}</span>;
  }

  return (
    <span className="inline-flex items-center gap-1.5">
      <span className="font-mono text-[11px]">{revealed ? text : masked}</span>
      <button
        type="button"
        onClick={() => setRevealed((r) => !r)}
        title={revealed ? "Redact sensitive pattern" : "Reveal redacted text"}
        className="inline-flex items-center rounded border border-border px-1 py-0.5 text-[10px] text-muted hover:text-foreground"
      >
        {revealed ? <EyeOff className="h-3 w-3" /> : <Eye className="h-3 w-3" />}
      </button>
    </span>
  );
}

export function EmptyState({
  icon,
  title,
  description,
  action,
}: {
  icon?: React.ReactNode;
  title: string;
  description: string;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center px-6 py-12 text-center">
      {icon && (
        <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl border border-[#FECACA] bg-[#FEF2F2] text-[#C62828] dark:border-[#EF4444]/30 dark:bg-[#C62828]/15 dark:text-[#fca5a5]">
          {icon}
        </div>
      )}
      <p className="text-sm font-semibold text-foreground">{title}</p>
      <p className="mt-1 max-w-md text-xs leading-relaxed text-muted">{description}</p>
      {action && <div className="mt-4">{action}</div>}
    </div>
  );
}
