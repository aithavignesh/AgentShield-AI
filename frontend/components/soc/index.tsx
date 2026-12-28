"use client";

import React, { useMemo, useState } from "react";
import {
  AlertTriangle,
  ArrowUpDown,
  ChevronLeft,
  ChevronRight,
  Info,
  Lock,
  RefreshCw,
  Search,
  X,
} from "lucide-react";
import { Button, Card, EmptyState, TableSkeleton, cn } from "@/components/ui/primitives";
import { User } from "@/types";

export function readStoredUser(): User | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem("agentshield_user");
    return raw ? (JSON.parse(raw) as User) : null;
  } catch {
    return null;
  }
}

export function hasUserPermission(user: User | null, permissionKey: string): boolean {
  if (!user) return false;
  if (user.role === "admin" || user.role === "organization_owner") return true;
  return Boolean(user.permissions?.[permissionKey]);
}

export interface TabDefinition<T extends string = string> {
  key: T;
  label: string;
  badge?: string | number;
  icon?: React.ComponentType<{ className?: string }>;
}

export function PageTabs<T extends string>({
  tabs,
  active,
  onChange,
  className,
}: {
  tabs: Array<TabDefinition<T>>;
  active: T;
  onChange: (key: T) => void;
  className?: string;
}) {
  return (
    <div
      role="tablist"
      className={cn(
        "mb-5 flex flex-wrap items-center gap-1.5 border-b border-border pb-3",
        className
      )}
    >
      {tabs.map((tab) => {
        const Icon = tab.icon;
        const isActive = tab.key === active;
        return (
          <button
            key={tab.key}
            role="tab"
            type="button"
            aria-selected={isActive}
            onClick={() => onChange(tab.key)}
            className={cn(
              "inline-flex h-8 items-center gap-1.5 rounded-lg border px-3 text-xs font-medium transition-colors",
              isActive
                ? "border-[#C62828]/40 bg-[#FEF2F2] font-semibold text-[#C62828] shadow-xs dark:bg-[#C62828]/18 dark:text-[#fca5a5]"
                : "border-transparent bg-transparent text-muted hover:border-border hover:bg-surface hover:text-foreground"
            )}
          >
            {Icon && <Icon className="h-3.5 w-3.5 shrink-0" />}
            <span>{tab.label}</span>
            {tab.badge !== undefined && (
              <span
                className={cn(
                  "rounded-full px-1.5 py-0.5 font-mono text-[10px] leading-none",
                  isActive
                    ? "bg-[#C62828] text-white"
                    : "bg-surface-subtle text-muted"
                )}
              >
                {tab.badge}
              </span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function FilterToolbar({
  search,
  onSearchChange,
  searchPlaceholder = "Search...",
  filters,
  onClear,
  hasActiveFilters = false,
  actions,
}: {
  search: string;
  onSearchChange: (val: string) => void;
  searchPlaceholder?: string;
  filters?: React.ReactNode;
  onClear?: () => void;
  hasActiveFilters?: boolean;
  actions?: React.ReactNode;
}) {
  return (
    <Card className="mb-5 p-3.5">
      <div className="flex flex-wrap items-center justify-between gap-2.5">
        <div className="flex min-w-0 flex-1 flex-wrap items-center gap-2.5">
          <div className="relative min-w-[220px] flex-1 max-w-md">
            <Search className="pointer-events-none absolute left-2.5 top-2.5 h-3.5 w-3.5 text-subtle" />
            <input
              type="search"
              value={search}
              onChange={(e) => onSearchChange(e.target.value)}
              placeholder={searchPlaceholder}
              className="h-9 w-full rounded-md border border-border bg-surface-subtle pl-8 pr-3 text-xs text-foreground placeholder:text-subtle focus:border-[#C62828] focus:outline-none"
            />
          </div>
          {filters}
          {(hasActiveFilters || search.trim().length > 0) && onClear && (
            <button
              type="button"
              onClick={onClear}
              className="inline-flex h-9 items-center gap-1 rounded-md border border-border px-2.5 text-xs text-muted hover:bg-surface-subtle hover:text-foreground"
            >
              <X className="h-3 w-3" />
              Reset
            </button>
          )}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </Card>
  );
}

export interface DataColumn<T> {
  key: string;
  header: string;
  sortValue?: (row: T) => string | number;
  align?: "left" | "right";
  className?: string;
  render: (row: T) => React.ReactNode;
}

export function DataTable<T>({
  rows,
  columns,
  rowKey,
  loading = false,
  pageSize = 10,
  emptyTitle = "No records found",
  emptyDescription = "Adjust your search or filter criteria.",
  emptyIcon,
}: {
  rows: T[];
  columns: Array<DataColumn<T>>;
  rowKey: (row: T, idx: number) => string;
  loading?: boolean;
  pageSize?: number;
  emptyTitle?: string;
  emptyDescription?: string;
  emptyIcon?: React.ReactNode;
}) {
  const [sortKey, setSortKey] = useState<string>("");
  const [sortAsc, setSortAsc] = useState<boolean>(false);
  const [page, setPage] = useState<number>(0);

  const sortedRows = useMemo(() => {
    const col = columns.find((c) => c.key === sortKey);
    if (!col || !col.sortValue) return rows;
    const copy = [...rows];
    copy.sort((a, b) => {
      const av = col.sortValue!(a);
      const bv = col.sortValue!(b);
      if (typeof av === "number" && typeof bv === "number") {
        return sortAsc ? av - bv : bv - av;
      }
      return sortAsc
        ? String(av).localeCompare(String(bv))
        : String(bv).localeCompare(String(av));
    });
    return copy;
  }, [rows, columns, sortKey, sortAsc]);

  const totalPages = Math.max(1, Math.ceil(sortedRows.length / pageSize));
  const safePage = Math.min(page, totalPages - 1);
  const pagedRows = sortedRows.slice(safePage * pageSize, (safePage + 1) * pageSize);

  const toggleSort = (key: string) => {
    if (sortKey === key) {
      setSortAsc((s) => !s);
    } else {
      setSortKey(key);
      setSortAsc(false);
    }
    setPage(0);
  };

  if (loading) {
    return (
      <Card>
        <TableSkeleton rows={6} />
      </Card>
    );
  }

  return (
    <Card className="overflow-hidden">
      <div className="overflow-x-auto">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-border bg-surface-subtle text-[11px] text-muted">
            <tr>
              {columns.map((col) => (
                <th
                  key={col.key}
                  className={cn(
                    "px-4 py-2.5 font-medium whitespace-nowrap",
                    col.align === "right" ? "text-right" : "text-left",
                    col.className
                  )}
                >
                  {col.sortValue ? (
                    <button
                      type="button"
                      onClick={() => toggleSort(col.key)}
                      className="inline-flex items-center gap-1 hover:text-foreground"
                    >
                      {col.header}
                      <ArrowUpDown className="h-3 w-3 opacity-60" />
                    </button>
                  ) : (
                    col.header
                  )}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-border">
            {pagedRows.length === 0 ? (
              <tr>
                <td colSpan={columns.length}>
                  <EmptyState
                    icon={emptyIcon}
                    title={emptyTitle}
                    description={emptyDescription}
                  />
                </td>
              </tr>
            ) : (
              pagedRows.map((row, idx) => (
                <tr key={rowKey(row, idx)} className="h-11 hover:bg-surface-hover">
                  {columns.map((col) => (
                    <td
                      key={col.key}
                      className={cn(
                        "px-4 py-2.5",
                        col.align === "right" ? "text-right" : "text-left",
                        col.className
                      )}
                    >
                      {col.render(row)}
                    </td>
                  ))}
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      {sortedRows.length > pageSize && (
        <div className="flex items-center justify-between border-t border-border bg-surface-subtle px-4 py-2.5 text-xs text-muted">
          <span>
            Showing {safePage * pageSize + 1}–{Math.min((safePage + 1) * pageSize, sortedRows.length)} of{" "}
            {sortedRows.length}
          </span>
          <div className="flex items-center gap-1.5">
            <Button
              size="sm"
              variant="secondary"
              disabled={safePage === 0}
              onClick={() => setPage((p) => Math.max(0, p - 1))}
            >
              <ChevronLeft className="h-3.5 w-3.5" />
              Prev
            </Button>
            <span className="px-2 font-mono text-[11px]">
              {safePage + 1} / {totalPages}
            </span>
            <Button
              size="sm"
              variant="secondary"
              disabled={safePage + 1 >= totalPages}
              onClick={() => setPage((p) => Math.min(totalPages - 1, p + 1))}
            >
              Next
              <ChevronRight className="h-3.5 w-3.5" />
            </Button>
          </div>
        </div>
      )}
    </Card>
  );
}

export function ErrorState({
  title = "Unable to load data",
  message,
  onRetry,
}: {
  title?: string;
  message: string;
  onRetry?: () => void;
}) {
  return (
    <Card className="border-[#C62828]/35 bg-[#FEF2F2]/60 p-5 text-xs dark:bg-[#C62828]/10">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-start gap-2.5">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-[#C62828]" />
          <div>
            <p className="font-semibold text-foreground">{title}</p>
            <p className="mt-0.5 text-muted">{message}</p>
          </div>
        </div>
        {onRetry && (
          <Button size="sm" variant="secondary" onClick={onRetry}>
            <RefreshCw className="h-3.5 w-3.5" />
            Retry
          </Button>
        )}
      </div>
    </Card>
  );
}

export function AccessDeniedState({
  permission,
  feature,
}: {
  permission: string;
  feature: string;
}) {
  return (
    <Card className="p-8 text-center">
      <div className="mx-auto mb-3 flex h-11 w-11 items-center justify-center rounded-full border border-[#C62828]/30 bg-[#FEF2F2] text-[#C62828] dark:bg-[#C62828]/15">
        <Lock className="h-5 w-5" />
      </div>
      <h3 className="text-sm font-semibold text-foreground">
        Restricted Access — {feature}
      </h3>
      <p className="mx-auto mt-1 max-w-md text-xs text-muted">
        Your active organization role does not include{" "}
        <code className="rounded bg-surface-subtle px-1.5 py-0.5 font-mono text-[11px] text-foreground">
          {permission}
        </code>
        . Contact your Organization Owner or Security Administrator to request elevated privileges.
      </p>
    </Card>
  );
}

export function HonestCapabilityBanner({
  title,
  description,
}: {
  title: string;
  description: string;
}) {
  return (
    <div className="mb-5 flex items-start gap-2.5 rounded-xl border border-border bg-surface-subtle px-4 py-3 text-xs">
      <Info className="mt-0.5 h-4 w-4 shrink-0 text-[#C62828]" />
      <div>
        <span className="font-semibold text-foreground">{title}: </span>
        <span className="text-muted">{description}</span>
      </div>
    </div>
  );
}
