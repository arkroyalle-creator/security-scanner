"use client";

import { useCallback, useEffect, useMemo, useRef, useState, type FormEvent } from "react";
import {
  Bot,
  CalendarClock,
  Check,
  Code2,
  Copy,
  Download,
  FileJson2,
  History,
  Layers,
  Loader2,
  MessageSquare,
  RefreshCw,
  Send,
  ShieldAlert,
  Trash2,
  UserCheck,
  X,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { SeverityBadge } from "@/components/SeverityBadge";
import { StatusBadge } from "@/components/StatusBadge";
import {
  ApiError,
  bulkTriageFindings,
  createFindingComment,
  deleteFindingComment,
  exportDomainFindings,
  getFindingDetail,
  getFindingMarkdownReport,
  listDomainFindings,
  listFindingComments,
  listOrgMembers,
  updateFindingAssignee,
  updateFindingStatus,
} from "@/lib/api-client";
import type {
  DomainRecord,
  FindingCommentItem,
  FindingDetailResponse,
  FindingExportFormat,
  FindingRecord,
  FindingSeverity,
  FindingStatus,
  OrgMemberItem,
  TriageableFindingStatus,
  WorkspaceCredentials,
} from "@/lib/types";

type ExpiryPreset = "30" | "90" | "180" | "none";

function computeExpiryIso(preset: ExpiryPreset): string | null {
  if (preset === "none") return null;
  const days = Number(preset);
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function daysUntilIso(iso: string | null | undefined): number | null {
  if (!iso) return null;
  const ms = new Date(iso).getTime() - Date.now();
  return Math.ceil(ms / (24 * 60 * 60 * 1000));
}

interface FindingsTabProps {
  credentials: WorkspaceCredentials;
  domains: DomainRecord[];
}

export function FindingsTab({ credentials, domains }: FindingsTabProps) {
  const { dict } = useLanguage();
  const [selectedDomainId, setSelectedDomainId] = useState<string>(
    domains[0]?.id ?? "",
  );
  const [severityFilter, setSeverityFilter] = useState<FindingSeverity | "">("");
  const [statusFilter, setStatusFilter] = useState<FindingStatus | "">("");
  const [assigneeFilter, setAssigneeFilter] = useState<string>("");
  const [members, setMembers] = useState<OrgMemberItem[]>([]);
  const [findings, setFindings] = useState<FindingRecord[]>([]);
  const [loading, setLoading] = useState(false);
  const [exportingFormat, setExportingFormat] =
    useState<FindingExportFormat | null>(null);
  const [error, setError] = useState<ApiError | Error | null>(null);

  // Detail & AI Triage Drawer state
  const [drawerLoading, setDrawerLoading] = useState(false);
  const [activeFinding, setActiveFinding] =
    useState<FindingDetailResponse | null>(null);
  const [drawerError, setDrawerError] = useState<ApiError | Error | null>(null);
  const [triageStatus, setTriageStatus] =
    useState<TriageableFindingStatus>("acknowledged");
  const [triageNote, setTriageNote] = useState("");
  const [triageExpiryPreset, setTriageExpiryPreset] =
    useState<ExpiryPreset>("90");
  const [triageValidationError, setTriageValidationError] = useState<
    string | null
  >(null);
  const [savingTriage, setSavingTriage] = useState(false);
  const [copiedCode, setCopiedCode] = useState(false);
  const [copyingMarkdown, setCopyingMarkdown] = useState(false);
  const [copiedMarkdown, setCopiedMarkdown] = useState(false);
  const markdownTimerRef = useRef<number | null>(null);

  // Assignment & Remediation Comments state
  const [savingAssignee, setSavingAssignee] = useState(false);
  const [assigneeSaved, setAssigneeSaved] = useState(false);
  const assigneeTimerRef = useRef<number | null>(null);
  const [comments, setComments] = useState<FindingCommentItem[]>([]);
  const [commentsTotal, setCommentsTotal] = useState(0);
  const [commentsLoading, setCommentsLoading] = useState(false);
  const [commentDraft, setCommentDraft] = useState("");
  const [postingComment, setPostingComment] = useState(false);
  const [deletingCommentId, setDeletingCommentId] = useState<string | null>(
    null,
  );

  // Bulk Selection & Action Toolbar state
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [bulkStatus, setBulkStatus] =
    useState<TriageableFindingStatus>("acknowledged");
  const [bulkExpiryPreset, setBulkExpiryPreset] = useState<ExpiryPreset>("90");
  const [bulkReason, setBulkReason] = useState("");
  const [bulkValidationError, setBulkValidationError] = useState<string | null>(
    null,
  );
  const [bulkSubmitting, setBulkSubmitting] = useState(false);

  useEffect(() => {
    if (!selectedDomainId && domains[0]) {
      setSelectedDomainId(domains[0].id);
    }
  }, [domains, selectedDomainId]);

  useEffect(() => {
    let active = true;
    async function loadMembers() {
      try {
        const res = await listOrgMembers(credentials);
        if (active) {
          setMembers(res.items);
        }
      } catch {
        // Gracefully fall back if caller lacks member-list permissions (e.g. 403).
        if (active) {
          setMembers([]);
        }
      }
    }
    void loadMembers();
    return () => {
      active = false;
    };
  }, [credentials]);

  useEffect(() => {
    return () => {
      if (assigneeTimerRef.current !== null) {
        window.clearTimeout(assigneeTimerRef.current);
      }
      if (markdownTimerRef.current !== null) {
        window.clearTimeout(markdownTimerRef.current);
      }
    };
  }, []);

  const membersByUserId = useMemo(() => {
    const map = new Map<string, OrgMemberItem>();
    for (const member of members) {
      map.set(member.user_id, member);
    }
    return map;
  }, [members]);

  const formatUserLabel = useCallback(
    (userId: string): string => {
      const shortId = userId.slice(0, 8);
      const member = membersByUserId.get(userId);
      const isSelf =
        credentials.authMode === "dev_header" &&
        credentials.devUserId.trim().toLowerCase() === userId.toLowerCase();
      const parts = [shortId];
      if (member) {
        parts.push(`· ${member.role}`);
      }
      if (isSelf) {
        parts.push(dict.findingsCollab.youSuffix);
      }
      return parts.join(" ");
    },
    [credentials, dict.findingsCollab.youSuffix, membersByUserId],
  );

  const fetchFindings = useCallback(async () => {
    if (!selectedDomainId) {
      setFindings([]);
      return;
    }
    setLoading(true);
    setError(null);
    try {
      const res = await listDomainFindings(credentials, selectedDomainId, {
        severity: severityFilter,
        status: statusFilter,
        assigned_to: assigneeFilter || undefined,
      });
      setFindings(res.items);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Failed to load findings."),
      );
    } finally {
      setLoading(false);
    }
  }, [
    assigneeFilter,
    credentials,
    selectedDomainId,
    severityFilter,
    statusFilter,
  ]);

  useEffect(() => {
    setSelectedIds(new Set());
    void fetchFindings();
  }, [fetchFindings]);

  const allSelected =
    findings.length > 0 && findings.every((f) => selectedIds.has(f.id));

  function toggleSelectAll() {
    if (allSelected) {
      setSelectedIds(new Set());
    } else {
      setSelectedIds(new Set(findings.map((f) => f.id)));
    }
  }

  function toggleSelectOne(findingId: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(findingId)) {
        next.delete(findingId);
      } else {
        next.add(findingId);
      }
      return next;
    });
  }

  async function handleBulkSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (selectedIds.size === 0) return;

    const needsReason =
      bulkStatus === "accepted_risk" || bulkStatus === "false_positive";
    const trimmedReason = bulkReason.trim();
    if (needsReason && trimmedReason.length < 3) {
      setBulkValidationError(dict.findingsTriage.reasonRequiredError);
      return;
    }

    setBulkSubmitting(true);
    setBulkValidationError(null);
    setError(null);
    try {
      await bulkTriageFindings(
        credentials.organizationId,
        {
          finding_ids: Array.from(selectedIds),
          status: bulkStatus,
          reason: trimmedReason || null,
          risk_accepted_until:
            bulkStatus === "accepted_risk"
              ? computeExpiryIso(bulkExpiryPreset)
              : null,
        },
        credentials,
      );
      setSelectedIds(new Set());
      setBulkReason("");
      await fetchFindings();
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error("Bulk triage update failed."),
      );
    } finally {
      setBulkSubmitting(false);
    }
  }

  async function openFindingDrawer(findingId: string) {
    setDrawerLoading(true);
    setCommentsLoading(true);
    setDrawerError(null);
    setTriageValidationError(null);
    setAssigneeSaved(false);
    setCommentDraft("");
    try {
      const [detail, commentRes] = await Promise.all([
        getFindingDetail(credentials, findingId),
        listFindingComments(credentials, findingId).catch(() => ({
          items: [] as FindingCommentItem[],
          total: 0,
        })),
      ]);
      setActiveFinding(detail);
      setComments(commentRes.items);
      setCommentsTotal(commentRes.total);
      const currentStatus = detail.status;
      if (
        currentStatus === "open" ||
        currentStatus === "acknowledged" ||
        currentStatus === "false_positive" ||
        currentStatus === "accepted_risk"
      ) {
        setTriageStatus(currentStatus);
      } else {
        setTriageStatus("open");
      }
      setTriageNote(detail.suppression_reason ?? "");
      setTriageExpiryPreset(detail.risk_accepted_until ? "90" : "none");
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to load finding detail."),
      );
    } finally {
      setDrawerLoading(false);
      setCommentsLoading(false);
    }
  }

  async function handleAssigneeChange(nextUserId: string) {
    if (!activeFinding) return;
    setSavingAssignee(true);
    setAssigneeSaved(false);
    setDrawerError(null);
    try {
      const updated = await updateFindingAssignee(
        credentials,
        activeFinding.id,
        nextUserId ? nextUserId : null,
      );
      setActiveFinding((prev) =>
        prev
          ? { ...prev, assigned_to_user_id: updated.assigned_to_user_id ?? null }
          : null,
      );
      setAssigneeSaved(true);
      if (assigneeTimerRef.current !== null) {
        window.clearTimeout(assigneeTimerRef.current);
      }
      assigneeTimerRef.current = window.setTimeout(() => {
        setAssigneeSaved(false);
      }, 2500);
      await fetchFindings();
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to update assignee."),
      );
    } finally {
      setSavingAssignee(false);
    }
  }

  async function handlePostComment(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!activeFinding) return;
    const trimmed = commentDraft.trim();
    if (!trimmed) return;

    setPostingComment(true);
    setDrawerError(null);
    try {
      await createFindingComment(credentials, activeFinding.id, trimmed);
      setCommentDraft("");
      const refreshed = await listFindingComments(credentials, activeFinding.id);
      setComments(refreshed.items);
      setCommentsTotal(refreshed.total);
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to post comment."),
      );
    } finally {
      setPostingComment(false);
    }
  }

  async function handleDeleteComment(commentId: string) {
    if (!activeFinding) return;
    setDeletingCommentId(commentId);
    setDrawerError(null);
    try {
      await deleteFindingComment(credentials, activeFinding.id, commentId);
      const refreshed = await listFindingComments(credentials, activeFinding.id);
      setComments(refreshed.items);
      setCommentsTotal(refreshed.total);
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to delete comment."),
      );
    } finally {
      setDeletingCommentId(null);
    }
  }

  async function handleTriageSubmit(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (!activeFinding) return;

    const needsReason =
      triageStatus === "accepted_risk" || triageStatus === "false_positive";
    const trimmed = triageNote.trim();
    if (needsReason && trimmed.length < 3) {
      setTriageValidationError(dict.findingsTriage.reasonRequiredError);
      return;
    }

    setSavingTriage(true);
    setDrawerError(null);
    setTriageValidationError(null);
    try {
      await updateFindingStatus(credentials, activeFinding.id, {
        status: triageStatus,
        reason: trimmed || null,
        note: trimmed || null,
        risk_accepted_until:
          triageStatus === "accepted_risk"
            ? computeExpiryIso(triageExpiryPreset)
            : null,
      });
      const refreshed = await getFindingDetail(credentials, activeFinding.id);
      setActiveFinding(refreshed);
      setTriageNote(refreshed.suppression_reason ?? "");
      await fetchFindings();
    } catch (err) {
      setDrawerError(
        err instanceof Error ? err : new Error("Failed to save triage status."),
      );
    } finally {
      setSavingTriage(false);
    }
  }

  async function handleCopySnippet(snippet: string) {
    try {
      await navigator.clipboard.writeText(snippet);
      setCopiedCode(true);
      window.setTimeout(() => setCopiedCode(false), 1800);
    } catch {
      // Ignore if clipboard API is unavailable.
    }
  }

  async function handleCopyBountyMarkdown() {
    if (!activeFinding) return;
    setCopyingMarkdown(true);
    setDrawerError(null);
    try {
      const markdown = await getFindingMarkdownReport(
        credentials.organizationId,
        activeFinding.id,
        credentials,
      );
      if (navigator.clipboard?.writeText) {
        await navigator.clipboard.writeText(markdown);
      }
      setCopiedMarkdown(true);
      if (markdownTimerRef.current !== null) {
        window.clearTimeout(markdownTimerRef.current);
      }
      markdownTimerRef.current = window.setTimeout(() => {
        setCopiedMarkdown(false);
      }, 2500);
    } catch (err) {
      setDrawerError(
        err instanceof Error
          ? err
          : new Error("Failed to export finding Markdown report."),
      );
    } finally {
      setCopyingMarkdown(false);
    }
  }

  async function handleExport(format: FindingExportFormat) {
    if (!selectedDomainId) return;
    setExportingFormat(format);
    setError(null);
    try {
      const { blob, filename } = await exportDomainFindings(
        credentials,
        selectedDomainId,
        format,
        {
          severity: severityFilter,
          status: statusFilter,
        },
      );
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = filename;
      document.body.appendChild(link);
      link.click();
      link.remove();
      URL.revokeObjectURL(url);
    } catch (err) {
      setError(
        err instanceof Error ? err : new Error(dict.findingsExport.exportError),
      );
    } finally {
      setExportingFormat(null);
    }
  }

  return (
    <div className="space-y-5">
      {/* Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-4">
        <div className="flex flex-wrap items-center gap-2.5">
          {findings.length > 0 && (
            <label className="inline-flex cursor-pointer items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/80 px-2.5 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-700">
              <input
                type="checkbox"
                checked={allSelected}
                onChange={toggleSelectAll}
                className="h-3.5 w-3.5 rounded border-slate-600 bg-slate-900 text-emerald-500 focus:ring-emerald-500/40"
              />
              <span>{dict.findingsTriage.selectAll}</span>
            </label>
          )}
          <select
            value={selectedDomainId}
            onChange={(e) => setSelectedDomainId(e.target.value)}
            aria-label="Select domain"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 font-mono text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            {domains.length === 0 ? (
              <option value="">No domains available</option>
            ) : (
              domains.map((d) => (
                <option key={d.id} value={d.id}>
                  {d.hostname}
                </option>
              ))
            )}
          </select>

          <select
            value={severityFilter}
            onChange={(e) =>
              setSeverityFilter(e.target.value as FindingSeverity | "")
            }
            aria-label="Filter by severity"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
            <option value="info">Info</option>
          </select>

          <select
            value={statusFilter}
            onChange={(e) =>
              setStatusFilter(e.target.value as FindingStatus | "")
            }
            aria-label="Filter by status"
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">All Statuses</option>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="fixed">Fixed</option>
            <option value="false_positive">False Positive</option>
            <option value="accepted_risk">Accepted Risk</option>
          </select>

          <select
            value={assigneeFilter}
            onChange={(e) => setAssigneeFilter(e.target.value)}
            aria-label={dict.findingsCollab.assigneeFilterLabel}
            className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none"
          >
            <option value="">{dict.findingsCollab.allAssignees}</option>
            <option value="me">{dict.findingsCollab.assignedToMe}</option>
            <option value="unassigned">{dict.findingsCollab.unassigned}</option>
            {members.map((member) => (
              <option key={member.id} value={member.user_id}>
                {formatUserLabel(member.user_id)}
              </option>
            ))}
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void handleExport("csv")}
            disabled={!selectedDomainId || exportingFormat !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20 disabled:opacity-50"
          >
            {exportingFormat === "csv" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <Download className="h-3.5 w-3.5" />
            )}
            <span>
              {exportingFormat === "csv"
                ? dict.findingsExport.exporting
                : dict.findingsExport.exportCsv}
            </span>
          </button>

          <button
            type="button"
            onClick={() => void handleExport("json")}
            disabled={!selectedDomainId || exportingFormat !== null}
            className="inline-flex items-center gap-1.5 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-medium text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-50"
          >
            {exportingFormat === "json" ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
            ) : (
              <FileJson2 className="h-3.5 w-3.5" />
            )}
            <span>
              {exportingFormat === "json"
                ? dict.findingsExport.exporting
                : dict.findingsExport.exportJson}
            </span>
          </button>

          <button
            type="button"
            onClick={() => void fetchFindings()}
            disabled={loading || !selectedDomainId}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            />
            <span>Refresh</span>
          </button>
        </div>
      </div>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {/* Sticky Bulk Triage Action Toolbar */}
      {selectedIds.size > 0 && (
        <form
          onSubmit={handleBulkSubmit}
          className="sticky top-18 z-30 space-y-3 rounded-2xl border border-emerald-500/40 bg-[#0B1120]/95 p-4 shadow-xl backdrop-blur-md"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-3 py-1 text-xs font-semibold text-emerald-200">
                <Layers className="h-3.5 w-3.5" />
                <span>
                  {selectedIds.size} {dict.findingsTriage.selectedSuffix}
                </span>
              </span>
              <button
                type="button"
                onClick={() => {
                  setSelectedIds(new Set());
                  setBulkValidationError(null);
                }}
                className="text-xs font-medium text-slate-400 hover:text-slate-200"
              >
                {dict.findingsTriage.clearSelection}
              </button>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <select
                value={bulkStatus}
                onChange={(e) => {
                  setBulkStatus(e.target.value as TriageableFindingStatus);
                  setBulkValidationError(null);
                }}
                aria-label={dict.findingsTriage.targetStatus}
                className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-1.5 text-xs text-slate-100 focus:border-emerald-500/70 focus:outline-none"
              >
                <option value="open">Open</option>
                <option value="acknowledged">Acknowledged</option>
                <option value="accepted_risk">Accepted Risk</option>
                <option value="false_positive">False Positive</option>
              </select>

              {bulkStatus === "accepted_risk" && (
                <select
                  value={bulkExpiryPreset}
                  onChange={(e) =>
                    setBulkExpiryPreset(e.target.value as ExpiryPreset)
                  }
                  aria-label={dict.findingsTriage.expiryLabel}
                  className="rounded-lg border border-amber-500/40 bg-slate-950 px-3 py-1.5 text-xs text-amber-200 focus:border-amber-400 focus:outline-none"
                >
                  <option value="30">{dict.findingsTriage.expiry30d}</option>
                  <option value="90">{dict.findingsTriage.expiry90d}</option>
                  <option value="180">{dict.findingsTriage.expiry180d}</option>
                  <option value="none">{dict.findingsTriage.expiryNone}</option>
                </select>
              )}

              <button
                type="submit"
                disabled={bulkSubmitting}
                className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
              >
                {bulkSubmitting && (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                )}
                <span>
                  {bulkSubmitting
                    ? dict.findingsTriage.applying
                    : `${dict.findingsTriage.applyPrefix} ${selectedIds.size} ${dict.findingsTriage.applySuffix}`}
                </span>
              </button>
            </div>
          </div>

          {(bulkStatus === "accepted_risk" ||
            bulkStatus === "false_positive") && (
            <div>
              <input
                type="text"
                value={bulkReason}
                onChange={(e) => {
                  setBulkReason(e.target.value);
                  setBulkValidationError(null);
                }}
                placeholder={dict.findingsTriage.reasonPlaceholder}
                aria-label={dict.findingsTriage.reasonLabel}
                className="w-full rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none"
              />
            </div>
          )}

          {bulkValidationError && (
            <p className="text-xs font-medium text-rose-400">
              {bulkValidationError}
            </p>
          )}
        </form>
      )}

      {/* Findings List */}
      {loading && findings.length === 0 ? (
        <div className="h-44 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : findings.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <ShieldAlert className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            No findings match the current filters.
          </p>
        </div>
      ) : (
        <div className="space-y-2.5">
          {findings.map((finding) => {
            const isSelected = selectedIds.has(finding.id);
            const expiryDays = daysUntilIso(finding.risk_accepted_until);
            const expiringSoon = expiryDays !== null && expiryDays <= 7;

            return (
              <div
                key={finding.id}
                className={`flex w-full items-center gap-3 rounded-2xl border p-4 transition-all ${
                  isSelected
                    ? "border-emerald-500/50 bg-emerald-950/15"
                    : "border-slate-800 bg-[#0B1120]/95 hover:border-cyan-500/40 hover:bg-slate-900/80"
                }`}
              >
                <input
                  type="checkbox"
                  checked={isSelected}
                  onChange={() => toggleSelectOne(finding.id)}
                  onClick={(e) => e.stopPropagation()}
                  aria-label={`Select finding ${finding.title}`}
                  className="h-4 w-4 shrink-0 cursor-pointer rounded border-slate-600 bg-slate-900 text-emerald-500 focus:ring-emerald-500/40"
                />
                <button
                  type="button"
                  onClick={() => void openFindingDrawer(finding.id)}
                  className="flex min-w-0 flex-1 flex-wrap items-center justify-between gap-3 text-start"
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <SeverityBadge severity={finding.severity} />
                      <StatusBadge status={finding.status} />
                      {finding.cwe_id && (
                        <span className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[11px] text-slate-400">
                          {finding.cwe_id}
                        </span>
                      )}
                      {finding.ai_triage && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-cyan-500/30 bg-cyan-500/10 px-2 py-0.5 text-[10px] font-semibold text-cyan-300">
                          <Bot className="h-3 w-3" />
                          AI Triaged
                        </span>
                      )}
                      {finding.assigned_to_user_id && (
                        <span
                          dir="ltr"
                          className="inline-flex items-center gap-1 rounded-full border border-indigo-500/35 bg-indigo-500/10 px-2 py-0.5 font-mono text-[10px] font-semibold text-indigo-300"
                        >
                          <UserCheck className="h-3 w-3" />
                          <span>
                            {dict.findingsCollab.assignedBadgePrefix}:{" "}
                            {formatUserLabel(finding.assigned_to_user_id)}
                          </span>
                        </span>
                      )}
                      {finding.risk_accepted_until && (
                        <span
                          dir="ltr"
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-mono text-[10px] font-semibold ${
                            expiringSoon
                              ? "border-amber-500/50 bg-amber-500/15 text-amber-300"
                              : "border-purple-500/30 bg-purple-500/10 text-purple-300"
                          }`}
                        >
                          <CalendarClock className="h-3 w-3" />
                          <span>
                            Until{" "}
                            {new Date(
                              finding.risk_accepted_until,
                            ).toLocaleDateString()}
                          </span>
                        </span>
                      )}
                    </div>
                    <p className="truncate text-sm font-semibold text-slate-100">
                      {finding.title}
                    </p>
                    <p className="font-mono text-[11px] text-slate-500">
                      {finding.plugin_id} · Last seen{" "}
                      {new Date(finding.last_seen_at).toLocaleString()}
                    </p>
                  </div>
                  <span className="text-xs font-semibold text-cyan-400">
                    Inspect &amp; Triage →
                  </span>
                </button>
              </div>
            );
          })}
        </div>
      )}

      {/* Finding Detail & AI Triage Slide-Over Drawer */}
      {(activeFinding || drawerLoading) && (
        <div
          className="fixed inset-0 z-50 flex justify-end bg-black/70 backdrop-blur-sm"
          role="dialog"
          aria-modal="true"
          aria-label="Finding Detail and AI Triage"
        >
          <div className="flex h-full w-full max-w-2xl flex-col border-s border-slate-800 bg-[#0B1120] shadow-2xl">
            <div className="flex items-center justify-between border-b border-slate-800 px-6 py-4">
              <div className="min-w-0">
                <h3 className="truncate text-base font-bold text-slate-100">
                  {activeFinding?.title ?? "Loading finding..."}
                </h3>
                {activeFinding && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-2">
                    <SeverityBadge severity={activeFinding.severity} />
                    <StatusBadge status={activeFinding.status} />
                    {activeFinding.cwe_id && (
                      <span className="font-mono text-xs text-slate-400">
                        {activeFinding.cwe_id}
                      </span>
                    )}
                    {activeFinding.cvss_score !== null && (
                      <span className="font-mono text-xs text-slate-400">
                        CVSS {activeFinding.cvss_score}
                      </span>
                    )}
                  </div>
                )}
              </div>
              <button
                type="button"
                onClick={() => {
                  setActiveFinding(null);
                  setDrawerError(null);
                }}
                aria-label="Close finding drawer"
                className="rounded-lg p-1.5 text-slate-400 hover:bg-slate-800 hover:text-slate-100"
              >
                <X className="h-5 w-5" />
              </button>
            </div>

            <div className="flex-1 space-y-6 overflow-y-auto px-6 py-5">
              {drawerError && (
                <ErrorBanner
                  error={drawerError}
                  onDismiss={() => setDrawerError(null)}
                />
              )}

              {activeFinding && (
                <div className="flex flex-wrap items-center justify-end">
                  <button
                    type="button"
                    disabled={copyingMarkdown}
                    onClick={() => void handleCopyBountyMarkdown()}
                    className={`inline-flex items-center gap-1.5 rounded-lg border px-3 py-1.5 text-xs font-semibold transition-colors disabled:opacity-50 ${
                      copiedMarkdown
                        ? "border-emerald-400/60 bg-emerald-500/20 text-emerald-200"
                        : "border-amber-500/40 bg-amber-500/15 text-amber-200 hover:bg-amber-500/25"
                    }`}
                  >
                    {copyingMarkdown ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : copiedMarkdown ? (
                      <Check className="h-3.5 w-3.5" />
                    ) : (
                      <Copy className="h-3.5 w-3.5" />
                    )}
                    <span>
                      {copyingMarkdown
                        ? dict.findingsCollab.copyingBountyMarkdown
                        : copiedMarkdown
                          ? dict.findingsCollab.copiedBountyMarkdown
                          : dict.findingsCollab.copyBountyMarkdown}
                    </span>
                  </button>
                </div>
              )}

              {drawerLoading && !activeFinding ? (
                <div className="flex items-center justify-center py-16">
                  <Loader2 className="h-6 w-6 animate-spin text-emerald-400" />
                </div>
              ) : activeFinding ? (
                <>
                  {/* AI Triage Panel */}
                  <section className="rounded-2xl border border-cyan-500/25 bg-cyan-950/15 p-5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Bot className="h-4 w-4 text-cyan-400" />
                        <h4 className="text-sm font-semibold text-cyan-200">
                          Evidence-Anchored AI Triage
                        </h4>
                      </div>
                      {activeFinding.ai_triage && (
                        <span
                          dir="ltr"
                          className="rounded-full border border-cyan-500/40 bg-cyan-500/15 px-2.5 py-0.5 font-mono text-[11px] font-semibold text-cyan-200"
                        >
                          {activeFinding.ai_triage.triage_source} ·{" "}
                          {activeFinding.ai_triage.model_name}
                          {activeFinding.ai_triage.language
                            ? ` · ${activeFinding.ai_triage.language.toUpperCase()}`
                            : ""}
                        </span>
                      )}
                    </div>

                    {activeFinding.ai_triage ? (
                      <div className="mt-4 space-y-4 text-xs leading-relaxed">
                        <div>
                          <h5 className="font-semibold uppercase tracking-wider text-slate-400">
                            Executive Summary
                          </h5>
                          <p dir="auto" className="mt-1 text-slate-200">
                            {activeFinding.ai_triage.executive_summary}
                          </p>
                        </div>

                        <div>
                          <h5 className="font-semibold uppercase tracking-wider text-slate-400">
                            Business Risk
                          </h5>
                          <p dir="auto" className="mt-1 text-slate-200">
                            {activeFinding.ai_triage.business_risk}
                          </p>
                        </div>

                        <div className="rounded-xl border border-slate-800 bg-slate-950/60 p-3">
                          <span className="font-semibold text-slate-300">
                            False Positive Probability:{" "}
                          </span>
                          <span className="font-mono font-bold text-cyan-300">
                            {Math.round(
                              activeFinding.ai_triage.false_positive_prob * 100,
                            )}
                            %
                          </span>
                          <p dir="auto" className="mt-1 text-slate-400">
                            {activeFinding.ai_triage.false_positive_reason}
                          </p>
                        </div>

                        <div>
                          <h5 className="font-semibold uppercase tracking-wider text-slate-400">
                            Remediation Steps
                          </h5>
                          <ol
                            dir="auto"
                            className="mt-1.5 list-decimal space-y-1 ps-5 text-slate-200"
                          >
                            {activeFinding.ai_triage.remediation_steps.map(
                              (step, idx) => (
                                <li key={idx} dir="auto">
                                  {step}
                                </li>
                              ),
                            )}
                          </ol>
                        </div>

                        {activeFinding.ai_triage.code_fix_snippet && (
                          <div>
                            <div className="flex items-center justify-between">
                              <h5 className="inline-flex items-center gap-1.5 font-semibold uppercase tracking-wider text-slate-400">
                                <Code2 className="h-3.5 w-3.5 text-emerald-400" />
                                <span>Code Fix Snippet</span>
                              </h5>
                              <button
                                type="button"
                                onClick={() =>
                                  void handleCopySnippet(
                                    activeFinding.ai_triage?.code_fix_snippet ??
                                      "",
                                  )
                                }
                                className="inline-flex items-center gap-1 rounded border border-slate-700 bg-slate-900 px-2 py-1 text-[11px] text-slate-200 hover:border-emerald-500/50"
                              >
                                {copiedCode ? (
                                  <>
                                    <Check className="h-3 w-3 text-emerald-400" />
                                    <span>Copied</span>
                                  </>
                                ) : (
                                  <>
                                    <Copy className="h-3 w-3" />
                                    <span>Copy</span>
                                  </>
                                )}
                              </button>
                            </div>
                            <pre
                              dir="ltr"
                              className="mt-1.5 overflow-x-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-xs text-emerald-300"
                            >
                              <code>
                                {activeFinding.ai_triage.code_fix_snippet}
                              </code>
                            </pre>
                          </div>
                        )}
                      </div>
                    ) : (
                      <p dir="auto" className="mt-3 text-xs text-slate-400">
                        {activeFinding.remediation_summary ??
                          "AI triage payload is not available for this finding yet."}
                      </p>
                    )}
                  </section>

                  {/* Active Risk Acceptance / Suppression Details */}
                  {(activeFinding.risk_accepted_until ||
                    activeFinding.suppression_reason) && (
                    <section
                      className={`rounded-2xl border p-4 text-xs ${
                        (daysUntilIso(activeFinding.risk_accepted_until) ?? 999) <=
                        7
                          ? "border-amber-500/40 bg-amber-950/20"
                          : "border-purple-500/30 bg-purple-950/15"
                      }`}
                    >
                      {activeFinding.risk_accepted_until && (
                        <div className="flex flex-wrap items-center gap-2">
                          <CalendarClock className="h-4 w-4 text-amber-300" />
                          <span className="font-semibold text-slate-200">
                            {dict.findingsTriage.riskAcceptedUntilPrefix}:
                          </span>
                          <span
                            dir="ltr"
                            className="font-mono font-semibold text-amber-200"
                          >
                            {new Date(
                              activeFinding.risk_accepted_until,
                            ).toLocaleString()}
                          </span>
                          {(daysUntilIso(activeFinding.risk_accepted_until) ??
                            999) <= 7 && (
                            <span className="rounded-full border border-amber-500/50 bg-amber-500/20 px-2 py-0.5 text-[10px] font-bold uppercase tracking-wider text-amber-200">
                              {dict.findingsTriage.expiringSoonBadge}
                            </span>
                          )}
                        </div>
                      )}
                      {activeFinding.suppression_reason && (
                        <div className="mt-2">
                          <span className="font-semibold text-slate-400">
                            {dict.findingsTriage.suppressionReasonLabel}:{" "}
                          </span>
                          <span dir="auto" className="text-slate-200">
                            {activeFinding.suppression_reason}
                          </span>
                        </div>
                      )}
                    </section>
                  )}

                  {/* Remediation Owner Assignment (PATCH /findings/{id}/assignee) */}
                  <section className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                        <UserCheck className="h-3.5 w-3.5 text-indigo-400" />
                        <span>{dict.findingsCollab.assigneeSectionTitle}</span>
                      </h4>
                      {savingAssignee && (
                        <span className="inline-flex items-center gap-1 text-[11px] text-slate-400">
                          <Loader2 className="h-3 w-3 animate-spin" />
                          <span>{dict.findingsCollab.assigneeSaving}</span>
                        </span>
                      )}
                      {!savingAssignee && assigneeSaved && (
                        <span className="inline-flex items-center gap-1 rounded-full border border-emerald-500/40 bg-emerald-500/15 px-2 py-0.5 text-[11px] font-semibold text-emerald-300">
                          <Check className="h-3 w-3" />
                          <span>{dict.findingsCollab.assigneeSaved}</span>
                        </span>
                      )}
                    </div>
                    <div className="mt-2.5">
                      <select
                        value={activeFinding.assigned_to_user_id ?? ""}
                        onChange={(e) =>
                          void handleAssigneeChange(e.target.value)
                        }
                        disabled={savingAssignee}
                        aria-label={dict.findingsCollab.assigneeLabel}
                        className="w-full rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500/70 focus:outline-none disabled:opacity-60"
                      >
                        <option value="">{dict.findingsCollab.unassigned}</option>
                        {activeFinding.assigned_to_user_id &&
                          !membersByUserId.has(
                            activeFinding.assigned_to_user_id,
                          ) && (
                            <option value={activeFinding.assigned_to_user_id}>
                              {formatUserLabel(
                                activeFinding.assigned_to_user_id,
                              )}
                            </option>
                          )}
                        {members.map((member) => (
                          <option key={member.id} value={member.user_id}>
                            {formatUserLabel(member.user_id)}
                          </option>
                        ))}
                      </select>
                    </div>
                  </section>

                  {/* Human Triage Form (PATCH /findings/{id}) */}
                  <form
                    onSubmit={handleTriageSubmit}
                    className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4"
                  >
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
                      Human Triage Status (Admin / Owner)
                    </h4>
                    <div className="mt-3 grid gap-3 sm:grid-cols-3">
                      <select
                        value={triageStatus}
                        onChange={(e) => {
                          setTriageStatus(
                            e.target.value as TriageableFindingStatus,
                          );
                          setTriageValidationError(null);
                        }}
                        aria-label="New triage status"
                        className="rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500/70 focus:outline-none"
                      >
                        <option value="open">Open</option>
                        <option value="acknowledged">Acknowledged</option>
                        <option value="false_positive">False Positive</option>
                        <option value="accepted_risk">Accepted Risk</option>
                      </select>

                      {triageStatus === "accepted_risk" && (
                        <select
                          value={triageExpiryPreset}
                          onChange={(e) =>
                            setTriageExpiryPreset(
                              e.target.value as ExpiryPreset,
                            )
                          }
                          aria-label={dict.findingsTriage.expiryLabel}
                          className="rounded-lg border border-amber-500/40 bg-slate-900 px-3 py-2 text-xs text-amber-200 focus:border-amber-400 focus:outline-none"
                        >
                          <option value="30">
                            {dict.findingsTriage.expiry30d}
                          </option>
                          <option value="90">
                            {dict.findingsTriage.expiry90d}
                          </option>
                          <option value="180">
                            {dict.findingsTriage.expiry180d}
                          </option>
                          <option value="none">
                            {dict.findingsTriage.expiryNone}
                          </option>
                        </select>
                      )}

                      <input
                        type="text"
                        value={triageNote}
                        onChange={(e) => {
                          setTriageNote(e.target.value);
                          setTriageValidationError(null);
                        }}
                        placeholder={
                          triageStatus === "accepted_risk" ||
                          triageStatus === "false_positive"
                            ? dict.findingsTriage.reasonPlaceholder
                            : "Optional audit note (secrets auto-redacted)"
                        }
                        className={`rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none ${
                          triageStatus === "accepted_risk"
                            ? "sm:col-span-1"
                            : "sm:col-span-2"
                        }`}
                      />
                    </div>
                    {triageValidationError && (
                      <p className="mt-2 text-xs font-medium text-rose-400">
                        {triageValidationError}
                      </p>
                    )}
                    <div className="mt-3 flex justify-end">
                      <button
                        type="submit"
                        disabled={savingTriage}
                        className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
                      >
                        {savingTriage && (
                          <Loader2 className="h-3.5 w-3.5 animate-spin" />
                        )}
                        <span>Update Triage Status</span>
                      </button>
                    </div>
                  </form>

                  {/* Remediation Notes & Discussion Thread */}
                  <section className="rounded-2xl border border-slate-800 bg-slate-950/80 p-4">
                    <div className="flex items-center justify-between gap-2">
                      <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-300">
                        <MessageSquare className="h-3.5 w-3.5 text-emerald-400" />
                        <span>
                          {dict.findingsCollab.notesTitle} ({commentsTotal})
                        </span>
                      </h4>
                    </div>

                    {commentsLoading ? (
                      <div className="mt-3 flex items-center justify-center py-4">
                        <Loader2 className="h-4 w-4 animate-spin text-slate-400" />
                      </div>
                    ) : comments.length === 0 ? (
                      <p className="mt-3 rounded-xl border border-dashed border-slate-800 px-3 py-4 text-center text-xs text-slate-500">
                        {dict.findingsCollab.notesEmpty}
                      </p>
                    ) : (
                      <ol className="mt-3 space-y-2.5">
                        {comments.map((comment) => {
                          const authorMember = membersByUserId.get(
                            comment.author_user_id,
                          );
                          return (
                            <li
                              key={comment.id}
                              className="rounded-xl border border-slate-800/90 bg-slate-900/70 p-3 text-xs"
                            >
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-1.5">
                                  <span
                                    dir="ltr"
                                    className="font-mono text-[11px] font-semibold text-slate-200"
                                  >
                                    {comment.author_user_id.slice(0, 8)}
                                  </span>
                                  {authorMember && (
                                    <span className="rounded bg-slate-800 px-1.5 py-0.5 text-[10px] font-semibold uppercase tracking-wide text-cyan-300">
                                      {authorMember.role}
                                    </span>
                                  )}
                                  <span
                                    dir="ltr"
                                    className="font-mono text-[10px] text-slate-500"
                                  >
                                    {new Date(
                                      comment.created_at,
                                    ).toLocaleString()}
                                  </span>
                                </div>
                                <button
                                  type="button"
                                  onClick={() =>
                                    void handleDeleteComment(comment.id)
                                  }
                                  disabled={deletingCommentId === comment.id}
                                  aria-label={dict.findingsCollab.deleteComment}
                                  className="inline-flex items-center gap-1 rounded border border-slate-800 px-2 py-0.5 text-[10px] font-medium text-slate-400 transition-colors hover:border-rose-500/40 hover:bg-rose-500/10 hover:text-rose-300 disabled:opacity-50"
                                >
                                  {deletingCommentId === comment.id ? (
                                    <Loader2 className="h-3 w-3 animate-spin" />
                                  ) : (
                                    <Trash2 className="h-3 w-3" />
                                  )}
                                  <span>
                                    {dict.findingsCollab.deleteComment}
                                  </span>
                                </button>
                              </div>
                              <p
                                dir="auto"
                                className="mt-2 whitespace-pre-wrap break-words leading-relaxed text-slate-200"
                              >
                                {comment.body}
                              </p>
                            </li>
                          );
                        })}
                      </ol>
                    )}

                    <form onSubmit={handlePostComment} className="mt-3 space-y-2">
                      <textarea
                        value={commentDraft}
                        onChange={(e) => setCommentDraft(e.target.value)}
                        rows={3}
                        maxLength={2000}
                        placeholder={dict.findingsCollab.notePlaceholder}
                        className="w-full rounded-xl border border-slate-700 bg-slate-900 px-3 py-2 text-xs text-slate-100 placeholder:text-slate-500 focus:border-emerald-500/70 focus:outline-none"
                      />
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <span className="text-[11px] text-slate-500">
                          {dict.findingsCollab.secretScrubHint}
                        </span>
                        <button
                          type="submit"
                          disabled={postingComment || !commentDraft.trim()}
                          className="inline-flex items-center gap-1.5 rounded-lg bg-emerald-500 px-3.5 py-1.5 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:opacity-50"
                        >
                          {postingComment ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Send className="h-3.5 w-3.5" />
                          )}
                          <span>
                            {postingComment
                              ? dict.findingsCollab.postingComment
                              : dict.findingsCollab.postComment}
                          </span>
                        </button>
                      </div>
                    </form>
                  </section>

                  {/* Redacted Evidence JSON */}
                  <section>
                    <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400">
                      Redacted Scanner Evidence
                    </h4>
                    <pre className="mt-2 max-h-56 overflow-auto rounded-xl border border-slate-800 bg-slate-950 p-3.5 font-mono text-[11px] text-slate-300">
                      {JSON.stringify(activeFinding.evidence, null, 2)}
                    </pre>
                  </section>

                  {/* Chronological Event Timeline */}
                  <section>
                    <h4 className="inline-flex items-center gap-1.5 text-xs font-semibold uppercase tracking-wider text-slate-400">
                      <History className="h-3.5 w-3.5 text-cyan-400" />
                      <span>
                        {dict.findingsTimeline.title} ({activeFinding.events.length})
                      </span>
                    </h4>
                    {activeFinding.events.length === 0 ? (
                      <p className="mt-2.5 rounded-xl border border-dashed border-slate-800 px-3 py-4 text-center text-xs text-slate-500">
                        {dict.findingsTimeline.empty}
                      </p>
                    ) : (
                      <ol className="relative mt-3 space-y-3 border-s-2 border-slate-800 ps-5">
                        {activeFinding.events.map((ev) => {
                          const evType = ev.event_type.toLowerCase();
                          const nextStatus = (ev.new_status ?? "").toLowerCase();
                          let dotColor = "bg-cyan-400 ring-cyan-500/30";
                          let label = dict.findingsTimeline.statusChanged;
                          if (evType === "detected") {
                            dotColor = "bg-amber-400 ring-amber-500/30";
                            label = dict.findingsTimeline.detected;
                          } else if (evType === "reopened") {
                            dotColor = "bg-rose-500 ring-rose-500/30";
                            label = dict.findingsTimeline.reopened;
                          } else if (evType === "resolved" || nextStatus === "fixed") {
                            dotColor = "bg-emerald-400 ring-emerald-500/30";
                            label = dict.findingsTimeline.fixed;
                          } else if (nextStatus === "accepted_risk") {
                            dotColor = "bg-purple-400 ring-purple-500/30";
                            label = dict.findingsTimeline.acceptedRisk;
                          } else if (nextStatus === "false_positive") {
                            dotColor = "bg-slate-400 ring-slate-500/30";
                            label = dict.findingsTimeline.falsePositive;
                          } else if (nextStatus === "acknowledged") {
                            dotColor = "bg-amber-300 ring-amber-400/30";
                            label = dict.findingsTimeline.acknowledged;
                          }

                          return (
                            <li
                              key={ev.id}
                              className="relative rounded-xl border border-slate-800/80 bg-slate-950/60 p-3 text-xs"
                            >
                              <span
                                aria-hidden="true"
                                className={`absolute -start-[27px] top-4 h-3 w-3 rounded-full ring-4 ${dotColor}`}
                              />
                              <div className="flex flex-wrap items-center justify-between gap-2">
                                <div className="flex flex-wrap items-center gap-2">
                                  <span className="font-semibold text-slate-100">
                                    {label}
                                  </span>
                                  {(ev.previous_status || ev.new_status) && (
                                    <span
                                      dir="ltr"
                                      className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-400"
                                    >
                                      {ev.previous_status ?? "none"} →{" "}
                                      {ev.new_status ?? "none"}
                                    </span>
                                  )}
                                </div>
                                <span
                                  dir="ltr"
                                  className="font-mono text-[10px] text-slate-500"
                                >
                                  {new Date(ev.created_at).toLocaleString()}
                                </span>
                              </div>
                              {ev.note && (
                                <p className="mt-1.5 text-slate-300">{ev.note}</p>
                              )}
                            </li>
                          );
                        })}
                      </ol>
                    )}
                  </section>
                </>
              ) : null}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
