"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";
import {
  Loader2,
  RefreshCw,
  Shield,
  Trash2,
  UserPlus,
  Users,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import {
  ApiError,
  addOrgMember,
  listOrgMembers,
  removeOrgMember,
  updateOrgMemberRole,
} from "@/lib/api-client";
import type {
  MemberRole,
  OrgMemberItem,
  WorkspaceCredentials,
} from "@/lib/types";

interface TeamTabProps {
  credentials: WorkspaceCredentials;
}

const ROLE_OPTIONS: readonly MemberRole[] = [
  "owner",
  "admin",
  "member",
  "viewer",
];

function roleBadgeStyle(role: MemberRole): string {
  switch (role) {
    case "owner":
      return "border-amber-500/40 bg-amber-500/15 text-amber-300";
    case "admin":
      return "border-cyan-500/40 bg-cyan-500/15 text-cyan-300";
    case "member":
      return "border-emerald-500/40 bg-emerald-500/15 text-emerald-300";
    default:
      return "border-slate-700 bg-slate-800/80 text-slate-300";
  }
}

export function TeamTab({ credentials }: TeamTabProps) {
  const { dict } = useLanguage();
  const [members, setMembers] = useState<OrgMemberItem[]>([]);
  const [seatsUsed, setSeatsUsed] = useState(0);
  const [maxSeats, setMaxSeats] = useState(0);
  const [planTier, setPlanTier] = useState<string>("free");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<ApiError | Error | null>(null);

  // Add Member form state
  const [newUserId, setNewUserId] = useState("");
  const [newRole, setNewRole] = useState<MemberRole>("member");
  const [adding, setAdding] = useState(false);

  // Row mutation states (never uses window.confirm)
  const [updatingId, setUpdatingId] = useState<string | null>(null);
  const [confirmRemoveId, setConfirmRemoveId] = useState<string | null>(null);
  const [removingId, setRemovingId] = useState<string | null>(null);

  const seatLimitReached = maxSeats > 0 && seatsUsed >= maxSeats;

  const fetchMembers = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await listOrgMembers(credentials);
      setMembers(res.items);
      setSeatsUsed(res.seats_used);
      setMaxSeats(res.max_seats);
      setPlanTier(res.plan_tier);
    } catch (err) {
      setError(err instanceof Error ? err : new Error(dict.team.loadError));
    } finally {
      setLoading(false);
    }
  }, [credentials, dict.team.loadError]);

  useEffect(() => {
    void fetchMembers();
  }, [fetchMembers]);

  async function handleAddMember(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    const trimmed = newUserId.trim();
    if (!trimmed) return;

    setAdding(true);
    setError(null);
    try {
      await addOrgMember(credentials, { user_id: trimmed, role: newRole });
      setNewUserId("");
      setNewRole("member");
      await fetchMembers();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(dict.team.addError));
    } finally {
      setAdding(false);
    }
  }

  async function handleRoleChange(memberId: string, nextRole: MemberRole) {
    setUpdatingId(memberId);
    setError(null);
    try {
      await updateOrgMemberRole(credentials, memberId, nextRole);
      await fetchMembers();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(dict.team.updateError));
    } finally {
      setUpdatingId(null);
    }
  }

  async function handleConfirmRemove(memberId: string) {
    setRemovingId(memberId);
    setError(null);
    try {
      await removeOrgMember(credentials, memberId);
      setConfirmRemoveId(null);
      await fetchMembers();
    } catch (err) {
      setError(err instanceof Error ? err : new Error(dict.team.removeError));
    } finally {
      setRemovingId(null);
    }
  }

  return (
    <div className="space-y-6">
      {/* Header & Seat Quota Card */}
      <div className="flex flex-wrap items-center justify-between gap-4 rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5">
        <div>
          <h2 className="text-sm font-semibold text-slate-100">
            {dict.team.title}
          </h2>
          <p className="mt-0.5 text-xs text-slate-400">{dict.team.subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <div
            className={`inline-flex items-center gap-2 rounded-xl border px-3 py-1.5 text-xs font-semibold ${
              seatLimitReached
                ? "border-amber-500/40 bg-amber-500/15 text-amber-200"
                : "border-emerald-500/30 bg-emerald-500/10 text-emerald-200"
            }`}
          >
            <Users className="h-3.5 w-3.5" />
            <span>
              {dict.team.seatsLabel}:{" "}
              <span dir="ltr" className="font-mono">
                {seatsUsed} / {maxSeats || "—"}
              </span>
            </span>
          </div>

          <span className="inline-flex items-center gap-1 rounded-xl border border-cyan-500/30 bg-cyan-500/10 px-3 py-1.5 text-xs font-semibold uppercase tracking-wide text-cyan-200">
            <Shield className="h-3.5 w-3.5" />
            <span>
              {dict.team.planLabel}: {planTier}
            </span>
          </span>

          <button
            type="button"
            onClick={() => void fetchMembers()}
            disabled={loading}
            className="inline-flex items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-300 hover:border-slate-600 hover:text-slate-100 disabled:opacity-50"
          >
            <RefreshCw
              className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`}
            />
            <span>{dict.team.refresh}</span>
          </button>
        </div>
      </div>

      {/* Add Member Card */}
      <form
        onSubmit={handleAddMember}
        className="rounded-2xl border border-slate-800 bg-[#0B1120]/95 p-5"
      >
        <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-300">
          {dict.team.addTitle}
        </h3>

        {seatLimitReached && (
          <p className="mt-2.5 rounded-xl border border-amber-500/30 bg-amber-950/30 px-3.5 py-2 text-xs text-amber-200">
            {dict.team.seatLimitReached}
          </p>
        )}

        <div className="mt-3 grid gap-3 sm:grid-cols-12">
          <div className="sm:col-span-6">
            <label
              htmlFor="team-member-user-id"
              className="block text-xs font-medium text-slate-400"
            >
              {dict.team.userIdLabel}
            </label>
            <input
              id="team-member-user-id"
              type="text"
              dir="ltr"
              value={newUserId}
              onChange={(e) => setNewUserId(e.target.value)}
              placeholder={dict.team.userIdPlaceholder}
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-600 focus:border-emerald-500/70 focus:outline-none"
            />
          </div>

          <div className="sm:col-span-3">
            <label
              htmlFor="team-member-role"
              className="block text-xs font-medium text-slate-400"
            >
              {dict.team.roleLabel}
            </label>
            <select
              id="team-member-role"
              value={newRole}
              onChange={(e) => setNewRole(e.target.value as MemberRole)}
              className="mt-1.5 w-full rounded-xl border border-slate-700 bg-slate-950 px-3 py-2 text-xs text-slate-100 focus:border-emerald-500/70 focus:outline-none"
            >
              {ROLE_OPTIONS.map((role) => (
                <option key={role} value={role}>
                  {dict.team.roles[role]}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end sm:col-span-3">
            <button
              type="submit"
              disabled={adding || !newUserId.trim() || seatLimitReached}
              className="inline-flex w-full items-center justify-center gap-1.5 rounded-xl bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 transition-colors hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
            >
              {adding ? (
                <Loader2 className="h-3.5 w-3.5 animate-spin" />
              ) : (
                <UserPlus className="h-3.5 w-3.5" />
              )}
              <span>
                {adding ? dict.team.addingButton : dict.team.addButton}
              </span>
            </button>
          </div>
        </div>
      </form>

      {error && <ErrorBanner error={error} onDismiss={() => setError(null)} />}

      {/* Members Table */}
      {loading && members.length === 0 ? (
        <div className="h-36 animate-pulse rounded-2xl border border-slate-800 bg-slate-900/50" />
      ) : members.length === 0 ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-10 text-center">
          <Users className="mx-auto h-8 w-8 text-slate-600" />
          <p className="mt-2 text-sm font-medium text-slate-300">
            {dict.team.emptyTitle}
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-2xl border border-slate-800 bg-[#0B1120]/95">
          <table className="min-w-full divide-y divide-slate-800 text-start text-xs">
            <thead className="bg-slate-950/70 text-[11px] uppercase tracking-wider text-slate-400">
              <tr>
                <th className="px-4 py-3 text-start">{dict.team.colUserId}</th>
                <th className="px-4 py-3 text-start">{dict.team.colRole}</th>
                <th className="px-4 py-3 text-start">{dict.team.colJoined}</th>
                <th className="px-4 py-3 text-end">{dict.team.colActions}</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {members.map((member) => {
                const isUpdating = updatingId === member.id;
                const isConfirming = confirmRemoveId === member.id;
                const isRemoving = removingId === member.id;

                return (
                  <tr
                    key={member.id}
                    className="transition-colors hover:bg-slate-900/50"
                  >
                    <td className="px-4 py-3.5">
                      <code
                        dir="ltr"
                        className="rounded bg-slate-900 px-2 py-0.5 font-mono text-[11px] text-slate-200"
                      >
                        {member.user_id}
                      </code>
                    </td>
                    <td className="px-4 py-3.5">
                      <div className="inline-flex items-center gap-2">
                        <span
                          className={`inline-flex rounded-full border px-2 py-0.5 text-[10px] font-semibold uppercase tracking-wide ${roleBadgeStyle(member.role)}`}
                        >
                          {dict.team.roles[member.role]}
                        </span>
                        <select
                          aria-label={`${dict.team.colRole} ${member.user_id}`}
                          value={member.role}
                          disabled={isUpdating || isRemoving}
                          onChange={(e) =>
                            void handleRoleChange(
                              member.id,
                              e.target.value as MemberRole,
                            )
                          }
                          className="rounded-lg border border-slate-700 bg-slate-950 px-2 py-1 text-xs text-slate-200 focus:border-emerald-500/70 focus:outline-none disabled:opacity-50"
                        >
                          {ROLE_OPTIONS.map((role) => (
                            <option key={role} value={role}>
                              {dict.team.roles[role]}
                            </option>
                          ))}
                        </select>
                        {isUpdating && (
                          <Loader2 className="h-3.5 w-3.5 animate-spin text-emerald-400" />
                        )}
                      </div>
                    </td>
                    <td className="px-4 py-3.5 text-slate-400">
                      <span dir="ltr" className="font-mono text-[11px]">
                        {new Date(member.created_at).toLocaleString()}
                      </span>
                    </td>
                    <td className="px-4 py-3.5 text-end">
                      {isConfirming ? (
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            disabled={isRemoving}
                            onClick={() => void handleConfirmRemove(member.id)}
                            className="inline-flex items-center gap-1 rounded-lg bg-rose-600 px-2.5 py-1 text-[11px] font-semibold text-white hover:bg-rose-500 disabled:opacity-50"
                          >
                            {isRemoving && (
                              <Loader2 className="h-3 w-3 animate-spin" />
                            )}
                            <span>{dict.team.confirmRemoveButton}</span>
                          </button>
                          <button
                            type="button"
                            disabled={isRemoving}
                            onClick={() => setConfirmRemoveId(null)}
                            className="rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-[11px] font-medium text-slate-300 hover:text-slate-100"
                          >
                            {dict.team.cancelButton}
                          </button>
                        </div>
                      ) : (
                        <button
                          type="button"
                          onClick={() => setConfirmRemoveId(member.id)}
                          className="inline-flex items-center gap-1 rounded-lg border border-rose-500/30 bg-rose-500/10 px-2.5 py-1 text-[11px] font-medium text-rose-300 hover:bg-rose-500/20"
                        >
                          <Trash2 className="h-3 w-3" />
                          <span>{dict.team.removeButton}</span>
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
