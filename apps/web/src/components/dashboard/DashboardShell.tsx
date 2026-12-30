"use client";

import { useCallback, useEffect, useState } from "react";
import {
  Bell,
  FileText,
  Globe,
  KeyRound,
  Layers,
  LayoutDashboard,
  ScrollText,
  ShieldAlert,
  Users,
} from "lucide-react";

import { ErrorBanner } from "@/components/ErrorBanner";
import { useLanguage } from "@/components/LanguageProvider";
import { ApiKeysTab } from "@/components/dashboard/ApiKeysTab";
import { AssetsTab } from "@/components/dashboard/AssetsTab";
import { AuditTab } from "@/components/dashboard/AuditTab";
import { DomainsTab } from "@/components/dashboard/DomainsTab";
import { FindingsTab } from "@/components/dashboard/FindingsTab";
import { NotificationsTab } from "@/components/dashboard/NotificationsTab";
import { OverviewTab } from "@/components/dashboard/OverviewTab";
import { ScansTab } from "@/components/dashboard/ScansTab";
import { TeamTab } from "@/components/dashboard/TeamTab";
import { WorkspaceBar } from "@/components/dashboard/WorkspaceBar";
import {
  ApiError,
  getOrgSettings,
  getOrgUsage,
  listDomains,
  updateOrgSettings,
} from "@/lib/api-client";
import type {
  DomainRecord,
  OrgSettingsRecord,
  OrgSettingsUpdatePayload,
  OrgUsageResponse,
  ReportLanguage,
  WorkspaceCredentials,
} from "@/lib/types";

type DashboardTabId =
  | "overview"
  | "domains"
  | "assets"
  | "scans"
  | "findings"
  | "notifications"
  | "api_keys"
  | "audit"
  | "team";

const SESSION_STORAGE_KEY = "secscan_workspace_session";

const EMPTY_CREDS: WorkspaceCredentials = {
  organizationId: "",
  authMode: "dev_header",
  bearerToken: "",
  devUserId: "",
};

function isConnected(creds: WorkspaceCredentials): boolean {
  if (!creds.organizationId.trim()) return false;
  return creds.authMode === "bearer"
    ? creds.bearerToken.trim().length > 0
    : creds.devUserId.trim().length > 0;
}

export function DashboardShell() {
  const { dict } = useLanguage();
  const [credentials, setCredentials] =
    useState<WorkspaceCredentials>(EMPTY_CREDS);
  const [hydrated, setHydrated] = useState(false);
  const [activeTab, setActiveTab] = useState<DashboardTabId>("overview");
  const [domains, setDomains] = useState<DomainRecord[]>([]);
  const [domainsLoading, setDomainsLoading] = useState(false);
  const [domainsError, setDomainsError] = useState<ApiError | Error | null>(
    null,
  );
  const [scanRefreshSignal, setScanRefreshSignal] = useState(0);
  const [reportLanguage, setReportLanguage] = useState<ReportLanguage | null>(
    null,
  );
  const [orgSettings, setOrgSettings] = useState<OrgSettingsRecord | null>(
    null,
  );
  const [usage, setUsage] = useState<OrgUsageResponse | null>(null);
  const [reportLanguageSaving, setReportLanguageSaving] = useState(false);
  const [reportLanguageSaved, setReportLanguageSaved] = useState(false);
  const [brandingSaving, setBrandingSaving] = useState(false);
  const [brandingSaved, setBrandingSaved] = useState(false);
  const [brandingError, setBrandingError] = useState<string | null>(null);

  useEffect(() => {
    try {
      const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (raw) {
        const parsed = JSON.parse(raw) as Partial<WorkspaceCredentials>;
        setCredentials({
          organizationId:
            typeof parsed.organizationId === "string"
              ? parsed.organizationId
              : "",
          authMode:
            parsed.authMode === "bearer" || parsed.authMode === "dev_header"
              ? parsed.authMode
              : "dev_header",
          bearerToken:
            typeof parsed.bearerToken === "string" ? parsed.bearerToken : "",
          devUserId:
            typeof parsed.devUserId === "string" ? parsed.devUserId : "",
        });
      }
    } catch {
      // Ignore malformed sessionStorage payload.
    } finally {
      setHydrated(true);
    }
  }, []);

  const connected = isConnected(credentials);

  const refreshDomains = useCallback(async () => {
    if (!isConnected(credentials)) {
      setDomains([]);
      return;
    }
    setDomainsLoading(true);
    setDomainsError(null);
    try {
      const res = await listDomains(credentials);
      setDomains(res.items);
    } catch (err) {
      setDomainsError(
        err instanceof Error ? err : new Error("Failed to load domains."),
      );
    } finally {
      setDomainsLoading(false);
    }
  }, [credentials]);

  const refreshSettingsAndUsage = useCallback(async () => {
    if (!isConnected(credentials)) {
      setReportLanguage(null);
      setOrgSettings(null);
      setUsage(null);
      return;
    }
    const [settingsRes, usageRes] = await Promise.allSettled([
      getOrgSettings(credentials),
      getOrgUsage(credentials),
    ]);
    if (settingsRes.status === "fulfilled") {
      setOrgSettings(settingsRes.value);
      setReportLanguage(settingsRes.value.report_language);
    }
    if (usageRes.status === "fulfilled") {
      setUsage(usageRes.value);
    }
  }, [credentials]);

  useEffect(() => {
    if (hydrated && connected) {
      void refreshDomains();
      void refreshSettingsAndUsage();
    }
  }, [hydrated, connected, refreshDomains, refreshSettingsAndUsage]);

  async function handleChangeReportLanguage(nextLang: ReportLanguage) {
    if (!isConnected(credentials)) return;
    setReportLanguageSaving(true);
    setReportLanguageSaved(false);
    setDomainsError(null);
    try {
      const updated = await updateOrgSettings(credentials, nextLang);
      setOrgSettings(updated);
      setReportLanguage(updated.report_language);
      setReportLanguageSaved(true);
    } catch (err) {
      setDomainsError(
        err instanceof Error
          ? err
          : new Error("Failed to update PDF report language."),
      );
    } finally {
      setReportLanguageSaving(false);
    }
  }

  async function handleSaveBranding(payload: OrgSettingsUpdatePayload) {
    if (!isConnected(credentials)) return;
    setBrandingSaving(true);
    setBrandingSaved(false);
    setBrandingError(null);
    try {
      const updated = await updateOrgSettings(credentials, payload);
      setOrgSettings(updated);
      setReportLanguage(updated.report_language);
      setBrandingSaved(true);
    } catch (err) {
      setBrandingError(
        err instanceof ApiError
          ? err.problem.detail
          : err instanceof Error
            ? err.message
            : "Failed to save white-label branding.",
      );
    } finally {
      setBrandingSaving(false);
    }
  }

  function handleConnect(next: WorkspaceCredentials) {
    setCredentials(next);
    try {
      window.sessionStorage.setItem(SESSION_STORAGE_KEY, JSON.stringify(next));
    } catch {
      // Ignore storage quota errors.
    }
  }

  function handleDisconnect() {
    setCredentials(EMPTY_CREDS);
    setDomains([]);
    setDomainsError(null);
    setReportLanguage(null);
    setOrgSettings(null);
    setUsage(null);
    setReportLanguageSaved(false);
    setBrandingSaved(false);
    setBrandingError(null);
    try {
      window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch {
      // Ignore storage errors.
    }
  }

  const tabs: {
    id: DashboardTabId;
    label: string;
    icon: typeof Globe;
  }[] = [
    {
      id: "overview",
      label: dict.dashboard.tabOverview,
      icon: LayoutDashboard,
    },
    { id: "domains", label: dict.dashboard.tabDomains, icon: Globe },
    { id: "assets", label: dict.dashboard.tabAssets, icon: Layers },
    { id: "scans", label: dict.dashboard.tabScans, icon: FileText },
    { id: "findings", label: dict.dashboard.tabFindings, icon: ShieldAlert },
    { id: "notifications", label: dict.dashboard.tabNotifications, icon: Bell },
    { id: "api_keys", label: dict.dashboard.tabApiKeys, icon: KeyRound },
    { id: "audit", label: dict.dashboard.tabAudit, icon: ScrollText },
    { id: "team", label: dict.dashboard.tabTeam, icon: Users },
  ];

  return (
    <div className="mx-auto max-w-7xl space-y-6 px-4 py-8 sm:px-6 lg:px-8">
      <div>
        <h1 className="text-2xl font-bold tracking-tight text-slate-50">
          {dict.dashboard.title}
        </h1>
        <p className="mt-1 text-sm text-slate-400">{dict.dashboard.subtitle}</p>
      </div>

      {hydrated && (
        <WorkspaceBar
          credentials={credentials}
          connected={connected}
          usage={usage}
          orgSettings={orgSettings}
          reportLanguage={reportLanguage}
          reportLanguageSaving={reportLanguageSaving}
          reportLanguageSaved={reportLanguageSaved}
          brandingSaving={brandingSaving}
          brandingSaved={brandingSaved}
          brandingError={brandingError}
          onChangeReportLanguage={handleChangeReportLanguage}
          onSaveBranding={handleSaveBranding}
          onConnect={handleConnect}
          onDisconnect={handleDisconnect}
        />
      )}

      {domainsError && (
        <ErrorBanner
          error={domainsError}
          onDismiss={() => setDomainsError(null)}
        />
      )}

      {/* Tab Navigation */}
      <div
        role="tablist"
        aria-label="Dashboard sections"
        className="flex flex-wrap gap-2 border-b border-slate-800 pb-3"
      >
        {tabs.map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              role="tab"
              type="button"
              aria-selected={active}
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 rounded-xl px-4 py-2 text-xs font-semibold transition-colors ${
                active
                  ? "border border-emerald-500/40 bg-emerald-500/15 text-emerald-300"
                  : "border border-transparent bg-slate-900/60 text-slate-400 hover:border-slate-700 hover:text-slate-200"
              }`}
            >
              <Icon className="h-4 w-4" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* Tab Panels */}
      {!connected ? (
        <div className="rounded-2xl border border-dashed border-slate-800 bg-[#0B1120]/60 p-12 text-center">
          <p className="text-sm font-medium text-slate-300">
            {dict.dashboard.connectPrompt}
          </p>
        </div>
      ) : activeTab === "overview" ? (
        <OverviewTab
          credentials={credentials}
          onNavigateTab={(tab) => setActiveTab(tab)}
        />
      ) : activeTab === "domains" ? (
        <DomainsTab
          credentials={credentials}
          domains={domains}
          loading={domainsLoading}
          onRefresh={async () => {
            await Promise.all([refreshDomains(), refreshSettingsAndUsage()]);
          }}
          onScanTriggered={() => {
            setScanRefreshSignal((n) => n + 1);
            void refreshSettingsAndUsage();
          }}
        />
      ) : activeTab === "assets" ? (
        <AssetsTab credentials={credentials} domains={domains} />
      ) : activeTab === "scans" ? (
        <ScansTab
          credentials={credentials}
          domains={domains}
          refreshSignal={scanRefreshSignal}
        />
      ) : activeTab === "findings" ? (
        <FindingsTab credentials={credentials} domains={domains} />
      ) : activeTab === "notifications" ? (
        <NotificationsTab credentials={credentials} />
      ) : activeTab === "api_keys" ? (
        <ApiKeysTab credentials={credentials} />
      ) : activeTab === "audit" ? (
        <AuditTab credentials={credentials} />
      ) : (
        <TeamTab credentials={credentials} />
      )}
    </div>
  );
}
