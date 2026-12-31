import type {
  ApiKeyCreateRequest,
  ApiKeyCreateResponse,
  ApiKeyListResponse,
  AssetInventoryResponse,
  AuditLogListResponse,
  BulkFindingTriageRequest,
  BulkFindingTriageResponse,
  ChannelType,
  DomainCreateResponse,
  DomainFindingsListResponse,
  DomainListResponse,
  DomainRecord,
  DomainTrendsResponse,
  DomainUpdateRequest,
  DomainVerifyResponse,
  FindingCommentItem,
  FindingCommentListResponse,
  FindingDetailResponse,
  FindingExportFormat,
  FindingRecord,
  FindingSeverity,
  FindingStatus,
  FindingTriageResponse,
  MemberRole,
  NotificationChannelListResponse,
  NotificationChannelRecord,
  OrgMemberItem,
  OrgMemberListResponse,
  OrgOverviewResponse,
  OrgSettingsRecord,
  OrgSettingsUpdatePayload,
  OrgUsageResponse,
  ProblemDetail,
  PublicInstantCheckResponse,
  ReportLanguage,
  ScanCadence,
  ScanDiffResponse,
  ScanImportRequest,
  ScanImportResponse,
  ScanJobRecord,
  ScanListResponse,
  ScanReportMeta,
  SignedReportLinkResponse,
  TriageableFindingStatus,
  VerificationMethod,
  WebhookDeliveryListResponse,
  WorkspaceCredentials,
} from "./types";

export const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_BASE_URL || "http://localhost:8000"
).replace(/\/$/, "");

export class ApiError extends Error {
  readonly status: number;
  readonly problem: ProblemDetail;
  readonly retryAfterSeconds?: number;

  constructor(
    status: number,
    problem: ProblemDetail,
    retryAfterSeconds?: number,
  ) {
    super(problem.detail || problem.title || `HTTP ${status}`);
    this.name = "ApiError";
    this.status = status;
    this.problem = problem;
    this.retryAfterSeconds = retryAfterSeconds;
  }
}

function buildAuthHeaders(creds: WorkspaceCredentials): Record<string, string> {
  const headers: Record<string, string> = {};
  if (creds.authMode === "bearer" && creds.bearerToken.trim()) {
    headers["Authorization"] = `Bearer ${creds.bearerToken.trim()}`;
  } else if (creds.authMode === "dev_header" && creds.devUserId.trim()) {
    headers["X-User-ID"] = creds.devUserId.trim();
  }
  return headers;
}

async function parseApiError(response: Response): Promise<ApiError> {
  const retryRaw = response.headers.get("Retry-After");
  const parsedRetry =
    retryRaw !== null && /^\d+$/.test(retryRaw.trim())
      ? Number.parseInt(retryRaw.trim(), 10)
      : undefined;

  const requestId = response.headers.get("X-Request-ID");
  let problem: ProblemDetail = {
    type: "about:blank",
    title: response.statusText || "Request Failed",
    status: response.status,
    detail: `Request failed with HTTP ${response.status}.`,
    request_id: requestId,
  };

  try {
    const contentType = response.headers.get("content-type") || "";
    if (
      contentType.includes("application/problem+json") ||
      contentType.includes("application/json")
    ) {
      const body = (await response.json()) as Omit<
        Partial<ProblemDetail>,
        "detail"
      > & {
        detail?: unknown;
      };
      if (typeof body.detail === "string") {
        problem = {
          type: typeof body.type === "string" ? body.type : "about:blank",
          title:
            typeof body.title === "string"
              ? body.title
              : response.statusText || "Request Failed",
          status:
            typeof body.status === "number" ? body.status : response.status,
          detail: body.detail,
          request_id:
            typeof body.request_id === "string" ? body.request_id : requestId,
        };
      } else if (Array.isArray(body.detail) && body.detail.length > 0) {
        const first = body.detail[0] as { msg?: string; loc?: unknown[] };
        const locStr = Array.isArray(first?.loc)
          ? `${first.loc.join(".")}: `
          : "";
        problem = {
          type: "urn:secscan:error:validation",
          title: "Validation Error",
          status: response.status,
          detail: `${locStr}${first?.msg || "Invalid request payload."}`,
          request_id: requestId,
        };
      }
    }
  } catch {
    // Keep fallback RFC 7807 envelope if error response body cannot be parsed.
  }

  return new ApiError(response.status, problem, parsedRetry);
}

async function requestJson<T>(
  path: string,
  options: {
    method?: "GET" | "POST" | "PATCH" | "DELETE";
    creds?: WorkspaceCredentials;
    body?: unknown;
  } = {},
): Promise<T> {
  const { method = "GET", creds, body } = options;
  const headers: Record<string, string> = {
    Accept: "application/json",
    ...(creds ? buildAuthHeaders(creds) : {}),
  };
  if (body !== undefined) {
    headers["Content-Type"] = "application/json";
  }

  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
      cache: "no-store",
    });
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : "Unable to reach the SecScan API server.";
    throw new ApiError(0, {
      type: "urn:secscan:error:network",
      title: "API Connection Failed",
      status: 0,
      detail: `Could not connect to ${API_BASE_URL} (${message}). Confirm the FastAPI service is running.`,
      request_id: null,
    });
  }

  if (!response.ok) {
    throw await parseApiError(response);
  }

  if (response.status === 204) {
    return undefined as T;
  }

  return (await response.json()) as T;
}

// ---------------------------------------------------------------------------
// Public PLG Passive 5-Second Security Checker
// ---------------------------------------------------------------------------

export async function runPublicInstantCheck(
  hostname: string,
): Promise<PublicInstantCheckResponse> {
  return requestJson<PublicInstantCheckResponse>(
    "/api/v1/public/instant-check",
    {
      method: "POST",
      body: { hostname },
    },
  );
}

// ---------------------------------------------------------------------------
// Domains & Ownership Verification
// ---------------------------------------------------------------------------

export async function listDomains(
  creds: WorkspaceCredentials,
): Promise<DomainListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<DomainListResponse>(`/api/v1/orgs/${orgId}/domains?limit=50`, {
    creds,
  });
}

export async function registerDomain(
  creds: WorkspaceCredentials,
  hostname: string,
  scanCadence: ScanCadence = "weekly",
  verificationMethod: VerificationMethod = "dns_txt",
): Promise<DomainCreateResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<DomainCreateResponse>(`/api/v1/orgs/${orgId}/domains`, {
    method: "POST",
    creds,
    body: {
      hostname,
      scan_cadence: scanCadence,
      verification_method: verificationMethod,
    },
  });
}

export async function updateDomain(
  creds: WorkspaceCredentials,
  domainId: string,
  payload: DomainUpdateRequest,
): Promise<DomainRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<DomainRecord>(
    `/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}`,
    {
      method: "PATCH",
      creds,
      body: payload,
    },
  );
}

export async function verifyDomain(
  creds: WorkspaceCredentials,
  domainId: string,
): Promise<DomainVerifyResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<DomainVerifyResponse>(
    `/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}/verify`,
    { method: "POST", creds },
  );
}

export async function deleteDomain(
  creds: WorkspaceCredentials,
  domainId: string,
): Promise<void> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<void>(
    `/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}`,
    { method: "DELETE", creds },
  );
}

// ---------------------------------------------------------------------------
// Scan Orchestration & Executive PDF Reports
// ---------------------------------------------------------------------------

export async function listScans(
  creds: WorkspaceCredentials,
  domainId?: string,
): Promise<ScanListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const params = new URLSearchParams({ limit: "30" });
  if (domainId) {
    params.set("domain_id", domainId);
  }
  return requestJson<ScanListResponse>(
    `/api/v1/orgs/${orgId}/scans?${params.toString()}`,
    { creds },
  );
}

export async function triggerScan(
  creds: WorkspaceCredentials,
  domainId: string,
): Promise<ScanJobRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<ScanJobRecord>(`/api/v1/orgs/${orgId}/scans`, {
    method: "POST",
    creds,
    body: { domain_id: domainId, trigger_type: "manual" },
  });
}

export async function cancelScan(
  creds: WorkspaceCredentials,
  scanId: string,
): Promise<ScanJobRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<ScanJobRecord>(
    `/api/v1/orgs/${orgId}/scans/${encodeURIComponent(scanId)}/cancel`,
    { method: "POST", creds },
  );
}

export async function getScanDiff(
  orgId: string,
  scanId: string,
  creds: WorkspaceCredentials,
): Promise<ScanDiffResponse> {
  const cleanOrgId = encodeURIComponent(orgId.trim());
  return requestJson<ScanDiffResponse>(
    `/api/v1/orgs/${cleanOrgId}/scans/${encodeURIComponent(scanId)}/diff`,
    { creds },
  );
}

export async function getScanReportMeta(
  creds: WorkspaceCredentials,
  scanId: string,
): Promise<ScanReportMeta> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<ScanReportMeta>(
    `/api/v1/orgs/${orgId}/scans/${encodeURIComponent(scanId)}/report`,
    { creds },
  );
}

export async function createSignedReportLink(
  orgId: string,
  scanId: string,
  creds: WorkspaceCredentials,
  ttlSeconds = 900,
): Promise<SignedReportLinkResponse> {
  const safeOrgId = encodeURIComponent(orgId.trim());
  const safeScanId = encodeURIComponent(scanId.trim());
  return requestJson<SignedReportLinkResponse>(
    `/api/v1/orgs/${safeOrgId}/scans/${safeScanId}/report-link`,
    {
      method: "POST",
      creds,
      body: { ttl_seconds: ttlSeconds },
    },
  );
}

export async function downloadScanReportPdf(
  creds: WorkspaceCredentials,
  scanId: string,
): Promise<{ blob: Blob; filename: string }> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const headers: Record<string, string> = {
    Accept: "application/pdf",
    ...buildAuthHeaders(creds),
  };

  let response: Response;
  try {
    response = await fetch(
      `${API_BASE_URL}/api/v1/orgs/${orgId}/scans/${encodeURIComponent(scanId)}/report.pdf`,
      {
        method: "GET",
        headers,
        cache: "no-store",
      },
    );
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Network error while fetching PDF.";
    throw new ApiError(0, {
      type: "urn:secscan:error:network",
      title: "Report Download Failed",
      status: 0,
      detail: message,
      request_id: null,
    });
  }

  if (!response.ok) {
    throw await parseApiError(response);
  }

  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || `secscan-report-${scanId}.pdf`;
  const blob = await response.blob();
  return { blob, filename };
}

export async function downloadScanSarif(
  creds: WorkspaceCredentials,
  scanId: string,
): Promise<{ blob: Blob; filename: string }> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const headers: Record<string, string> = {
    Accept: "application/sarif+json",
    ...buildAuthHeaders(creds),
  };

  let response: Response;
  try {
    response = await fetch(
      `${API_BASE_URL}/api/v1/orgs/${orgId}/scans/${encodeURIComponent(scanId)}/report.sarif`,
      {
        method: "GET",
        headers,
        cache: "no-store",
      },
    );
  } catch (err) {
    const message =
      err instanceof Error ? err.message : "Network error while fetching SARIF.";
    throw new ApiError(0, {
      type: "urn:secscan:error:network",
      title: "SARIF Download Failed",
      status: 0,
      detail: message,
      request_id: null,
    });
  }

  if (!response.ok) {
    throw await parseApiError(response);
  }

  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || `secscan-${scanId}.sarif`;
  const blob = await response.blob();
  return { blob, filename };
}

export async function importScan(
  orgId: string,
  payload: ScanImportRequest,
  creds: WorkspaceCredentials,
): Promise<ScanImportResponse> {
  const safeOrgId = encodeURIComponent(orgId.trim());
  return requestJson<ScanImportResponse>(
    `/api/v1/orgs/${safeOrgId}/imports/scan`,
    {
      method: "POST",
      creds,
      body: payload,
    },
  );
}

export async function downloadScanMarkdown(
  orgId: string,
  scanId: string,
  creds: WorkspaceCredentials,
): Promise<{ blob: Blob; filename: string }> {
  const safeOrgId = encodeURIComponent(orgId.trim());
  const headers: Record<string, string> = {
    Accept: "text/markdown",
    ...buildAuthHeaders(creds),
  };

  let response: Response;
  try {
    response = await fetch(
      `${API_BASE_URL}/api/v1/orgs/${safeOrgId}/scans/${encodeURIComponent(scanId)}/export?format=markdown`,
      {
        method: "GET",
        headers,
        cache: "no-store",
      },
    );
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : "Network error while exporting Markdown report.";
    throw new ApiError(0, {
      type: "urn:secscan:error:network",
      title: "Markdown Export Failed",
      status: 0,
      detail: message,
      request_id: null,
    });
  }

  if (!response.ok) {
    throw await parseApiError(response);
  }

  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || `secscan-report-${scanId.slice(0, 8)}.md`;
  const blob = await response.blob();
  return { blob, filename };
}

export async function getFindingMarkdownReport(
  orgId: string,
  findingId: string,
  creds: WorkspaceCredentials,
): Promise<string> {
  const safeOrgId = encodeURIComponent(orgId.trim());
  const headers: Record<string, string> = {
    Accept: "text/markdown",
    ...buildAuthHeaders(creds),
  };

  let response: Response;
  try {
    response = await fetch(
      `${API_BASE_URL}/api/v1/orgs/${safeOrgId}/findings/${encodeURIComponent(findingId)}/export/markdown`,
      {
        method: "GET",
        headers,
        cache: "no-store",
      },
    );
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : "Network error while generating finding Markdown report.";
    throw new ApiError(0, {
      type: "urn:secscan:error:network",
      title: "Finding Markdown Export Failed",
      status: 0,
      detail: message,
      request_id: null,
    });
  }

  if (!response.ok) {
    throw await parseApiError(response);
  }

  return response.text();
}

// ---------------------------------------------------------------------------
// Findings & Human Triage Workflow
// ---------------------------------------------------------------------------

export async function listDomainFindings(
  creds: WorkspaceCredentials,
  domainId: string,
  filters: {
    severity?: FindingSeverity | "";
    status?: FindingStatus | "";
    assigned_to?: string;
  } = {},
): Promise<DomainFindingsListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const params = new URLSearchParams({ limit: "50" });
  if (filters.severity) {
    params.set("severity", filters.severity);
  }
  if (filters.status) {
    params.set("status", filters.status);
  }
  if (filters.assigned_to) {
    params.set("assigned_to", filters.assigned_to);
  }
  return requestJson<DomainFindingsListResponse>(
    `/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}/findings?${params.toString()}`,
    { creds },
  );
}

export async function getFindingDetail(
  creds: WorkspaceCredentials,
  findingId: string,
): Promise<FindingDetailResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<FindingDetailResponse>(
    `/api/v1/orgs/${orgId}/findings/${encodeURIComponent(findingId)}`,
    { creds },
  );
}

export async function triageFinding(
  creds: WorkspaceCredentials,
  findingId: string,
  status: TriageableFindingStatus,
  note?: string,
  options?: {
    reason?: string | null;
    risk_accepted_until?: string | null;
  },
): Promise<FindingTriageResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const cleanNote = note?.trim() ? note.trim() : null;
  const cleanReason = options?.reason?.trim()
    ? options.reason.trim()
    : cleanNote;
  return requestJson<FindingTriageResponse>(
    `/api/v1/orgs/${orgId}/findings/${encodeURIComponent(findingId)}`,
    {
      method: "PATCH",
      creds,
      body: {
        status,
        note: cleanNote,
        reason: cleanReason,
        risk_accepted_until: options?.risk_accepted_until ?? null,
      },
    },
  );
}

export async function updateFindingStatus(
  creds: WorkspaceCredentials,
  findingId: string,
  payload: {
    status: TriageableFindingStatus;
    reason?: string | null;
    note?: string | null;
    risk_accepted_until?: string | null;
  },
): Promise<FindingTriageResponse> {
  return triageFinding(
    creds,
    findingId,
    payload.status,
    payload.note ?? undefined,
    {
      reason: payload.reason ?? null,
      risk_accepted_until: payload.risk_accepted_until ?? null,
    },
  );
}

export async function bulkTriageFindings(
  orgId: string,
  payload: BulkFindingTriageRequest,
  creds: WorkspaceCredentials,
): Promise<BulkFindingTriageResponse> {
  const cleanOrgId = encodeURIComponent(orgId.trim());
  return requestJson<BulkFindingTriageResponse>(
    `/api/v1/orgs/${cleanOrgId}/findings/bulk-triage`,
    {
      method: "POST",
      creds,
      body: payload,
    },
  );
}

export async function updateFindingAssignee(
  creds: WorkspaceCredentials,
  findingId: string,
  assignedToUserId: string | null,
): Promise<FindingRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<FindingRecord>(
    `/api/v1/orgs/${orgId}/findings/${encodeURIComponent(findingId)}/assignee`,
    {
      method: "PATCH",
      creds,
      body: { assigned_to_user_id: assignedToUserId },
    },
  );
}

export async function listFindingComments(
  creds: WorkspaceCredentials,
  findingId: string,
): Promise<FindingCommentListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<FindingCommentListResponse>(
    `/api/v1/orgs/${orgId}/findings/${encodeURIComponent(findingId)}/comments`,
    { creds },
  );
}

export async function createFindingComment(
  creds: WorkspaceCredentials,
  findingId: string,
  body: string,
): Promise<FindingCommentItem> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<FindingCommentItem>(
    `/api/v1/orgs/${orgId}/findings/${encodeURIComponent(findingId)}/comments`,
    {
      method: "POST",
      creds,
      body: { body },
    },
  );
}

export async function deleteFindingComment(
  creds: WorkspaceCredentials,
  findingId: string,
  commentId: string,
): Promise<void> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<void>(
    `/api/v1/orgs/${orgId}/findings/${encodeURIComponent(findingId)}/comments/${encodeURIComponent(commentId)}`,
    {
      method: "DELETE",
      creds,
    },
  );
}

// ---------------------------------------------------------------------------
// Encrypted Notification Channels
// ---------------------------------------------------------------------------

export async function listNotificationChannels(
  creds: WorkspaceCredentials,
): Promise<NotificationChannelListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<NotificationChannelListResponse>(
    `/api/v1/orgs/${orgId}/notification-channels`,
    { creds },
  );
}

export async function createNotificationChannel(
  creds: WorkspaceCredentials,
  payload: {
    name: string;
    channel_type: ChannelType;
    config: Record<string, string>;
    min_severity: FindingSeverity;
    is_enabled?: boolean;
  },
): Promise<NotificationChannelRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<NotificationChannelRecord>(
    `/api/v1/orgs/${orgId}/notification-channels`,
    {
      method: "POST",
      creds,
      body: {
        ...payload,
        is_enabled: payload.is_enabled ?? true,
      },
    },
  );
}

export async function deleteNotificationChannel(
  creds: WorkspaceCredentials,
  channelId: string,
): Promise<void> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<void>(
    `/api/v1/orgs/${orgId}/notification-channels/${encodeURIComponent(channelId)}`,
    { method: "DELETE", creds },
  );
}

export async function listChannelDeliveries(
  creds: WorkspaceCredentials,
  channelId: string,
  limit = 20,
): Promise<WebhookDeliveryListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const params = new URLSearchParams({ limit: String(limit) });
  return requestJson<WebhookDeliveryListResponse>(
    `/api/v1/orgs/${orgId}/notification-channels/${encodeURIComponent(channelId)}/deliveries?${params.toString()}`,
    { creds },
  );
}

// ---------------------------------------------------------------------------
// Organization Settings (PDF Report Language)
// ---------------------------------------------------------------------------

export async function getOrgSettings(
  creds: WorkspaceCredentials,
): Promise<OrgSettingsRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<OrgSettingsRecord>(`/api/v1/orgs/${orgId}/settings`, {
    creds,
  });
}

export async function updateOrgSettings(
  creds: WorkspaceCredentials,
  update: ReportLanguage | OrgSettingsUpdatePayload,
): Promise<OrgSettingsRecord> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const body: OrgSettingsUpdatePayload =
    typeof update === "string" ? { report_language: update } : update;
  return requestJson<OrgSettingsRecord>(`/api/v1/orgs/${orgId}/settings`, {
    method: "PATCH",
    creds,
    body,
  });
}

export async function getOrgUsage(
  creds: WorkspaceCredentials,
): Promise<OrgUsageResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<OrgUsageResponse>(`/api/v1/orgs/${orgId}/usage`, {
    creds,
  });
}

export async function getOrgOverview(
  orgId: string,
  creds: WorkspaceCredentials,
): Promise<OrgOverviewResponse> {
  const cleanOrgId = encodeURIComponent(orgId.trim());
  return requestJson<OrgOverviewResponse>(
    `/api/v1/orgs/${cleanOrgId}/overview`,
    { creds },
  );
}

// ---------------------------------------------------------------------------
// Attack Surface Asset Inventory (EASM)
// ---------------------------------------------------------------------------

export async function listDomainAssets(
  creds: WorkspaceCredentials,
  domainId: string,
  params: {
    isActive?: boolean;
    tech?: string;
    q?: string;
    cursor?: string;
    limit?: number;
  } = {},
): Promise<AssetInventoryResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const search = new URLSearchParams();
  if (params.isActive !== undefined) {
    search.set("is_active", String(params.isActive));
  }
  if (params.tech?.trim()) {
    search.set("tech", params.tech.trim());
  }
  if (params.q?.trim()) {
    search.set("q", params.q.trim());
  }
  if (params.cursor) {
    search.set("cursor", params.cursor);
  }
  search.set("limit", String(params.limit ?? 25));

  return requestJson<AssetInventoryResponse>(
    `/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}/assets?${search.toString()}`,
    { creds },
  );
}

// ---------------------------------------------------------------------------
// Domain Security Score Trends & Diff Analytics
// ---------------------------------------------------------------------------

export async function getDomainTrends(
  creds: WorkspaceCredentials,
  domainId: string,
  limit = 12,
): Promise<DomainTrendsResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const search = new URLSearchParams({ limit: String(limit) });
  return requestJson<DomainTrendsResponse>(
    `/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}/trends?${search.toString()}`,
    { creds },
  );
}

// ---------------------------------------------------------------------------
// Scoped Programmatic API Keys
// ---------------------------------------------------------------------------

export async function listApiKeys(
  creds: WorkspaceCredentials,
): Promise<ApiKeyListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<ApiKeyListResponse>(`/api/v1/orgs/${orgId}/api-keys`, {
    creds,
  });
}

export async function createApiKey(
  creds: WorkspaceCredentials,
  payload: ApiKeyCreateRequest,
): Promise<ApiKeyCreateResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<ApiKeyCreateResponse>(`/api/v1/orgs/${orgId}/api-keys`, {
    method: "POST",
    creds,
    body: payload,
  });
}

export async function revokeApiKey(
  creds: WorkspaceCredentials,
  keyId: string,
): Promise<void> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<void>(
    `/api/v1/orgs/${orgId}/api-keys/${encodeURIComponent(keyId)}`,
    { method: "DELETE", creds },
  );
}

// ---------------------------------------------------------------------------
// Immutable Compliance Audit Logs (Admin / Owner)
// ---------------------------------------------------------------------------

export async function listAuditLogs(
  creds: WorkspaceCredentials,
  params: {
    action?: string;
    resourceType?: string;
    cursor?: string;
    limit?: number;
  } = {},
): Promise<AuditLogListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const search = new URLSearchParams();
  if (params.action?.trim()) {
    search.set("action", params.action.trim());
  }
  if (params.resourceType?.trim()) {
    search.set("resource_type", params.resourceType.trim());
  }
  if (params.cursor) {
    search.set("cursor", params.cursor);
  }
  search.set("limit", String(params.limit ?? 25));

  return requestJson<AuditLogListResponse>(
    `/api/v1/orgs/${orgId}/audit-logs?${search.toString()}`,
    { creds },
  );
}

// ---------------------------------------------------------------------------
// Team Members & RBAC Management (Human-Only)
// ---------------------------------------------------------------------------

export async function listOrgMembers(
  creds: WorkspaceCredentials,
): Promise<OrgMemberListResponse> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<OrgMemberListResponse>(`/api/v1/orgs/${orgId}/members`, {
    creds,
  });
}

export async function addOrgMember(
  creds: WorkspaceCredentials,
  payload: { user_id: string; role: MemberRole },
): Promise<OrgMemberItem> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<OrgMemberItem>(`/api/v1/orgs/${orgId}/members`, {
    method: "POST",
    creds,
    body: payload,
  });
}

export async function updateOrgMemberRole(
  creds: WorkspaceCredentials,
  memberId: string,
  role: MemberRole,
): Promise<OrgMemberItem> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<OrgMemberItem>(
    `/api/v1/orgs/${orgId}/members/${encodeURIComponent(memberId)}`,
    {
      method: "PATCH",
      creds,
      body: { role },
    },
  );
}

export async function removeOrgMember(
  creds: WorkspaceCredentials,
  memberId: string,
): Promise<void> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  return requestJson<void>(
    `/api/v1/orgs/${orgId}/members/${encodeURIComponent(memberId)}`,
    { method: "DELETE", creds },
  );
}

// ---------------------------------------------------------------------------
// Bulk Findings Export (CWE-1236 Formula-Safe CSV & JSON)
// ---------------------------------------------------------------------------

export async function exportDomainFindings(
  creds: WorkspaceCredentials,
  domainId: string,
  format: FindingExportFormat,
  filters: {
    severity?: FindingSeverity | "";
    status?: FindingStatus | "";
  } = {},
): Promise<{ blob: Blob; filename: string }> {
  const orgId = encodeURIComponent(creds.organizationId.trim());
  const params = new URLSearchParams({ format });
  if (filters.severity) {
    params.set("severity", filters.severity);
  }
  if (filters.status) {
    params.set("status", filters.status);
  }

  const headers: Record<string, string> = {
    Accept: format === "csv" ? "text/csv" : "application/json",
    ...buildAuthHeaders(creds),
  };

  let response: Response;
  try {
    response = await fetch(
      `${API_BASE_URL}/api/v1/orgs/${orgId}/domains/${encodeURIComponent(domainId)}/findings/export?${params.toString()}`,
      {
        method: "GET",
        headers,
        cache: "no-store",
      },
    );
  } catch (err) {
    const message =
      err instanceof Error
        ? err.message
        : "Network error while exporting findings.";
    throw new ApiError(0, {
      type: "urn:secscan:error:network",
      title: "Findings Export Failed",
      status: 0,
      detail: message,
      request_id: null,
    });
  }

  if (!response.ok) {
    throw await parseApiError(response);
  }

  const disposition = response.headers.get("Content-Disposition") || "";
  const match = /filename="([^"]+)"/.exec(disposition);
  const filename = match?.[1] || `secscan-findings-${domainId}.${format}`;
  const blob = await response.blob();
  return { blob, filename };
}
