export interface ProblemDetail {
  type: string;
  title: string;
  status: number;
  detail: string;
  request_id: string | null;
}

export type CheckStatus = "pass" | "warn" | "fail";
export type SecurityGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface TLSHealth {
  tls_supported: boolean;
  protocol_version: string | null;
  days_until_expiry: number | null;
  is_expired: boolean;
  issuer_cn: string | null;
  san_matches: boolean;
  error: string | null;
}

export interface PassiveCheckItem {
  check_id: string;
  title: string;
  status: CheckStatus;
  weight: number;
  earned: number;
  detail: string;
  recommendation: string;
}

export interface PublicInstantCheckResponse {
  hostname: string;
  score: number;
  grade: SecurityGrade;
  cached: boolean;
  checked_at: string;
  duration_ms: number;
  tls: TLSHealth;
  checks: PassiveCheckItem[];
  cta_message: string;
}

export type ScanCadence = "manual" | "weekly" | "daily";
export type VerificationMethod = "dns_txt" | "http_well_known";

export type VerificationInstructions =
  | {
      method: "dns_txt";
      record_type: "TXT";
      host: string;
      value: string;
    }
  | {
      method: "http_well_known";
      url: string;
      value: string;
    };

export interface DomainRecord {
  id: string;
  organization_id: string;
  hostname: string;
  verification_token: string;
  verification_method: VerificationMethod | string;
  is_verified: boolean;
  verified_at: string | null;
  verification_expires_at: string | null;
  verification_days_remaining: number | null;
  scan_cadence: ScanCadence | string;
  preferred_scan_hour_utc: number;
  next_scan_at: string | null;
  last_security_score: number | null;
  created_at: string;
  updated_at: string;
}

export interface DomainUpdateRequest {
  scan_cadence?: ScanCadence;
  preferred_scan_hour_utc?: number;
  verification_method?: VerificationMethod;
}

export interface DomainCreateResponse extends DomainRecord {
  verification_instructions: VerificationInstructions;
}

export interface DomainListResponse {
  items: DomainRecord[];
  next_cursor: string | null;
  limit: number;
}

export interface DomainVerifyResponse {
  domain: DomainRecord;
  verified: boolean;
  method: VerificationMethod | string;
  checked_at: string;
  resolved_ips: string[];
}

export type ScanStatus =
  | "queued"
  | "running"
  | "completed"
  | "partial"
  | "failed"
  | "cancelled";

export interface FindingsSummary {
  critical?: number;
  high?: number;
  medium?: number;
  low?: number;
  info?: number;
  total?: number;
  [key: string]: number | undefined;
}

export type ScanSource = "scanner" | "import_sarif" | "import_nuclei";
export type ScanImportFormat = "sarif" | "nuclei_jsonl";

export interface ScanJobRecord {
  id: string;
  organization_id: string;
  domain_id: string;
  trigger_type: string;
  source?: ScanSource | string;
  engagement_ref?: string | null;
  status: ScanStatus | string;
  score: number | null;
  findings_summary: FindingsSummary;
  error_code: string | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ScanListResponse {
  items: ScanJobRecord[];
  next_cursor: string | null;
  limit: number;
}

export interface ScanDiffFindingItem {
  finding_id: string;
  title: string;
  severity: FindingSeverity | string;
  status: FindingStatus | string;
  plugin_name: string;
  target_url: string;
  cwe_id: string | null;
  cvss_score: number | null;
}

export interface ScanDiffSummary {
  new_count: number;
  reopened_count: number;
  resolved_count: number;
  persistent_count: number;
}

export interface ScanDiffResponse {
  scan_id: string;
  domain_id: string;
  domain_name: string;
  completed_at: string | null;
  previous_scan_id: string | null;
  previous_completed_at: string | null;
  current_score: number | null;
  previous_score: number | null;
  score_delta: number | null;
  is_baseline: boolean;
  summary: ScanDiffSummary;
  new_findings: ScanDiffFindingItem[];
  reopened_findings: ScanDiffFindingItem[];
  resolved_findings: ScanDiffFindingItem[];
  persistent_findings: ScanDiffFindingItem[];
}

export interface SignedReportLinkResponse {
  download_url: string;
  expires_at: string;
  ttl_seconds: number;
}

export interface ScanImportRequest {
  domain_id: string;
  format: ScanImportFormat;
  payload: string;
  engagement_ref?: string | null;
  authorization_attestation: boolean;
}

export interface ScanImportResponse {
  scan_id: string;
  domain_id: string;
  source: "import_sarif" | "import_nuclei";
  engagement_ref: string | null;
  imported_count: number;
  deduplicated_count: number;
  security_score: number;
  security_grade: string;
  findings_summary: Record<string, number>;
}

export type FindingSeverity = "critical" | "high" | "medium" | "low" | "info";
export type FindingStatus =
  | "open"
  | "acknowledged"
  | "fixed"
  | "false_positive"
  | "accepted_risk";
export type TriageableFindingStatus =
  | "open"
  | "acknowledged"
  | "false_positive"
  | "accepted_risk";
export type TriageSource =
  | "ollama"
  | "gemini"
  | "cache"
  | "deterministic_fallback";

export interface AITriagePayload {
  executive_summary: string;
  business_risk: string;
  false_positive_prob: number;
  false_positive_reason: string;
  remediation_steps: string[];
  code_fix_snippet: string | null;
  triage_source: TriageSource | string;
  model_name: string;
  language?: ReportLanguage | string;
}

export interface FindingEventRecord {
  id: string;
  organization_id: string;
  finding_id: string;
  scan_job_id: string | null;
  event_type: string;
  actor_user_id: string | null;
  previous_status: string | null;
  new_status: string | null;
  note: string | null;
  created_at: string;
}

export interface FindingRecord {
  id: string;
  organization_id: string;
  domain_id: string;
  asset_id: string | null;
  first_scan_id: string | null;
  last_scan_id: string | null;
  fingerprint: string;
  plugin_id: string;
  title: string;
  severity: FindingSeverity | string;
  status: FindingStatus | string;
  cvss_score: string | number | null;
  cwe_id: string | null;
  owasp_category: string | null;
  evidence: Record<string, unknown>;
  remediation_summary: string | null;
  ai_triage: AITriagePayload | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  risk_accepted_until?: string | null;
  suppression_reason?: string | null;
  assigned_to_user_id?: string | null;
}

export interface FindingCommentItem {
  id: string;
  organization_id: string;
  finding_id: string;
  author_user_id: string;
  body: string;
  created_at: string;
}

export interface FindingCommentListResponse {
  items: FindingCommentItem[];
  total: number;
}

export interface BulkFindingTriageRequest {
  finding_ids: string[];
  status: TriageableFindingStatus;
  reason?: string | null;
  risk_accepted_until?: string | null;
}

export interface BulkFindingTriageResponse {
  updated_count: number;
  status: string;
  risk_accepted_until: string | null;
  suppression_reason: string | null;
  finding_ids: string[];
}

export interface DomainFindingsListResponse {
  domain_id: string;
  items: FindingRecord[];
  next_cursor: string | null;
  limit: number;
}

export interface FindingDetailResponse extends FindingRecord {
  events: FindingEventRecord[];
}

export interface FindingTriageResponse {
  finding: FindingRecord;
  event: FindingEventRecord;
}

export interface ScanReportMeta {
  id: string;
  scan_job_id: string;
  format: "pdf" | "json" | "csv";
  sha256_hash: string;
  file_size_bytes: number;
  generated_at: string;
  download_url: string;
}

export type ChannelType = "email" | "slack" | "discord" | "telegram" | "webhook";

export interface NotificationChannelRecord {
  id: string;
  organization_id: string;
  name: string;
  channel_type: ChannelType | string;
  min_severity: FindingSeverity | string;
  is_enabled: boolean;
  target_hint: string;
  has_signing_secret: boolean;
  created_at: string;
}

export interface NotificationChannelListResponse {
  items: NotificationChannelRecord[];
}

export interface WorkspaceCredentials {
  organizationId: string;
  authMode: "bearer" | "dev_header";
  bearerToken: string;
  devUserId: string;
}

export type ReportLanguage = "en" | "ar" | "ckb";

export interface OrgSettingsRecord {
  organization_id: string;
  name: string;
  plan_tier: string;
  report_language: ReportLanguage;
  max_domains: number;
  max_scans_per_month: number;
  brand_display_name: string | null;
  brand_primary_color: string | null;
  brand_logo_data_uri: string | null;
  white_label_enabled: boolean;
}

export interface OrgSettingsUpdatePayload {
  report_language?: ReportLanguage;
  brand_display_name?: string | null;
  brand_primary_color?: string | null;
  brand_logo_data_uri?: string | null;
}

export interface AssetItem {
  id: string;
  domain_id: string;
  asset_type: string;
  value: string;
  hostname: string;
  ip_addresses: string[];
  ports: number[];
  http_status: number | null;
  page_title: string | null;
  tech_stack: string[];
  tls_issuer: string | null;
  tls_expires_at: string | null;
  tls_days_remaining: number | null;
  is_active: boolean;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AssetInventorySummary {
  total_assets: number;
  active_assets: number;
  expiring_tls_soon: number;
  unique_technologies: string[];
}

export interface AssetInventoryResponse {
  domain_id: string;
  hostname: string;
  summary: AssetInventorySummary;
  items: AssetItem[];
  next_cursor: string | null;
}

export interface SeverityBreakdown {
  critical: number;
  high: number;
  medium: number;
  low: number;
  info: number;
}

export interface TrendPoint {
  scan_job_id: string;
  completed_at: string;
  trigger_type: string;
  security_score: number;
  score_delta: number;
  new_findings: number;
  fixed_findings: number;
  persisting_findings: number;
  reopened_findings: number;
}

export interface DomainTrendsResponse {
  domain_id: string;
  hostname: string;
  current_score: number | null;
  latest_delta: number | null;
  total_completed_scans: number;
  open_severity_breakdown: SeverityBreakdown;
  points: TrendPoint[];
}

export type ApiKeyScope =
  | "scans:trigger"
  | "scans:write"
  | "scans:read"
  | "findings:read"
  | "findings:write"
  | "domains:read"
  | "reports:read";

export interface ApiKeyItem {
  id: string;
  organization_id: string;
  name: string;
  key_prefix: string;
  scopes: string[];
  last_used_at: string | null;
  revoked_at: string | null;
  created_at: string;
}

export interface ApiKeyCreateRequest {
  name: string;
  scopes: ApiKeyScope[];
}

export interface ApiKeyCreateResponse extends ApiKeyItem {
  plaintext_key: string;
}

export interface ApiKeyListResponse {
  items: ApiKeyItem[];
}

export type PlanTier = "free" | "starter" | "pro" | "agency";

export interface PlanEntitlements {
  plan_tier: PlanTier;
  monthly_price_usd: number;
  max_domains: number;
  max_subdomains_per_domain: number;
  max_scans_per_month: number;
  max_seats: number;
  active_nuclei_enabled: boolean;
  white_label_pdf: boolean;
  api_keys_enabled: boolean;
  notification_channels_allowed: string[];
}

export interface OrgUsageResponse {
  organization_id: string;
  plan_tier: PlanTier;
  billing_provider: string;
  domains_used: number;
  max_domains: number;
  scans_used_this_month: number;
  max_scans_per_month: number;
  max_subdomains_per_domain: number;
  active_api_keys: number;
  entitlements: PlanEntitlements;
}

export type DeliveryStatus = "pending" | "delivered" | "failed";

export interface WebhookDeliveryItem {
  id: string;
  channel_id: string;
  scan_job_id: string | null;
  attempt_number: number;
  http_status: number | null;
  status: DeliveryStatus;
  error_detail: string | null;
  created_at: string;
}

export interface WebhookDeliveryListResponse {
  channel_id: string;
  items: WebhookDeliveryItem[];
}

export interface AuditLogItem {
  id: string;
  actor_user_id: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  metadata: Record<string, unknown>;
  ip_address: string | null;
  created_at: string;
}

export interface AuditLogListResponse {
  items: AuditLogItem[];
  next_cursor: string | null;
  distinct_actions: string[];
}

export type MemberRole = "owner" | "admin" | "member" | "viewer";

export interface OrgMemberItem {
  id: string;
  organization_id: string;
  user_id: string;
  role: MemberRole;
  created_at: string;
}

export interface OrgMemberListResponse {
  items: OrgMemberItem[];
  seats_used: number;
  max_seats: number;
  plan_tier: string;
}

export type FindingExportFormat = "csv" | "json";

export type ExpiringCategory =
  | "tls_certificate"
  | "domain_verification"
  | "risk_acceptance";

export type ExpiringUrgency = "critical" | "warning";

export interface PostureSummary {
  average_security_score: number | null;
  grade: string | null;
  total_domains: number;
  verified_domains: number;
  active_assets: number;
  open_critical: number;
  open_high: number;
  open_medium: number;
  open_low: number;
  open_info: number;
  total_open_findings: number;
  accepted_risk_count: number;
  false_positive_count: number;
}

export interface MttrMetrics {
  resolved_count: number;
  mttr_hours: number | null;
  mttr_by_severity: Record<string, number | null>;
}

export interface ExpiringAlertItem {
  category: ExpiringCategory;
  resource_id: string;
  label: string;
  expires_at: string;
  days_remaining: number;
  urgency: ExpiringUrgency;
}

export interface DomainPostureItem {
  domain_id: string;
  hostname: string;
  is_verified: boolean;
  last_security_score: number | null;
  open_critical: number;
  open_high: number;
  open_total: number;
  last_scan_at: string | null;
  next_scan_at: string | null;
}

export interface RecentScanItem {
  scan_id: string;
  domain_id: string;
  hostname: string;
  status: string;
  trigger_type: string;
  security_score: number | null;
  score_delta: number | null;
  created_at: string;
  completed_at: string | null;
}

export interface OrgOverviewResponse {
  organization_id: string;
  generated_at: string;
  posture: PostureSummary;
  mttr: MttrMetrics;
  expiring_soon: ExpiringAlertItem[];
  domains: DomainPostureItem[];
  recent_scans: RecentScanItem[];
}
