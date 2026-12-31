export type Locale = "en" | "ckb";

export interface Dictionary {
  dir: "ltr" | "rtl";
  langLabel: string;
  nav: {
    freeChecker: string;
    dashboard: string;
    switchLang: string;
  };
  landing: {
    badge: string;
    headline: string;
    subheadline: string;
    inputPlaceholder: string;
    runButton: string;
    runningButton: string;
    helperText: string;
    cachedBadge: string;
    liveBadge: string;
    tlsTitle: string;
    checksTitle: string;
    ctaTitle: string;
    ctaSubtitle: string;
    ctaButton: string;
    trust1Title: string;
    trust1Desc: string;
    trust2Title: string;
    trust2Desc: string;
    trust3Title: string;
    trust3Desc: string;
  };
  dashboard: {
    title: string;
    subtitle: string;
    tabOverview: string;
    tabDomains: string;
    tabAssets: string;
    tabScans: string;
    tabFindings: string;
    tabNotifications: string;
    tabApiKeys: string;
    tabAudit: string;
    tabTeam: string;
    connectTitle: string;
    connectPrompt: string;
    reportLanguageLabel: string;
    reportLanguageHelper: string;
    reportLanguageSaving: string;
    reportLanguageSaved: string;
    brandingTitle: string;
    brandingAgencyTag: string;
    brandingUpgradeCallout: string;
    brandNameLabel: string;
    brandNamePlaceholder: string;
    brandColorLabel: string;
    brandColorInvalid: string;
    brandLogoLabel: string;
    brandLogoHelper: string;
    brandLogoUpload: string;
    brandLogoRemove: string;
    brandLogoInvalidType: string;
    brandLogoTooLarge: string;
    brandSaveButton: string;
    brandSavingButton: string;
    brandSavedBadge: string;
  };
  overview: {
    title: string;
    subtitle: string;
    refresh: string;
    kpiScoreTitle: string;
    verifiedDomainsSuffix: string;
    activeAssetsSuffix: string;
    kpiOpenTitle: string;
    acceptedRiskLabel: string;
    falsePositiveLabel: string;
    kpiMttrTitle: string;
    resolvedFindingsSuffix: string;
    kpiExpiringTitle: string;
    expiringBreakdownTls: string;
    expiringBreakdownDomains: string;
    expiringBreakdownRisk: string;
    leaderboardTitle: string;
    leaderboardSubtitle: string;
    manageDomains: string;
    triageFindings: string;
    noDomainsYet: string;
    verifiedBadge: string;
    unverifiedBadge: string;
    actionCenterTitle: string;
    actionCenterSubtitle: string;
    actionCenterHealthy: string;
    catTls: string;
    catDomain: string;
    catRisk: string;
    expiredBadge: string;
    daysLeftSuffix: string;
    recentScansTitle: string;
    viewAllScans: string;
    noRecentScans: string;
    colDomain: string;
    colStatus: string;
    colTrigger: string;
    colScore: string;
    colTimestamp: string;
  };
  usage: {
    planLabel: string;
    domainsLabel: string;
    monthlyScansLabel: string;
    activeApiKeysLabel: string;
    subdomainCapLabel: string;
  };
  scans: {
    title: string;
    allDomains: string;
    refresh: string;
    livePollingActive: string;
    downloadPdf: string;
    downloadSarif: string;
    downloadMarkdown: string;
    importScanButton: string;
    sourceSarifBadge: string;
    sourceNucleiBadge: string;
    viewDiff: string;
    shareLink: string;
    sharingLink: string;
    shareLinkCopied: string;
    downloading: string;
    cancel: string;
    emptyTitle: string;
    emptySubtitle: string;
    importModal: {
      title: string;
      subtitle: string;
      domainLabel: string;
      formatLabel: string;
      formatSarif: string;
      formatNuclei: string;
      uploadLabel: string;
      pasteLabel: string;
      pastePlaceholder: string;
      engagementRefLabel: string;
      engagementRefPlaceholder: string;
      attestationLabel: string;
      attestationError: string;
      payloadRequiredError: string;
      payloadTooLargeError: string;
      submitButton: string;
      submittingButton: string;
      closeLabel: string;
    };
    diff: {
      title: string;
      baselineBadge: string;
      currentScan: string;
      previousScan: string;
      noChanges: string;
      kpiNew: string;
      kpiReopened: string;
      kpiResolved: string;
      kpiPersistent: string;
      sectionNew: string;
      sectionReopened: string;
      sectionResolved: string;
      showPersistentPrefix: string;
      hidePersistentPrefix: string;
      closeLabel: string;
      ptsSuffix: string;
    };
    phases: {
      pending: string;
      verifying_dns: string;
      queued: string;
      running: string;
      recon_running: string;
      scan_running: string;
      diff_computing: string;
      ai_triaging: string;
      report_generating: string;
      completed: string;
      partial: string;
      failed: string;
      cancelled: string;
    };
  };
  assets: {
    title: string;
    subtitle: string;
    kpiTotal: string;
    kpiActive: string;
    kpiExpiringTls: string;
    kpiTechnologies: string;
    searchPlaceholder: string;
    activeOnly: string;
    allTechnologies: string;
    refresh: string;
    loadMore: string;
    emptyTitle: string;
    emptySubtitle: string;
    noDomains: string;
    colHost: string;
    colStatus: string;
    colIps: string;
    colTech: string;
    colTls: string;
    colLastSeen: string;
    tlsValid: string;
    tlsExpiring: string;
    tlsExpired: string;
    tlsNone: string;
    daysSuffix: string;
    inactiveBadge: string;
  };
  trends: {
    title: string;
    subtitle: string;
    gradeLabel: string;
    completedScans: string;
    deltaLabel: string;
    emptyTitle: string;
    emptySubtitle: string;
    singlePointHint: string;
    selectedScanLabel: string;
    newLabel: string;
    fixedLabel: string;
    persistingLabel: string;
    reopenedLabel: string;
    openBreakdown: string;
    critical: string;
    high: string;
    medium: string;
    low: string;
    info: string;
  };
  apiKeys: {
    title: string;
    subtitle: string;
    nameLabel: string;
    namePlaceholder: string;
    scopesLabel: string;
    createButton: string;
    creatingButton: string;
    refresh: string;
    revealTitle: string;
    revealWarning: string;
    copyButton: string;
    copiedButton: string;
    dismissButton: string;
    emptyTitle: string;
    emptySubtitle: string;
    colName: string;
    colPrefix: string;
    colScopes: string;
    colStatus: string;
    colLastUsed: string;
    colCreated: string;
    colActions: string;
    statusActive: string;
    statusRevoked: string;
    neverUsed: string;
    revokeButton: string;
    confirmRevokeButton: string;
    cancelButton: string;
    scopeError: string;
    loadError: string;
    createError: string;
    revokeError: string;
    scopes: {
      "scans:trigger": string;
      "scans:write": string;
      "scans:read": string;
      "findings:read": string;
      "findings:write": string;
      "domains:read": string;
      "reports:read": string;
    };
  };
  notifications: {
    deliveryHistory: string;
    hideHistory: string;
    statusDelivered: string;
    statusFailed: string;
    statusPending: string;
    colStatus: string;
    colHttpStatus: string;
    colAttempt: string;
    colTime: string;
    colDetail: string;
    emptyDeliveries: string;
    loadDeliveriesError: string;
    refreshDeliveries: string;
  };
  audit: {
    title: string;
    subtitle: string;
    allActions: string;
    allResources: string;
    refresh: string;
    loadMore: string;
    colTime: string;
    colAction: string;
    colResource: string;
    colActor: string;
    colIp: string;
    colMetadata: string;
    actorSystem: string;
    emptyTitle: string;
    emptySubtitle: string;
    adminRequiredTitle: string;
    adminRequiredBody: string;
  };
  findingsTimeline: {
    title: string;
    empty: string;
    detected: string;
    fixed: string;
    resolved: string;
    reopened: string;
    statusChanged: string;
    acceptedRisk: string;
    falsePositive: string;
    acknowledged: string;
  };
  findingsExport: {
    exportCsv: string;
    exportJson: string;
    exporting: string;
    exportError: string;
  };
  findingsTriage: {
    selectAll: string;
    selectedSuffix: string;
    clearSelection: string;
    targetStatus: string;
    expiryLabel: string;
    expiry30d: string;
    expiry90d: string;
    expiry180d: string;
    expiryNone: string;
    reasonLabel: string;
    reasonPlaceholder: string;
    reasonRequiredError: string;
    applyPrefix: string;
    applySuffix: string;
    applying: string;
    riskAcceptedUntilPrefix: string;
    expiringSoonBadge: string;
    suppressionReasonLabel: string;
  };
  findingsCollab: {
    allAssignees: string;
    assignedToMe: string;
    unassigned: string;
    assigneeFilterLabel: string;
    assigneeSectionTitle: string;
    assigneeLabel: string;
    assigneeSaving: string;
    assigneeSaved: string;
    assignedBadgePrefix: string;
    notesTitle: string;
    notesEmpty: string;
    notePlaceholder: string;
    secretScrubHint: string;
    postComment: string;
    postingComment: string;
    deleteComment: string;
    youSuffix: string;
    copyBountyMarkdown: string;
    copyingBountyMarkdown: string;
    copiedBountyMarkdown: string;
  };
  team: {
    title: string;
    subtitle: string;
    seatsLabel: string;
    planLabel: string;
    refresh: string;
    addTitle: string;
    userIdLabel: string;
    userIdPlaceholder: string;
    roleLabel: string;
    addButton: string;
    addingButton: string;
    seatLimitReached: string;
    emptyTitle: string;
    colUserId: string;
    colRole: string;
    colJoined: string;
    colActions: string;
    removeButton: string;
    confirmRemoveButton: string;
    cancelButton: string;
    loadError: string;
    addError: string;
    updateError: string;
    removeError: string;
    roles: {
      owner: string;
      admin: string;
      member: string;
      viewer: string;
    };
  };
  domains: {
    title: string;
    subtitle: string;
    refresh: string;
    hostnamePlaceholder: string;
    methodLabel: string;
    methodDnsTxt: string;
    methodWellKnown: string;
    cadenceManual: string;
    cadenceWeekly: string;
    cadenceDaily: string;
    addDomain: string;
    emptyTitle: string;
    emptySubtitle: string;
    verifyDns: string;
    verifyWellKnown: string;
    reVerify: string;
    runScan: string;
    runScanUnverifiedTip: string;
    dnsInstructionLabel: string;
    wellKnownInstructionLabel: string;
    wellKnownUrlLabel: string;
    copyToken: string;
    copied: string;
    expiresLabel: string;
    expiresInPrefix: string;
    daysSuffix: string;
    verificationExpired: string;
    notVerified: string;
    nextScanLabel: string;
    scheduleLabel: string;
    utcHourLabel: string;
    saveSchedule: string;
    savingSchedule: string;
    scheduleSaved: string;
    scoreLabel: string;
  };
}

export const DICTIONARIES: Record<Locale, Dictionary> = {
  en: {
    dir: "ltr",
    langLabel: "English",
    nav: {
      freeChecker: "Free Checker",
      dashboard: "Dashboard",
      switchLang: "کوردی",
    },
    landing: {
      badge: "Non-Destructive External Security Hygiene",
      headline:
        "Continuous External Security Scanning for Modern Teams — Zero Noise, AI-Guided Fixes",
      subheadline:
        "Inspect TLS posture, HTTP security headers, cookie flags, and DNS hygiene in under 5 seconds. Upgrade to verified continuous scans, evidence-anchored AI triage, and executive PDF reports.",
      inputPlaceholder: "Enter a public domain (e.g. example.com)",
      runButton: "Run Free 5-Sec Check",
      runningButton: "Inspecting target...",
      helperText:
        "Strictly passive, read-only check. Private IPs and internal hosts are blocked by SSRF guardrails.",
      cachedBadge: "Cached (10m)",
      liveBadge: "Live Inspection",
      tlsTitle: "TLS Certificate Health",
      checksTitle: "Passive Security Hygiene Checks",
      ctaTitle:
        "Want continuous weekly scans, AI remediation code, and executive PDF reports?",
      ctaSubtitle:
        "Verify domain ownership via DNS TXT, track finding lifecycles over time, and stream HMAC-signed alerts to Slack or webhooks.",
      ctaButton: "Open Security Dashboard",
      trust1Title: "Non-Destructive Authorized Scanning (INV-01)",
      trust1Desc:
        "Cryptographic DNS TXT ownership proof with 90-day expiry and strict anti-SSRF IP validation before every active scan.",
      trust2Title: "Evidence-Anchored AI Triage (INV-05)",
      trust2Desc:
        "Sanitized XML-delimited prompts, strict CVE anti-hallucination validation, and deterministic offline fallbacks.",
      trust3Title: "Executive PDF + Webhook Alerts (INV-09)",
      trust3Desc:
        "Contained WeasyPrint LTR/RTL executive PDF reports and AES-256-GCM encrypted, HMAC-SHA256 signed alert delivery.",
    },
    dashboard: {
      title: "Security Operations Dashboard",
      subtitle:
        "Manage verified domains, explore attack surface assets, track score trends, triage AI-enriched findings, and manage API keys.",
      tabOverview: "Overview",
      tabDomains: "Domains",
      tabAssets: "Assets",
      tabScans: "Scans & PDFs",
      tabFindings: "Findings & AI Triage",
      tabNotifications: "Notifications",
      tabApiKeys: "API Keys",
      tabAudit: "Audit Log",
      tabTeam: "Team",
      connectTitle: "Workspace Connection",
      connectPrompt:
        "Enter your Organization UUID and either a Supabase Bearer JWT or Local Dev X-User-ID above to load tenant data.",
      reportLanguageLabel: "Report & AI Triage Language",
      reportLanguageHelper:
        "Applies to newly generated AI triage and PDF reports.",
      reportLanguageSaving: "Saving...",
      reportLanguageSaved: "Saved",
      brandingTitle: "White-Label Branding (Agency)",
      brandingAgencyTag: "Agency",
      brandingUpgradeCallout:
        "Upgrade to Agency ($199/mo) to unlock white-label PDF & email branding.",
      brandNameLabel: "Brand Display Name",
      brandNamePlaceholder: "e.g. Acme Cyber Advisory",
      brandColorLabel: "Primary Accent Color (#RRGGBB)",
      brandColorInvalid: "Color must match #RRGGBB hex format (e.g. #0f766e).",
      brandLogoLabel: "Inline Brand Logo (PNG / JPEG, max 128 KiB)",
      brandLogoHelper:
        "Embedded directly in PDFs with zero external network fetches (INV-09).",
      brandLogoUpload: "Upload PNG/JPEG",
      brandLogoRemove: "Remove Logo",
      brandLogoInvalidType: "Only PNG (.png) and JPEG (.jpg, .jpeg) logos are supported.",
      brandLogoTooLarge: "Logo image must be 128 KiB or smaller.",
      brandSaveButton: "Save Branding",
      brandSavingButton: "Saving...",
      brandSavedBadge: "Branding Saved",
    },
    overview: {
      title: "Security Posture Overview",
      subtitle:
        "Executive posture score, remediation velocity, 14-day expiring items, and live scan activity.",
      refresh: "Refresh",
      kpiScoreTitle: "Security Posture Score",
      verifiedDomainsSuffix: "verified domains",
      activeAssetsSuffix: "active assets",
      kpiOpenTitle: "Open Findings",
      acceptedRiskLabel: "Accepted Risk",
      falsePositiveLabel: "False Positive",
      kpiMttrTitle: "Mean Time to Remediate",
      resolvedFindingsSuffix: "resolved findings",
      kpiExpiringTitle: "Expiring Soon (14d)",
      expiringBreakdownTls: "TLS",
      expiringBreakdownDomains: "Domains",
      expiringBreakdownRisk: "Risk",
      leaderboardTitle: "Domain Posture Leaderboard",
      leaderboardSubtitle: "Weakest security scores prioritized first",
      manageDomains: "Manage Domains",
      triageFindings: "Triage Findings",
      noDomainsYet:
        "No domains registered yet. Add a domain to begin continuous monitoring.",
      verifiedBadge: "Verified",
      unverifiedBadge: "Pending",
      actionCenterTitle: "14-Day Expirations & Action Center",
      actionCenterSubtitle:
        "TLS certificates, ownership tokens, and risk acceptances needing attention",
      actionCenterHealthy:
        "All TLS certificates, domain verifications, and risk acceptances are healthy for the next 14 days.",
      catTls: "TLS Cert",
      catDomain: "Domain Verify",
      catRisk: "Risk Expiry",
      expiredBadge: "Expired",
      daysLeftSuffix: "d left",
      recentScansTitle: "Recent Scan Activity",
      viewAllScans: "View All Scans",
      noRecentScans:
        "No scans recorded yet. Run a scan from the Domains tab to populate activity.",
      colDomain: "Domain",
      colStatus: "Status",
      colTrigger: "Trigger",
      colScore: "Score",
      colTimestamp: "Started",
    },
    usage: {
      planLabel: "Plan",
      domainsLabel: "Domains",
      monthlyScansLabel: "Monthly Scans",
      activeApiKeysLabel: "Active API Keys",
      subdomainCapLabel: "Subdomain Cap",
    },
    scans: {
      title: "Scan History, Executive PDF & SARIF Reports",
      allDomains: "All Domains",
      refresh: "Refresh",
      livePollingActive: "Live updates active",
      downloadPdf: "Download PDF",
      downloadSarif: "Download SARIF",
      downloadMarkdown: "Markdown (.md)",
      importScanButton: "Import Scan",
      sourceSarifBadge: "SARIF Import",
      sourceNucleiBadge: "Nuclei Import",
      viewDiff: "View Diff",
      shareLink: "Share Link",
      sharingLink: "Minting...",
      shareLinkCopied: "Copied (15m)",
      downloading: "Downloading...",
      cancel: "Cancel",
      emptyTitle: "No scans recorded yet.",
      emptySubtitle:
        "Verify a domain in the Domains tab and click Run Scan to queue a worker job.",
      importModal: {
        title: "Import Authorized Scan Findings",
        subtitle:
          "Offline SARIF 2.1.0 or Nuclei JSONL import with INV-06 secret redaction and deduplication (zero outbound packets).",
        domainLabel: "Target Domain",
        formatLabel: "Import Format",
        formatSarif: "SARIF 2.1.0 (.sarif / .json)",
        formatNuclei: "Nuclei JSONL (.jsonl)",
        uploadLabel: "Upload File (.sarif, .json, .jsonl — max 2 MiB)",
        pasteLabel: "Or Paste Raw Payload",
        pastePlaceholder:
          "Paste SARIF 2.1.0 JSON or Nuclei -jsonl lines here...",
        engagementRefLabel: "Engagement Reference (optional)",
        engagementRefPlaceholder: "e.g. H1-2027-001 or Client Pentest Q1",
        attestationLabel:
          "I confirm these findings come from an authorized engagement",
        attestationError:
          "You must confirm these findings come from an authorized engagement before importing.",
        payloadRequiredError:
          "Upload a file or paste a valid SARIF / Nuclei JSONL payload.",
        payloadTooLargeError: "Payload exceeds the 2 MiB maximum import limit.",
        submitButton: "Import Findings",
        submittingButton: "Importing...",
        closeLabel: "Close import dialog",
      },
      diff: {
        title: "Scan-to-Scan Comparison",
        baselineBadge: "Baseline Scan",
        currentScan: "Current scan",
        previousScan: "Previous scan",
        noChanges:
          "No security posture changes detected since the previous scan.",
        kpiNew: "New",
        kpiReopened: "Reopened",
        kpiResolved: "Resolved",
        kpiPersistent: "Persistent",
        sectionNew: "New Findings",
        sectionReopened: "Reopened Regressions",
        sectionResolved: "Resolved Findings",
        showPersistentPrefix: "Show Persistent Findings",
        hidePersistentPrefix: "Hide Persistent Findings",
        closeLabel: "Close diff drawer",
        ptsSuffix: "pts",
      },
      phases: {
        pending: "Pending",
        verifying_dns: "Verifying DNS TXT",
        queued: "Queued for Worker",
        running: "Scanning Target",
        recon_running: "Running EASM Recon",
        scan_running: "Running Security Checks",
        diff_computing: "Computing Diff & Score",
        ai_triaging: "AI Triage & Remediation",
        report_generating: "Generating Executive PDF",
        completed: "Completed",
        partial: "Partial",
        failed: "Failed",
        cancelled: "Cancelled",
      },
    },
    assets: {
      title: "Attack Surface Asset Inventory",
      subtitle:
        "Discovered subdomains, HTTP services, API endpoints, technology stacks, and TLS expiry posture.",
      kpiTotal: "Total Assets",
      kpiActive: "Active Hosts",
      kpiExpiringTls: "TLS Expiring <=30d",
      kpiTechnologies: "Technologies Detected",
      searchPlaceholder: "Search hostname or endpoint...",
      activeOnly: "Active Only",
      allTechnologies: "All Tech",
      refresh: "Refresh",
      loadMore: "Load More Assets",
      emptyTitle: "No assets discovered yet.",
      emptySubtitle:
        "Run a scan on this domain to populate subdomains, HTTP services, and technology fingerprints.",
      noDomains: "No domains available",
      colHost: "Host / Endpoint",
      colStatus: "HTTP",
      colIps: "IP Addresses",
      colTech: "Tech Stack",
      colTls: "TLS Certificate",
      colLastSeen: "Last Seen",
      tlsValid: "Valid",
      tlsExpiring: "Expiring Soon",
      tlsExpired: "Expired",
      tlsNone: "No TLS",
      daysSuffix: "d",
      inactiveBadge: "Inactive",
    },
    trends: {
      title: "Security Score Trend & Diff Analytics",
      subtitle: "Chronological completed scan posture and finding lifecycle deltas",
      gradeLabel: "Grade",
      completedScans: "completed scans",
      deltaLabel: "Latest delta",
      emptyTitle: "No completed scans to plot yet.",
      emptySubtitle:
        "Complete at least one scan on this domain to unlock historical score trajectory and diff analytics.",
      singlePointHint:
        "Baseline recorded — run another scan to begin tracking score progression.",
      selectedScanLabel: "Selected Scan",
      newLabel: "New",
      fixedLabel: "Fixed",
      persistingLabel: "Persisting",
      reopenedLabel: "Reopened",
      openBreakdown: "Open findings",
      critical: "Critical",
      high: "High",
      medium: "Medium",
      low: "Low",
      info: "Info",
    },
    apiKeys: {
      title: "Scoped API Keys",
      subtitle:
        "Generate SHA-256 hashed programmatic keys for CI/CD scan triggers and read-only reporting integrations (Admin / Owner).",
      nameLabel: "Key Name",
      namePlaceholder: "e.g. GitHub Actions CI Trigger",
      scopesLabel: "Allowed Scopes",
      createButton: "Create API Key",
      creatingButton: "Creating...",
      refresh: "Refresh",
      revealTitle: "Copy Your New API Key Now",
      revealWarning:
        "This plaintext secret is shown exactly once and is never stored in browser storage. Save it securely before dismissing.",
      copyButton: "Copy Key",
      copiedButton: "Copied!",
      dismissButton: "Dismiss & Clear",
      emptyTitle: "No API keys created yet.",
      emptySubtitle:
        "Create a scoped key above to automate verified domain scans from CI/CD pipelines.",
      colName: "Name",
      colPrefix: "Prefix",
      colScopes: "Scopes",
      colStatus: "Status",
      colLastUsed: "Last Used",
      colCreated: "Created",
      colActions: "Actions",
      statusActive: "Active",
      statusRevoked: "Revoked",
      neverUsed: "Never",
      revokeButton: "Revoke",
      confirmRevokeButton: "Confirm Revoke",
      cancelButton: "Cancel",
      scopeError: "Select at least one permission scope.",
      loadError: "Failed to load API keys.",
      createError: "Failed to create API key.",
      revokeError: "Failed to revoke API key.",
      scopes: {
        "scans:trigger": "Trigger Scans",
        "scans:write": "Import / Write Scans",
        "scans:read": "Read Scans",
        "findings:read": "Read Findings",
        "findings:write": "Triage Findings",
        "domains:read": "Read Domains",
        "reports:read": "Download Reports",
      },
    },
    notifications: {
      deliveryHistory: "Delivery History",
      hideHistory: "Hide History",
      statusDelivered: "Delivered",
      statusFailed: "Failed",
      statusPending: "Pending",
      colStatus: "Status",
      colHttpStatus: "HTTP Status",
      colAttempt: "Attempt",
      colTime: "Timestamp",
      colDetail: "Detail",
      emptyDeliveries: "No deliveries recorded yet.",
      loadDeliveriesError: "Failed to load delivery history.",
      refreshDeliveries: "Refresh",
    },
    audit: {
      title: "Immutable Compliance Audit Log",
      subtitle:
        "Append-only record of domain verifications, scan triggers, finding triage, API key usage, and workspace settings (Admin / Owner).",
      allActions: "All Actions",
      allResources: "All Resources",
      refresh: "Refresh",
      loadMore: "Load More Events",
      colTime: "Timestamp",
      colAction: "Action",
      colResource: "Resource",
      colActor: "Actor",
      colIp: "IP Address",
      colMetadata: "Metadata",
      actorSystem: "API Key / System",
      emptyTitle: "No audit events match your filters.",
      emptySubtitle:
        "Security actions across domains, scans, findings, and API keys are recorded automatically.",
      adminRequiredTitle: "Admin or Owner Role Required",
      adminRequiredBody:
        "Compliance audit logs are restricted to organization Admins and Owners to protect operational metadata.",
    },
    findingsTimeline: {
      title: "Finding Lifecycle Timeline",
      empty: "No lifecycle events recorded yet.",
      detected: "Detected",
      fixed: "Fixed",
      resolved: "Fixed",
      reopened: "Reopened",
      statusChanged: "Status Changed",
      acceptedRisk: "Accepted Risk",
      falsePositive: "Marked False Positive",
      acknowledged: "Acknowledged",
    },
    findingsExport: {
      exportCsv: "Export CSV",
      exportJson: "Export JSON",
      exporting: "Exporting...",
      exportError: "Failed to export findings.",
    },
    findingsTriage: {
      selectAll: "Select all",
      selectedSuffix: "selected",
      clearSelection: "Clear",
      targetStatus: "Target status",
      expiryLabel: "Risk expiry",
      expiry30d: "30 days",
      expiry90d: "90 days",
      expiry180d: "180 days",
      expiryNone: "No expiry",
      reasonLabel: "Reason (required)",
      reasonPlaceholder:
        "Justification for risk acceptance or false positive (min 3 chars)",
      reasonRequiredError:
        "Please provide a reason of at least 3 characters for Accepted Risk or False Positive.",
      applyPrefix: "Apply to",
      applySuffix: "Findings",
      applying: "Applying...",
      riskAcceptedUntilPrefix: "Risk accepted until",
      expiringSoonBadge: "Expiring soon",
      suppressionReasonLabel: "Suppression Reason",
    },
    findingsCollab: {
      allAssignees: "All Assignees",
      assignedToMe: "Assigned to Me",
      unassigned: "Unassigned",
      assigneeFilterLabel: "Filter by assignee",
      assigneeSectionTitle: "Remediation Owner (Member+)",
      assigneeLabel: "Assigned owner",
      assigneeSaving: "Saving...",
      assigneeSaved: "Saved",
      assignedBadgePrefix: "Owner",
      notesTitle: "Remediation Notes & Discussion",
      notesEmpty:
        "No remediation notes yet. Share patch progress, PR links, or verification details below.",
      notePlaceholder:
        "Add a remediation update, PR reference, or verification note...",
      secretScrubHint:
        "Secrets and credentials are automatically redacted before saving (INV-06).",
      postComment: "Post Comment",
      postingComment: "Posting...",
      deleteComment: "Delete",
      youSuffix: "(You)",
      copyBountyMarkdown: "Copy Bounty / Pentest Markdown",
      copyingBountyMarkdown: "Exporting...",
      copiedBountyMarkdown: "Copied!",
    },
    team: {
      title: "Team Members & RBAC",
      subtitle:
        "Manage workspace seats, assign least-privilege RBAC roles, and enforce plan seat entitlements.",
      seatsLabel: "Seats",
      planLabel: "Plan",
      refresh: "Refresh",
      addTitle: "Add Organization Member",
      userIdLabel: "User UUID",
      userIdPlaceholder: "e.g. 550e8400-e29b-41d4-a716-446655440000",
      roleLabel: "Role",
      addButton: "Add Member",
      addingButton: "Adding...",
      seatLimitReached:
        "Seat limit reached for your current plan tier. Upgrade your plan or remove a seat to add more members.",
      emptyTitle: "No team members found.",
      colUserId: "User ID",
      colRole: "Role",
      colJoined: "Joined",
      colActions: "Actions",
      removeButton: "Remove",
      confirmRemoveButton: "Confirm Remove",
      cancelButton: "Cancel",
      loadError: "Failed to load team members.",
      addError: "Failed to add team member.",
      updateError: "Failed to update member role.",
      removeError: "Failed to remove team member.",
      roles: {
        owner: "Owner",
        admin: "Admin",
        member: "Member",
        viewer: "Viewer",
      },
    },
    domains: {
      title: "Register Target Domain",
      subtitle:
        "Prove cryptographic ownership via DNS TXT or HTTP /.well-known before active scanning (INV-01).",
      refresh: "Refresh",
      hostnamePlaceholder: "app.yourdomain.com",
      methodLabel: "Verification Method",
      methodDnsTxt: "DNS TXT Record",
      methodWellKnown: "HTTP /.well-known",
      cadenceManual: "Manual Only",
      cadenceWeekly: "Weekly Cadence",
      cadenceDaily: "Daily Cadence",
      addDomain: "Add Domain",
      emptyTitle: "No domains registered in this organization yet.",
      emptySubtitle:
        "Register a domain above to generate its cryptographic ownership token.",
      verifyDns: "Verify DNS",
      verifyWellKnown: "Verify /.well-known",
      reVerify: "Re-Verify",
      runScan: "Run Scan",
      runScanUnverifiedTip: "Prove domain ownership first (INV-01)",
      dnsInstructionLabel: "DNS TXT Record",
      wellKnownInstructionLabel: "Host this exact token as plain text at",
      wellKnownUrlLabel: "Verification File URL",
      copyToken: "Copy Token",
      copied: "Copied",
      expiresLabel: "Expires",
      expiresInPrefix: "Expires in",
      daysSuffix: "d",
      verificationExpired: "Verification Expired",
      notVerified: "Not verified yet",
      nextScanLabel: "Next Scan",
      scheduleLabel: "Schedule & Cadence",
      utcHourLabel: "UTC Hour",
      saveSchedule: "Save Schedule",
      savingSchedule: "Saving...",
      scheduleSaved: "Saved",
      scoreLabel: "Score",
    },
  },
  ckb: {
    dir: "rtl",
    langLabel: "کوردی",
    nav: {
      freeChecker: "پشکنەری خۆڕایی",
      dashboard: "داشبۆرد",
      switchLang: "EN",
    },
    landing: {
      badge: "پشکنینی ئاسایشی دەرەکی بەبێ زیانگەیاندن",
      headline:
        "پشکنینی بەردەوامی ئاسایشی دەرەکی بۆ تیمە مۆدێرنەکان — بێ ژاوەژاو، چارەسەری زیرەکی دەستکرد",
      subheadline:
        "دۆخی بڕوانامەی TLS، هێدەرەکانی ئاسایشی HTTP، و کووکییەکان لە کەمتر لە ٥ چرکەدا بپشکنە. بەرزبکەرەوە بۆ پشکنینی هەفتانە، شیکردنەوەی زیرەکی دەستکرد و ڕاپۆرتی PDF.",
      inputPlaceholder: "ناوی دۆمەینێکی گشتی بنووسە (نموونە: example.com)",
      runButton: "پشکنینی خۆڕایی ٥ چرکەیی",
      runningButton: "لە پشکنیندایە...",
      helperText:
        "پشکنینی تەواو پاسیڤ و تەنها خوێندنەوەیە. ناونیشانی IPـی ناوخۆیی بە پارێزگاری SSRF ڕێگرییان لێ دەکرێت.",
      cachedBadge: "کاشکراو (١٠ خولەک)",
      liveBadge: "پشکنینی ڕاستەوخۆ",
      tlsTitle: "تەندروستی بڕوانامەی TLS",
      checksTitle: "پشکنینەکانی پاکوخاوێنی ئاسایش",
      ctaTitle:
        "دەتەوێت پشکنینی بەردەوامی هەفتانە، کۆدی چارەسەری AI و ڕاپۆرتی PDFـی بەڕێوەبەرایەتیت هەبێت؟",
      ctaSubtitle:
        "خاوەندارێتی دۆمەین بە DNS TXT پشتڕاست بکەرەوە، گۆڕانکارییەکان شوێنپێهەڵگرە و ئاگادارکردنەوەی واژۆکراو وەربگرە.",
      ctaButton: "کردنەوەی داشبۆردی ئاسایش",
      trust1Title: "پشکنینی مۆڵەتپێدراوی بێزیان (INV-01)",
      trust1Desc:
        "پشتڕاستکردنەوەی خاوەندارێتی بە DNS TXT بۆ ٩٠ ڕۆژ و پارێزگاری توند دژی SSRF پێش هەر پشکنینێک.",
      trust2Title: "شیکردنەوەی AI پشتبەستوو بە بەڵگە (INV-05)",
      trust2Desc:
        "پشتڕاستکردنەوەی CVE دژی خەیاڵکردن، پاککردنەوەی بەڵگەکان و قاڵبی یەدەگی دڵنیاکراو.",
      trust3Title: "ڕاپۆرتی PDF + ئاگادارکردنەوەی Webhook (INV-09)",
      trust3Desc:
        "دروستکردنی ڕاپۆرتی PDFـی پارێزراو بە کوردی و ئینگلیزی لەگەڵ کەناڵی ئاگادارکردنەوەی کۆدکراو بە AES-256-GCM.",
    },
    dashboard: {
      title: "داشبۆردی کارگێڕی ئاسایش",
      subtitle:
        "دۆمەینە پشتڕاستکراوەکان و ئەسێتەکان بەڕێوە ببە، ڕەوتی نمرە ببینە، کێشەکان بە AI شیبکەرەوە و کلیلەکانی API کۆنترۆڵ بکە.",
      tabOverview: "پوختە",
      tabDomains: "دۆمەینەکان",
      tabAssets: "ئەسێتەکان",
      tabScans: "پشکنین و PDF",
      tabFindings: "دۆزراوەکان و AI",
      tabNotifications: "ئاگادارکردنەوەکان",
      tabApiKeys: "کلیلەکانی API",
      tabAudit: "تۆماری یاسایی",
      tabTeam: "تیم",
      connectTitle: "پەیوەندی بە وۆرکسپەیس",
      connectPrompt:
        "تکایە ناسنامەی ڕێکخراو (Organization UUID) و تۆکنی JWT یان X-User-IDـی گەشەپێدان بنووسە بۆ هێنانی داتاکان.",
      reportLanguageLabel: "زمانی ڕاپۆرت و شیکردنەوەی AI",
      reportLanguageHelper:
        "بۆ شیکردنەوەی نوێی AI و ڕاپۆرتەکانی PDF بەکاردێت.",
      reportLanguageSaving: "پاشەکەوت دەکرێت...",
      reportLanguageSaved: "پاشەکەوتکرا",
      brandingTitle: "براندینگی تایبەت (پلانی Agency)",
      brandingAgencyTag: "Agency",
      brandingUpgradeCallout:
        "پلانەکەت بەرز بکەرەوە بۆ Agency ($199/مانگانە) بۆ کردنەوەی براندینگی PDF و ئیمەیڵ.",
      brandNameLabel: "ناوی براند",
      brandNamePlaceholder: "بۆ نموونە: Acme Cyber Advisory",
      brandColorLabel: "ڕەنگی سەرەکی (#RRGGBB)",
      brandColorInvalid: "ڕەنگ دەبێت لە شێوەی #RRGGBB بێت (وەک #0f766e).",
      brandLogoLabel: "لۆگۆی ناوخۆیی (PNG / JPEG، تا 128 KiB)",
      brandLogoHelper:
        "ڕاستەوخۆ لەناو PDF دادەنرێت بەبێ هیچ داواکارییەکی تۆڕی دەرەکی (INV-09).",
      brandLogoUpload: "بارکردنی PNG/JPEG",
      brandLogoRemove: "سڕینەوەی لۆگۆ",
      brandLogoInvalidType: "تەنها پەڕگەی PNG و JPEG پەسەند دەکرێن.",
      brandLogoTooLarge: "قەبارەی لۆگۆ دەبێت 128 KiB یان کەمتر بێت.",
      brandSaveButton: "پاشەکەوتکردنی براند",
      brandSavingButton: "پاشەکەوت دەکرێت...",
      brandSavedBadge: "براند پاشەکەوتکرا",
    },
    overview: {
      title: "پوختەی دۆخی ئاسایش",
      subtitle:
        "نمرەی گشتی ئاسایش، خێرایی چارەسەرکردن (MTTR)، ئاگاداری بەسەرچوونی ١٤ ڕۆژە و دوایین پشکنینەکان.",
      refresh: "نوێکردنەوە",
      kpiScoreTitle: "نمرەی گشتی ئاسایش",
      verifiedDomainsSuffix: "دۆمەینی پشتڕاستکراو",
      activeAssetsSuffix: "ئەسێتی چالاک",
      kpiOpenTitle: "دۆزراوە کراوەکان",
      acceptedRiskLabel: "مەترسی قبووڵکراو",
      falsePositiveLabel: "ئەنجامی هەڵە",
      kpiMttrTitle: "تێکڕای کاتی چارەسەر (MTTR)",
      resolvedFindingsSuffix: "دۆزراوەی چارەسەرکراو",
      kpiExpiringTitle: "نزیک بە بەسەرچوون (١٤ ڕۆژ)",
      expiringBreakdownTls: "TLS",
      expiringBreakdownDomains: "دۆمەین",
      expiringBreakdownRisk: "مەترسی",
      leaderboardTitle: "پۆلێنبەندی دۆمەینەکان",
      leaderboardSubtitle: "لاوازترین نمرەکان لە پێشەوە دانراون",
      manageDomains: "بەڕێوەبردنی دۆمەینەکان",
      triageFindings: "چارەسەرکردنی دۆزراوەکان",
      noDomainsYet: "هێشتا هیچ دۆمەینێک تۆمار نەکراوە.",
      verifiedBadge: "پشتڕاستکراو",
      unverifiedBadge: "چاوەڕوانە",
      actionCenterTitle: "ناوەندی کرداری بەسەرچوونی ١٤ ڕۆژە",
      actionCenterSubtitle:
        "بڕوانامەکانی TLS، تۆکنی خاوەندارێتی و قبووڵکردنی مەترسییەکان",
      actionCenterHealthy:
        "هەموو بڕوانامەکانی TLS و پشتڕاستکردنەوەکان بۆ ١٤ ڕۆژی داهاتوو تەندروستن.",
      catTls: "بڕوانامەی TLS",
      catDomain: "خاوەندارێتی دۆمەین",
      catRisk: "مەترسی قبووڵکراو",
      expiredBadge: "بەسەرچووە",
      daysLeftSuffix: " ڕۆژ ماوە",
      recentScansTitle: "دوایین چالاکی پشکنینەکان",
      viewAllScans: "بینینی هەموو پشکنینەکان",
      noRecentScans: "هێشتا هیچ پشکنینێک ئەنجام نەدراوە.",
      colDomain: "دۆمەین",
      colStatus: "دۆخ",
      colTrigger: "جۆر",
      colScore: "نمرە",
      colTimestamp: "کات",
    },
    usage: {
      planLabel: "پلان",
      domainsLabel: "دۆمەینەکان",
      monthlyScansLabel: "پشکنینی مانگانە",
      activeApiKeysLabel: "کلیلە چالاکەکانی API",
      subdomainCapLabel: "سنووری سەبدۆمەین",
    },
    scans: {
      title: "مێژووی پشکنین و ڕاپۆرتەکانی PDF و SARIF",
      allDomains: "هەموو دۆمەینەکان",
      refresh: "نوێکردنەوە",
      livePollingActive: "نوێبوونەوەی زیندوو چالاکە",
      downloadPdf: "داگرتنی PDF",
      downloadSarif: "داگرتنی SARIF",
      downloadMarkdown: "Markdown (.md)",
      importScanButton: "هاوردەکردنی پشکنین",
      sourceSarifBadge: "هاوردەی SARIF",
      sourceNucleiBadge: "هاوردەی Nuclei",
      viewDiff: "بینینی گۆڕانکاری",
      shareLink: "لینکی هاوبەشکردن",
      sharingLink: "دروست دەکرێت...",
      shareLinkCopied: "کۆپیکرا (١٥ خولەک)",
      downloading: "دادەگیرێت...",
      cancel: "هەڵوەشاندنەوە",
      emptyTitle: "هێشتا هیچ پشکنینێک تۆمار نەکراوە.",
      emptySubtitle:
        "لە بەشی دۆمەینەکاندا دۆمەینێک پشتڕاست بکەرەوە و کلیک لە دەستپێکردنی پشکنین بکە.",
      importModal: {
        title: "هاوردەکردنی دۆزراوەکانی پشکنینی مۆڵەتپێدراو",
        subtitle:
          "هاوردەکردنی بێ تۆڕی SARIF 2.1.0 یان Nuclei JSONL بە سڕینەوەی خۆکارانەی نهێنییەکان (INV-06).",
        domainLabel: "دۆمەینی مەبەست",
        formatLabel: "فۆرماتی هاوردەکردن",
        formatSarif: "SARIF 2.1.0 (.sarif / .json)",
        formatNuclei: "Nuclei JSONL (.jsonl)",
        uploadLabel: "بارکردنی پەڕگە (.sarif, .json, .jsonl — تا 2 MiB)",
        pasteLabel: "یان ناوەڕۆکەکە لێرە بلکێنە",
        pastePlaceholder: "کۆدی SARIF 2.1.0 یان هێڵەکانی Nuclei JSONL لێرە بنووسە...",
        engagementRefLabel: "ژمارەی سەرچاوەی کار (ئارەزوومەندانە)",
        engagementRefPlaceholder: "بۆ نموونە: H1-2027-001 یان Client Pentest Q1",
        attestationLabel:
          "دڵنیایدەدەم ئەم دۆزراوانە لە پشکنینێکی مۆڵەتپێدراوەوە هاتوون",
        attestationError:
          "پێویستە پێش هاوردەکردن دڵنیایی مۆڵەتی پشکنین پەسەند بکەیت.",
        payloadRequiredError:
          "پەڕگەیەک بار بکە یان ناوەڕۆکی دروستی SARIF / Nuclei بنووسە.",
        payloadTooLargeError: "قەبارەی پەڕگە لە سنووری ٢ مێگابایت زیاترە.",
        submitButton: "هاوردەکردنی دۆزراوەکان",
        submittingButton: "هاوردە دەکرێت...",
        closeLabel: "داخستنی پەنجەرەی هاوردەکردن",
      },
      diff: {
        title: "بەراوردکردنی پشکنینەکان",
        baselineBadge: "پشکنینی بنەڕەتی",
        currentScan: "پشکنینی ئێستا",
        previousScan: "پشکنینی پێشوو",
        noChanges:
          "هیچ گۆڕانکارییەک لە دۆخی ئاسایشدا لە پشکنینی پێشووەوە نەدۆزرایەوە.",
        kpiNew: "نوێ",
        kpiReopened: "دووبارە کراوەتەوە",
        kpiResolved: "چاککراوە",
        kpiPersistent: "بەردەوام",
        sectionNew: "دۆزراوە نوێیەکان",
        sectionReopened: "گەڕانەوەی کێشەکان",
        sectionResolved: "دۆزراوە چاککراوەکان",
        showPersistentPrefix: "پیشاندانی دۆزراوە بەردەوامەکان",
        hidePersistentPrefix: "شاردنەوەی دۆزراوە بەردەوامەکان",
        closeLabel: "داخستنی پەنجەرەی بەراورد",
        ptsSuffix: "خاڵ",
      },
      phases: {
        pending: "چاوەڕوانە",
        verifying_dns: "پشتڕاستکردنەوەی DNS TXT",
        queued: "لە ڕیزدایە بۆ پشکنین",
        running: "لە پشکنیندایە",
        recon_running: "دۆزینەوەی سەبدۆمەین و ڕووبەری هێرش",
        scan_running: "جێبەجێکردنی پشکنینە ئاسایشییەکان",
        diff_computing: "هەژمارکردنی گۆڕانکاری و نمرە",
        ai_triaging: "شیکردنەوەی زیرەکی دەستکرد",
        report_generating: "دروستکردنی ڕاپۆرتی PDF",
        completed: "تەواوبوو",
        partial: "بەشێکی تەواوبوو",
        failed: "سەرکەوتوو نەبوو",
        cancelled: "هەڵوەشێندرایەوە",
      },
    },
    assets: {
      title: "تۆماری ئەسێتەکانی ڕووبەری هێرش",
      subtitle:
        "سەبدۆمەینە دۆزراوەکان، خزمەتگوزارییەکانی HTTP، خاڵەکانی API، تەکنەلۆژیاکان و دۆخی بڕوانامەی TLS.",
      kpiTotal: "کۆی ئەسێتەکان",
      kpiActive: "خزمەتگوزاری چالاک",
      kpiExpiringTls: "TLS نزیک بە بەسەرچوون (<=30 ڕۆژ)",
      kpiTechnologies: "تەکنەلۆژیای دۆزراوە",
      searchPlaceholder: "گەڕان بەدوای هۆست یان ناونیشان...",
      activeOnly: "تەنها چالاکەکان",
      allTechnologies: "هەموو تەکنەلۆژیاکان",
      refresh: "نوێکردنەوە",
      loadMore: "بارکردنی زیاتر",
      emptyTitle: "هیچ ئەسێتێک هێشتا نەدۆزراوەتەوە.",
      emptySubtitle:
        "پشکنینێک لەسەر ئەم دۆمەینە ئەنجام بدە بۆ تۆمارکردنی سەبدۆمەین و تەکنەلۆژیاکان.",
      noDomains: "هیچ دۆمەینێک بەردەست نییە",
      colHost: "هۆست / ناونیشان",
      colStatus: "HTTP",
      colIps: "ناونیشانی IP",
      colTech: "تەکنەلۆژیا",
      colTls: "بڕوانامەی TLS",
      colLastSeen: "دوایین بینین",
      tlsValid: "تەندروست",
      tlsExpiring: "نزیک بە بەسەرچوون",
      tlsExpired: "بەسەرچووە",
      tlsNone: "بێ TLS",
      daysSuffix: " ڕۆژ",
      inactiveBadge: "ناچالاک",
    },
    trends: {
      title: "ڕەوتی نمرەی ئاسایش و گۆڕانکارییەکان",
      subtitle: "مێژووی پشکنینە تەواوبووەکان و گۆڕانکارییەکانی دۆزراوەکان",
      gradeLabel: "پلە",
      completedScans: "پشکنینی تەواوبوو",
      deltaLabel: "دوایین گۆڕانکاری",
      emptyTitle: "هێشتا هیچ پشکنینێکی تەواوبوو بۆ نەخشەکردن نییە.",
      emptySubtitle:
        "لانیکەم پشکنینێک لەسەر ئەم دۆمەینە تەواو بکە بۆ بینینی ڕەوتی نمرە و گۆڕانکارییەکان.",
      singlePointHint:
        "خاڵی بنەڕەتی تۆمارکرا — پشکنینێکی دیکە ئەنجام بدە بۆ بەراوردکردنی گۆڕانکاری نمرە.",
      selectedScanLabel: "پشکنینی هەڵبژێردراو",
      newLabel: "نوێ",
      fixedLabel: "چاککراوە",
      persistingLabel: "بەردەوام",
      reopenedLabel: "دووبارە کراوەتەوە",
      openBreakdown: "دۆزراوە کراوەکان",
      critical: "زۆر بەرز",
      high: "بەرز",
      medium: "مامناوەند",
      low: "نزم",
      info: "زانیاری",
    },
    apiKeys: {
      title: "کلیلەکانی API بە سنووری دەسەڵات",
      subtitle:
        "دروستکردنی کلیلی هاشکراو بە SHA-256 بۆ کارپێکردنی خۆکاری پشکنین لە CI/CD (بەڕێوەبەر / خاوەن).",
      nameLabel: "ناوی کلیل",
      namePlaceholder: "نموونە: GitHub Actions CI Trigger",
      scopesLabel: "دەسەڵاتە ڕێگەپێدراوەکان",
      createButton: "دروستکردنی کلیلی API",
      creatingButton: "دروست دەکرێت...",
      refresh: "نوێکردنەوە",
      revealTitle: "کلیلە نوێیەکەت ئێستا کۆپی بکە",
      revealWarning:
        "ئەم کلیلە تەنها یەک جار پیشان دەدرێت و هەرگیز لە یادگەی وێبگەڕدا هەڵناگیرێت. پێش داخستن بە سەلامەتی بیپارێزە.",
      copyButton: "کۆپیکردن",
      copiedButton: "کۆپیکرا!",
      dismissButton: "داخستن و سڕینەوە",
      emptyTitle: "هێشتا هیچ کلیلێکی API دروست نەکراوە.",
      emptySubtitle:
        "کلیلێکی سنووردار لە سەرەوە دروست بکە بۆ پەیوەندیکردنی سیستەمی CI/CD.",
      colName: "ناو",
      colPrefix: "پێشگر",
      colScopes: "دەسەڵاتەکان",
      colStatus: "دۆخ",
      colLastUsed: "دوایین بەکارهێنان",
      colCreated: "بەرواری دروستکردن",
      colActions: "کردارەکان",
      statusActive: "چالاک",
      statusRevoked: "هەڵوەشاوەتەوە",
      neverUsed: "هەرگیز",
      revokeButton: "هەڵوەشاندنەوە",
      confirmRevokeButton: "دڵنیاکردنەوە",
      cancelButton: "پاشگەزبوونەوە",
      scopeError: "لانیکەم یەک دەسەڵات هەڵبژێرە.",
      loadError: "هێنانی کلیلەکانی API سەرکەوتوو نەبوو.",
      createError: "دروستکردنی کلیلی API سەرکەوتوو نەبوو.",
      revokeError: "هەڵوەشاندنەوەی کلیلی API سەرکەوتوو نەبوو.",
      scopes: {
        "scans:trigger": "دەستپێکردنی پشکنین",
        "scans:write": "هاوردەکردن / نووسینی پشکنین",
        "scans:read": "خوێندنەوەی پشکنینەکان",
        "findings:read": "خوێندنەوەی دۆزراوەکان",
        "findings:write": "دەستکاریکردنی دۆخی دۆزراوەکان",
        "domains:read": "خوێندنەوەی دۆمەینەکان",
        "reports:read": "دابەزاندنی ڕاپۆرتەکان",
      },
    },
    notifications: {
      deliveryHistory: "مێژووی ناردن",
      hideHistory: "شاردنەوەی مێژوو",
      statusDelivered: "نێردرا",
      statusFailed: "سەرنەکەوت",
      statusPending: "لە چاوەڕوانیدا",
      colStatus: "دۆخ",
      colHttpStatus: "کۆدی HTTP",
      colAttempt: "هەوڵ",
      colTime: "کات",
      colDetail: "وردەکاری",
      emptyDeliveries: "هێشتا هیچ ناردنێک تۆمار نەکراوە.",
      loadDeliveriesError: "هێنانی مێژووی ناردن سەرکەوتوو نەبوو.",
      refreshDeliveries: "نوێکردنەوە",
    },
    audit: {
      title: "تۆماری یاسایی و پابەندبوون (نەگۆڕ)",
      subtitle:
        "تۆماری نەگۆڕی پشتڕاستکردنەوەی دۆمەینەکان، پشکنینەکان، بڕیارەکانی دۆزراوەکان و بەکارهێنانی کلیلەکانی API (بەڕێوەبەر / خاوەن).",
      allActions: "هەموو کردارەکان",
      allResources: "هەموو سەرچاوەکان",
      refresh: "نوێکردنەوە",
      loadMore: "بارکردنی زیاتر",
      colTime: "کات",
      colAction: "کردار",
      colResource: "سەرچاوە",
      colActor: "ئەنجامدەر",
      colIp: "ناونیشانی IP",
      colMetadata: "وردەکاری",
      actorSystem: "کلیلی API / سیستەم",
      emptyTitle: "هیچ تۆمارێک بەم فلتەرانە نەدۆزرایەوە.",
      emptySubtitle:
        "کردارە ئاسایشییەکانی سەر دۆمەین و پشکنین و کلیلەکان بە خۆکارانە لێرە تۆمار دەکرێن.",
      adminRequiredTitle: "دەسەڵاتی بەڕێوەبەر یان خاوەن پێویستە",
      adminRequiredBody:
        "بینینی تۆماری یاسایی تەنها بۆ بەڕێوەبەر (Admin) و خاوەن (Owner) ڕێگەپێدراوە.",
    },
    findingsTimeline: {
      title: "مێژووی قۆناغەکانی دۆزراوە",
      empty: "هێشتا هیچ ڕووداوێک تۆمار نەکراوە.",
      detected: "دۆزرایەوە",
      fixed: "چارەسەرکرا",
      resolved: "چارەسەرکرا",
      reopened: "دووبارە کرایەوە",
      statusChanged: "دۆخ گۆڕدرا",
      acceptedRisk: "مەترسی قبوڵکرا",
      falsePositive: "وەک هەڵە دیاریکرا",
      acknowledged: "پشتڕاستکرایەوە",
    },
    findingsExport: {
      exportCsv: "هەناردەکردنی CSV",
      exportJson: "هەناردەکردنی JSON",
      exporting: "هەناردە دەکرێت...",
      exportError: "هەناردەکردنی دۆزراوەکان سەرکەوتوو نەبوو.",
    },
    findingsTriage: {
      selectAll: "هەڵبژاردنی هەمووی",
      selectedSuffix: "هەڵبژێردراو",
      clearSelection: "لابردن",
      targetStatus: "دۆخی ئامانج",
      expiryLabel: "ماوەی بەسەرچوونی قبووڵکردن",
      expiry30d: "٣٠ ڕۆژ",
      expiry90d: "٩٠ ڕۆژ",
      expiry180d: "١٨٠ ڕۆژ",
      expiryNone: "بێ بەسەرچوون",
      reasonLabel: "هۆکار (پێویستە)",
      reasonPlaceholder:
        "هۆکاری قبووڵکردنی مەترسی یان ئەنجامی هەڵە بنووسە (لانیکەم ٣ پیت)",
      reasonRequiredError:
        "تکایە هۆکارێک بە لانیکەم ٣ پیت بنووسە بۆ قبووڵکردنی مەترسی یان ئەنجامی هەڵە.",
      applyPrefix: "جێبەجێکردن لەسەر",
      applySuffix: "دۆزراوە",
      applying: "جێبەجێ دەکرێت...",
      riskAcceptedUntilPrefix: "قبووڵکردنی مەترسی هەتا",
      expiringSoonBadge: "بەم زووانە بەسەر دەچێت",
      suppressionReasonLabel: "هۆکاری پەسەندکردن",
    },
    findingsCollab: {
      allAssignees: "هەموو بەرپرسەکان",
      assignedToMe: "تەرخانکراو بۆ من",
      unassigned: "بێ بەرپرس",
      assigneeFilterLabel: "فلتەر بەپێی بەرپرس",
      assigneeSectionTitle: "بەرپرسی چارەسەرکردن (ئەندام+)",
      assigneeLabel: "بەرپرسی چارەسەر",
      assigneeSaving: "پاشەکەوت دەکرێت...",
      assigneeSaved: "پاشەکەوتکرا",
      assignedBadgePrefix: "بەرپرس",
      notesTitle: "تێبینییەکانی چارەسەرکردن و گفتوگۆ",
      notesEmpty:
        "هێشتا هیچ تێبینییەک نەنووسراوە. پێشکەوتنی چاککردن یان لینکی PR لێرە هاوبەش بکە.",
      notePlaceholder:
        "تێبینییەکی چارەسەرکردن یان وردەکاری پشتڕاستکردنەوە بنووسە...",
      secretScrubHint:
        "نهێنی و کلیلەکان پێش پاشەکەوتکردن بە خۆکارانە دەسڕێنەوە (INV-06).",
      postComment: "ناردنی تێبینی",
      postingComment: "دەنێردرێت...",
      deleteComment: "سڕینەوە",
      youSuffix: "(تۆ)",
      copyBountyMarkdown: "کۆپیکردنی ڕاپۆرتی Markdown",
      copyingBountyMarkdown: "ئامادە دەکرێت...",
      copiedBountyMarkdown: "کۆپیکرا!",
    },
    team: {
      title: "ئەندامانی تیم و دەسەڵاتەکان (RBAC)",
      subtitle:
        "بەڕێوەبردنی کورسییەکانی تیم، دابەشکردنی دەسەڵات بە کەمترین ماف و چاودێریکردنی سنووری پلان.",
      seatsLabel: "کورسییەکان",
      planLabel: "پلان",
      refresh: "نوێکردنەوە",
      addTitle: "زیادکردنی ئەندامی نوێ",
      userIdLabel: "ناسنامەی بەکارهێنەر (UUID)",
      userIdPlaceholder: "نموونە: 550e8400-e29b-41d4-a716-446655440000",
      roleLabel: "دەسەڵات",
      addButton: "زیادکردنی ئەندام",
      addingButton: "زیاد دەکرێت...",
      seatLimitReached:
        "سنووری کورسییەکانی پلانەکەت پڕبووە. پلانەکەت بەرز بکەرەوە یان ئەندامێک لاببە بۆ زیادکردنی ئەندامی نوێ.",
      emptyTitle: "هیچ ئەندامێکی تیم نەدۆزرایەوە.",
      colUserId: "ناسنامەی بەکارهێنەر",
      colRole: "دەسەڵات",
      colJoined: "بەرواری بەشداربوون",
      colActions: "کردارەکان",
      removeButton: "لابردن",
      confirmRemoveButton: "دڵنیاکردنەوەی لابردن",
      cancelButton: "پاشگەزبوونەوە",
      loadError: "هێنانی ئەندامانی تیم سەرکەوتوو نەبوو.",
      addError: "زیادکردنی ئەندام سەرکەوتوو نەبوو.",
      updateError: "گۆڕینی دەسەڵاتی ئەندام سەرکەوتوو نەبوو.",
      removeError: "لابردنی ئەندام سەرکەوتوو نەبوو.",
      roles: {
        owner: "خاوەن",
        admin: "بەڕێوەبەر",
        member: "ئەندام",
        viewer: "بینەر",
      },
    },
    domains: {
      title: "تۆمارکردنی دۆمەینی مەبەست",
      subtitle:
        "پێش پشکنینی چالاک خاوەندارێتی دۆمەین بە DNS TXT یان HTTP /.well-known پشتڕاست بکەرەوە (INV-01).",
      refresh: "نوێکردنەوە",
      hostnamePlaceholder: "app.yourdomain.com",
      methodLabel: "شێوازی پشتڕاستکردنەوە",
      methodDnsTxt: "تۆماری DNS TXT",
      methodWellKnown: "پەڕگەی HTTP /.well-known",
      cadenceManual: "تەنها دەستی",
      cadenceWeekly: "هەفتانە",
      cadenceDaily: "ڕۆژانە",
      addDomain: "زیادکردنی دۆمەین",
      emptyTitle: "هێشتا هیچ دۆمەینێک لەم ڕێکخراوەدا تۆمار نەکراوە.",
      emptySubtitle:
        "لە سەرەوە دۆمەینێک تۆمار بکە بۆ دروستکردنی تۆکنی پشتڕاستکردنەوەی خاوەندارێتی.",
      verifyDns: "پشتڕاستکردنەوەی DNS",
      verifyWellKnown: "پشتڕاستکردنەوەی /.well-known",
      reVerify: "دووبارە پشتڕاستکردنەوە",
      runScan: "دەستپێکردنی پشکنین",
      runScanUnverifiedTip: "سەرەتا خاوەندارێتی دۆمەین پشتڕاست بکەرەوە (INV-01)",
      dnsInstructionLabel: "تۆماری DNS TXT",
      wellKnownInstructionLabel: "ئەم تۆکنە وەک دەقی سادە لەم ناونیشانەدا دابنێ",
      wellKnownUrlLabel: "ناونیشانی پەڕگەی پشتڕاستکردنەوە",
      copyToken: "کۆپیکردنی تۆکن",
      copied: "کۆپیکرا",
      expiresLabel: "بەسەردەچێت لە",
      expiresInPrefix: "بەسەردەچێت لە ماوەی",
      daysSuffix: " ڕۆژ",
      verificationExpired: "پشتڕاستکردنەوە بەسەرچووە",
      notVerified: "هێشتا پشتڕاست نەکراوەتەوە",
      nextScanLabel: "پشکنینی داهاتوو",
      scheduleLabel: "خشتە و کاتی پشکنین",
      utcHourLabel: "کاتژمێری UTC",
      saveSchedule: "پاشەکەوتکردن",
      savingSchedule: "پاشەکەوت دەکرێت...",
      scheduleSaved: "پاشەکەوتکرا",
      scoreLabel: "نمرە",
    },
  },
};
