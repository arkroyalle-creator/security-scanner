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
    tabDomains: string;
    tabScans: string;
    tabFindings: string;
    tabNotifications: string;
    connectTitle: string;
    connectPrompt: string;
    reportLanguageLabel: string;
    reportLanguageSaving: string;
    reportLanguageSaved: string;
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
        "Manage verified domains, orchestrate scans, triage AI-enriched findings, download executive PDFs, and configure encrypted alerts.",
      tabDomains: "Domains",
      tabScans: "Scans & PDFs",
      tabFindings: "Findings & AI Triage",
      tabNotifications: "Notifications",
      connectTitle: "Workspace Connection",
      connectPrompt:
        "Enter your Organization UUID and either a Supabase Bearer JWT or Local Dev X-User-ID above to load tenant data.",
      reportLanguageLabel: "PDF Report Language",
      reportLanguageSaving: "Saving...",
      reportLanguageSaved: "Saved",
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
        "دۆمەینە پشتڕاستکراوەکان بەڕێوە ببە، پشکنینەکان کارپێبکە، کێشەکان بە AI شیبکەرەوە و ڕاپۆرتی PDF دابەزێنە.",
      tabDomains: "دۆمەینەکان",
      tabScans: "پشکنین و PDF",
      tabFindings: "دۆزراوەکان و AI",
      tabNotifications: "ئاگادارکردنەوەکان",
      connectTitle: "پەیوەندی بە وۆرکسپەیس",
      connectPrompt:
        "تکایە ناسنامەی ڕێکخراو (Organization UUID) و تۆکنی JWT یان X-User-IDـی گەشەپێدان بنووسە بۆ هێنانی داتاکان.",
      reportLanguageLabel: "زمانی ڕاپۆرتی PDF",
      reportLanguageSaving: "پاشەکەوت دەکرێت...",
      reportLanguageSaved: "پاشەکەوتکرا",
    },
  },
};
