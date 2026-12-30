"""Deterministic offline remediation fallback templates for every scanner check (INV-05)."""

from dataclasses import dataclass

from scanner_worker.ai.base import AITriageInput, AITriageResult, ReportLanguage

_FALLBACK_MODEL_NAME = "deterministic-template-v1"


@dataclass(frozen=True)
class _FallbackTemplate:
    executive_summary: str
    business_risk: str
    false_positive_prob: float
    false_positive_reason: str
    remediation_steps: tuple[str, ...]
    code_fix_snippet: str | None


@dataclass(frozen=True)
class _LocalizedCopy:
    executive_summary: str
    business_risk: str
    false_positive_reason: str
    remediation_steps: tuple[str, ...]


_TEMPLATES: dict[tuple[str, str], _FallbackTemplate] = {
    ("passive_http_hygiene", "missing_hsts"): _FallbackTemplate(
        executive_summary=(
            "The HTTPS service does not emit a Strict-Transport-Security (HSTS) header, "
            "leaving first-request and downgraded HTTP connections unprotected."
        ),
        business_risk=(
            "Attackers on untrusted networks can perform SSL-stripping or man-in-the-middle "
            "downgrade attacks to intercept user credentials and session tokens."
        ),
        false_positive_prob=0.05,
        false_positive_reason=(
            "Direct observation of HTTPS response headers confirmed HSTS absence."
        ),
        remediation_steps=(
            "Enable Strict-Transport-Security with max-age of at least 31536000 seconds.",
            "Validate HTTPS availability across subdomains before adding includeSubDomains.",
            "Verify the HSTS header is sent on every HTTPS response at your reverse proxy or CDN.",
        ),
        code_fix_snippet=(
            "# Nginx / Caddy\n"
            'add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;'
        ),
    ),
    ("passive_http_hygiene", "missing_csp"): _FallbackTemplate(
        executive_summary=(
            "The web application does not send a Content-Security-Policy (CSP) header to "
            "restrict script execution and external resource loading."
        ),
        business_risk=(
            "Without CSP defense-in-depth, any cross-site scripting (XSS) or third-party script "
            "compromise can execute arbitrary JavaScript and exfiltrate customer data."
        ),
        false_positive_prob=0.05,
        false_positive_reason="HTTP response headers directly confirmed missing CSP directive.",
        remediation_steps=(
            "Deploy a Content-Security-Policy-Report-Only policy first to audit script origins.",
            "Enforce a strict Content-Security-Policy avoiding unsafe-inline and unsafe-eval.",
            "Include frame-ancestors 'none' or 'self' and restrict object-src to 'none'.",
        ),
        code_fix_snippet=(
            "# Nginx\n"
            "add_header Content-Security-Policy "
            "\"default-src 'self'; object-src 'none'; frame-ancestors 'none'\" always;"
        ),
    ),
    ("passive_http_hygiene", "missing_x_content_type_options"): _FallbackTemplate(
        executive_summary=(
            "The HTTP response omits the X-Content-Type-Options: nosniff header, allowing "
            "browsers to MIME-sniff served content types."
        ),
        business_risk=(
            "User-uploaded or static files served with ambiguous MIME types can be interpreted "
            "as executable scripts, enabling cross-site scripting attacks."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Header value 'nosniff' was absent from the observed response.",
        remediation_steps=(
            "Configure your web server or reverse proxy to emit X-Content-Type-Options: nosniff.",
            "Ensure all static and API endpoints return explicit, accurate Content-Type headers.",
        ),
        code_fix_snippet='add_header X-Content-Type-Options "nosniff" always;',
    ),
    ("passive_http_hygiene", "missing_clickjacking_protection"): _FallbackTemplate(
        executive_summary=(
            "Neither X-Frame-Options nor a CSP frame-ancestors directive is set, allowing "
            "external origins to embed pages inside hidden iframes."
        ),
        business_risk=(
            "Attackers can overlay deceptive UI elements over embedded authenticated pages to "
            "trick users into unintended clicks or account changes (clickjacking)."
        ),
        false_positive_prob=0.08,
        false_positive_reason="Both X-Frame-Options and CSP frame-ancestors were absent.",
        remediation_steps=(
            "Add Content-Security-Policy: frame-ancestors 'none' (or explicit trusted origins).",
            "Add X-Frame-Options: DENY (or SAMEORIGIN) for legacy browser coverage.",
        ),
        code_fix_snippet=(
            'add_header X-Frame-Options "DENY" always;\n'
            "add_header Content-Security-Policy \"frame-ancestors 'none'\" always;"
        ),
    ),
    ("passive_http_hygiene", "permissive_cors_credentials"): _FallbackTemplate(
        executive_summary=(
            "The endpoint sends Access-Control-Allow-Origin: * alongside "
            "Access-Control-Allow-Credentials: true, indicating an unsafe CORS policy."
        ),
        business_risk=(
            "Misconfigured credentialed CORS policies can expose authenticated API responses "
            "and sensitive customer data to malicious third-party websites."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Both wildcard ACAO and credentialed ACAC headers were observed.",
        remediation_steps=(
            "Replace wildcard '*' with an explicit allowlist of trusted application origins.",
            "Set Access-Control-Allow-Credentials: true only when cookie auth is required.",
            "Include Vary: Origin whenever Access-Control-Allow-Origin is dynamically echoed.",
        ),
        code_fix_snippet=(
            "app.add_middleware(\n"
            "    CORSMiddleware,\n"
            '    allow_origins=["https://app.yourdomain.com"],\n'
            "    allow_credentials=True,\n"
            ")"
        ),
    ),
    ("passive_http_hygiene", "wildcard_cors_root"): _FallbackTemplate(
        executive_summary=(
            "The root endpoint returns Access-Control-Allow-Origin: *, allowing any external "
            "web origin to read unauthenticated response bodies."
        ),
        business_risk=(
            "While acceptable for strictly public assets, broad wildcard CORS can inadvertently "
            "expose internal metadata or sensitive responses if applied globally."
        ),
        false_positive_prob=0.35,
        false_positive_reason="Public static sites or CDNs may intentionally allow wildcard CORS.",
        remediation_steps=(
            "Verify whether public cross-origin read access is intentionally required on '/'.",
            "Restrict Access-Control-Allow-Origin to explicit trusted origins on private routes.",
        ),
        code_fix_snippet="# Restrict CORS only to trusted origins where needed.",
    ),
    ("passive_http_hygiene", "insecure_cookie_flags"): _FallbackTemplate(
        executive_summary=(
            "One or more cookies issued via Set-Cookie are missing the Secure and/or HttpOnly "
            "security attributes."
        ),
        business_risk=(
            "Cookies without HttpOnly can be stolen via XSS, and cookies without Secure can be "
            "exposed over unencrypted HTTP connections, enabling session hijacking."
        ),
        false_positive_prob=0.10,
        false_positive_reason=(
            "Non-sensitive UI preference cookies may intentionally omit HttpOnly."
        ),
        remediation_steps=(
            "Add Secure, HttpOnly, and SameSite=Lax (or Strict) to all session/auth cookies.",
            "Ensure authentication flows never rely on reading cookies via document.cookie.",
            "Rotate active session identifiers after deploying hardened cookie attributes.",
        ),
        code_fix_snippet=(
            "response.set_cookie(\n"
            '    key="session_id", value=token, httponly=True, secure=True, samesite="lax"\n'
            ")"
        ),
    ),
    ("passive_http_hygiene", "server_version_disclosure"): _FallbackTemplate(
        executive_summary=(
            "HTTP response headers disclose exact web server or framework version details "
            "through Server or X-Powered-By banners."
        ),
        business_risk=(
            "Exposed software version numbers accelerate automated reconnaissance, allowing "
            "attackers to quickly match known CVEs against your exact technology stack."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Version banners were directly observed in HTTP response headers.",
        remediation_steps=(
            "Disable server version tokens in your reverse proxy or web server configuration.",
            "Remove X-Powered-By headers at the application framework or edge proxy layer.",
        ),
        code_fix_snippet=(
            "# Nginx\n"
            "server_tokens off;\n"
            "proxy_hide_header X-Powered-By;"
        ),
    ),
    ("passive_http_hygiene", "missing_security_txt"): _FallbackTemplate(
        executive_summary=(
            "No RFC 9116 vulnerability disclosure policy was found at /.well-known/security.txt."
        ),
        business_risk=(
            "Security researchers discovering vulnerabilities lack an authoritative reporting "
            "channel, increasing response delays and risk of uncoordinated public disclosure."
        ),
        false_positive_prob=0.05,
        false_positive_reason="GET /.well-known/security.txt did not return HTTP 200.",
        remediation_steps=(
            "Publish /.well-known/security.txt with Contact, Expires, and Canonical fields.",
            "Schedule calendar reminders to refresh the Expires timestamp before expiry.",
        ),
        code_fix_snippet=(
            "Contact: mailto:security@yourdomain.com\n"
            "Expires: 2027-12-31T23:59:59.000Z\n"
            "Preferred-Languages: en"
        ),
    ),
    ("dns_hygiene", "missing_spf"): _FallbackTemplate(
        executive_summary=(
            "The domain publishes MX mail records without a corresponding SPF TXT record "
            "authorizing legitimate outbound mail servers."
        ),
        business_risk=(
            "Without SPF validation, attackers can more easily spoof emails from your domain "
            "for phishing campaigns targeting customers, partners, and employees."
        ),
        false_positive_prob=0.05,
        false_positive_reason="MX records exist while no v=spf1 TXT record was returned.",
        remediation_steps=(
            "Inventory all legitimate outbound email senders (workspace mail, transactional ESPs).",
            "Publish a single v=spf1 TXT record ending with '-all' or '~all'.",
            "Keep DNS lookup count within the RFC 7208 limit of 10 lookups.",
        ),
        code_fix_snippet='@ IN TXT "v=spf1 include:_spf.yourmailprovider.com -all"',
    ),
    ("dns_hygiene", "permissive_spf_all"): _FallbackTemplate(
        executive_summary=(
            "The domain's SPF TXT record uses '+all', explicitly authorizing any IP address on "
            "the internet to send email on behalf of your domain."
        ),
        business_risk=(
            "Using '+all' completely neutralizes SPF spoofing protections, enabling high-trust "
            "phishing and brand impersonation attacks against recipients."
        ),
        false_positive_prob=0.02,
        false_positive_reason="Explicit '+all' mechanism was observed in the live SPF TXT record.",
        remediation_steps=(
            "Replace '+all' with '-all' (hard fail) or '~all' (soft fail during rollout).",
            "Explicitly list all authorized outbound mail IP ranges or include directives.",
        ),
        code_fix_snippet='@ IN TXT "v=spf1 include:_spf.yourmailprovider.com -all"',
    ),
    ("dns_hygiene", "missing_dmarc"): _FallbackTemplate(
        executive_summary=(
            "No DMARC TXT policy record was found at _dmarc for this domain."
        ),
        business_risk=(
            "Without DMARC alignment and enforcement, receiving mail servers lack instructions "
            "to quarantine or reject spoofed emails impersonating your domain."
        ),
        false_positive_prob=0.05,
        false_positive_reason="DNS lookup for _dmarc TXT returned no v=DMARC1 record.",
        remediation_steps=(
            "Publish a DMARC record starting with p=none and rua reporting to monitor traffic.",
            "Verify DKIM and SPF alignment for every authorized sender.",
            "Escalate the DMARC policy to p=quarantine and finally p=reject.",
        ),
        code_fix_snippet=(
            '_dmarc IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com; pct=100"'
        ),
    ),
    ("dns_hygiene", "weak_dmarc_policy"): _FallbackTemplate(
        executive_summary=(
            "A DMARC record is published, but its enforcement policy is set to monitoring-only "
            "(p=none), so spoofed messages are still delivered."
        ),
        business_risk=(
            "Monitoring-only DMARC provides visibility without blocking domain impersonation "
            "or phishing emails sent to customers and employees."
        ),
        false_positive_prob=0.10,
        false_positive_reason="Organizations sometimes keep p=none temporarily during onboarding.",
        remediation_steps=(
            "Review DMARC aggregate (rua) reports to verify all legitimate senders pass alignment.",
            "Upgrade policy from p=none to p=quarantine and subsequently p=reject.",
        ),
        code_fix_snippet=(
            '_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com; pct=100"'
        ),
    ),
    ("dns_hygiene", "missing_caa"): _FallbackTemplate(
        executive_summary=(
            "No DNS Certification Authority Authorization (CAA) record is configured to "
            "restrict which Certificate Authorities may issue TLS certificates."
        ),
        business_risk=(
            "Any publicly trusted Certificate Authority could be abused or misconfigured to "
            "issue unauthorized certificates for your domain without CAA constraints."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Live DNS CAA query returned no authorization records.",
        remediation_steps=(
            "Identify the Certificate Authorities used by your CDN, hosting, and load balancers.",
            "Publish DNS CAA 'issue' (and optional 'issuewild' / 'iodef') records at the apex.",
        ),
        code_fix_snippet='@ IN CAA 0 issue "letsencrypt.org"',
    ),
    ("api_security", "exposed_openapi_spec"): _FallbackTemplate(
        executive_summary=(
            "A machine-readable OpenAPI or Swagger specification is publicly accessible without "
            "authentication, exposing full API routes, parameters, and data schemas."
        ),
        business_risk=(
            "Published internal API blueprints accelerate attacker reconnaissance by revealing "
            "hidden endpoints, undocumented fields, and administrative routes."
        ),
        false_positive_prob=0.20,
        false_positive_reason=(
            "Developer-facing public APIs may intentionally publish OpenAPI schemas."
        ),
        remediation_steps=(
            "Disable /openapi.json, /swagger.json, and /docs in production unless public.",
            "Place internal API specifications behind VPN, SSO, or authenticated admin routes.",
            "Audit documented endpoints for consistent authentication and authorization.",
        ),
        code_fix_snippet=(
            "# FastAPI production hardening\n"
            'app = FastAPI(openapi_url=None if env == "production" else "/openapi.json")'
        ),
    ),
    ("api_security", "exposed_git_head"): _FallbackTemplate(
        executive_summary=(
            "The web server publicly serves /.git/HEAD containing a valid Git branch reference, "
            "indicating that the internal .git repository directory is exposed over HTTP."
        ),
        business_risk=(
            "Exposed .git metadata allows attackers to reconstruct proprietary source code, "
            "commit history, and hardcoded secrets or credentials."
        ),
        false_positive_prob=0.02,
        false_positive_reason="Response started verbatim with Git ref header 'ref: refs/heads/'.",
        remediation_steps=(
            "Immediately block HTTP access to /.git and all hidden dotfiles at Nginx/CDN.",
            "Remove the .git directory from production web roots and deployment artifacts.",
            "Rotate any credentials, API keys, or signing secrets committed in repository history.",
        ),
        code_fix_snippet=(
            "# Nginx\n"
            "location ~ /\\.git {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
    ),
    ("api_security", "exposed_env_file"): _FallbackTemplate(
        executive_summary=(
            "A plaintext environment configuration file (/.env) containing application variables "
            "is publicly readable over HTTP."
        ),
        business_risk=(
            "Exposed .env files routinely leak database credentials, third-party API keys, and "
            "JWT signing secrets, leading directly to full account or infrastructure takeover."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Plaintext KEY=VALUE environment assignments were directly served with HTTP 200."
        ),
        remediation_steps=(
            "Immediately remove .env from the web root and deny all dotfile requests at the proxy.",
            "Rotate every database password, cloud key, webhook secret, and signing key listed.",
            "Inject production secrets via environment variables or a dedicated secret manager.",
        ),
        code_fix_snippet=(
            "# Nginx\n"
            "location ~ /\\.env {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
    ),
    ("api_security", "cors_reflected_origin_credentials"): _FallbackTemplate(
        executive_summary=(
            "The endpoint dynamically echoes an untrusted Origin header in "
            "Access-Control-Allow-Origin while sending Access-Control-Allow-Credentials: true."
        ),
        business_risk=(
            "Any malicious website visited by an authenticated user can send credentialed "
            "cross-origin requests and read private API responses or perform unauthorized actions."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Arbitrary origin 'https://untrusted-origin.invalid' was reflected with credentials."
        ),
        remediation_steps=(
            "Validate incoming Origin headers strictly against an exact static allowlist.",
            "Never reflect arbitrary Origin values when Access-Control-Allow-Credentials is true.",
            "Return Vary: Origin on all endpoints emitting dynamic Access-Control-Allow-Origin.",
        ),
        code_fix_snippet=(
            'ALLOWED_ORIGINS = {"https://app.yourdomain.com"}\n'
            "if origin in ALLOWED_ORIGINS:\n"
            '    headers["Access-Control-Allow-Origin"] = origin\n'
            '    headers["Vary"] = "Origin"'
        ),
    ),
}

_LOCALIZED_SEVERITY: dict[ReportLanguage, dict[str, str]] = {
    "en": {
        "critical": "critical",
        "high": "high",
        "medium": "medium",
        "low": "low",
        "info": "informational",
    },
    "ckb": {
        "critical": "مەترسی زۆر بەرز (Critical)",
        "high": "مەترسی بەرز (High)",
        "medium": "مەترسی مامناوەند (Medium)",
        "low": "مەترسی نزم (Low)",
        "info": "زانیاری (Info)",
    },
    "ar": {
        "critical": "حرج (Critical)",
        "high": "مرتفع (High)",
        "medium": "متوسط (Medium)",
        "low": "منخفض (Low)",
        "info": "معلوماتي (Info)",
    },
}

_LOCALIZED_CHECK_TITLES: dict[tuple[str, str], dict[str, str]] = {
    ("passive_http_hygiene", "missing_hsts"): {
        "ckb": "نەبوونی هێدەری Strict-Transport-Security (HSTS)",
        "ar": "غياب ترويسة Strict-Transport-Security (HSTS)",
    },
    ("passive_http_hygiene", "missing_csp"): {
        "ckb": "نەبوونی هێدەری Content-Security-Policy (CSP)",
        "ar": "غياب ترويسة Content-Security-Policy (CSP)",
    },
    ("passive_http_hygiene", "missing_x_content_type_options"): {
        "ckb": "نەبوونی هێدەری X-Content-Type-Options: nosniff",
        "ar": "غياب ترويسة X-Content-Type-Options: nosniff",
    },
    ("passive_http_hygiene", "missing_clickjacking_protection"): {
        "ckb": "نەبوونی پارێزگاری دژی Clickjacking (X-Frame-Options / frame-ancestors)",
        "ar": "غياب الحماية ضد Clickjacking (X-Frame-Options / frame-ancestors)",
    },
    ("passive_http_hygiene", "permissive_cors_credentials"): {
        "ckb": "ڕێکخستنی مەترسیداری CORS لەگەڵ Access-Control-Allow-Credentials",
        "ar": "إعداد CORS متساهل مع Access-Control-Allow-Credentials",
    },
    ("passive_http_hygiene", "wildcard_cors_root"): {
        "ckb": "کردنەوەی گشتی Access-Control-Allow-Origin: *",
        "ar": "تفعيل الترويسة المفتوحة Access-Control-Allow-Origin: *",
    },
    ("passive_http_hygiene", "insecure_cookie_flags"): {
        "ckb": "نەبوونی نیشانەکانی Secure و HttpOnly لە Set-Cookie",
        "ar": "غياب سمات Secure و HttpOnly في Set-Cookie",
    },
    ("passive_http_hygiene", "server_version_disclosure"): {
        "ckb": "ئاشکراکردنی وەشانی سێرڤەر لە هێدەری Server یان X-Powered-By",
        "ar": "كشف إصدار الخادم في ترويسات Server أو X-Powered-By",
    },
    ("passive_http_hygiene", "missing_security_txt"): {
        "ckb": "نەبوونی پەڕگەی /.well-known/security.txt",
        "ar": "غياب ملف /.well-known/security.txt",
    },
    ("dns_hygiene", "missing_spf"): {
        "ckb": "نەبوونی تۆماری SPF لە DNS بۆ پاراستنی ئیمەیڵ",
        "ar": "غياب سجل SPF في DNS لحماية البريد الإلكتروني",
    },
    ("dns_hygiene", "permissive_spf_all"): {
        "ckb": "بەکارهێنانی '+all' لە تۆماری SPF",
        "ar": "استخدام السياسة المتساهلة '+all' في سجل SPF",
    },
    ("dns_hygiene", "missing_dmarc"): {
        "ckb": "نەبوونی سیاسەتی DMARC لە تۆماری _dmarc",
        "ar": "غياب سياسة DMARC في سجل _dmarc",
    },
    ("dns_hygiene", "weak_dmarc_policy"): {
        "ckb": "لاوازی سیاسەتی DMARC (p=none)",
        "ar": "ضعف سياسة تطبيق DMARC (p=none)",
    },
    ("dns_hygiene", "missing_caa"): {
        "ckb": "نەبوونی تۆماری DNS CAA بۆ سنووردارکردنی بڕوانامەی TLS",
        "ar": "غياب سجل DNS CAA لتقييد جهات إصدار شهادات TLS",
    },
    ("api_security", "exposed_openapi_spec"): {
        "ckb": "بەردەستبوونی گشتی پەڕگەی OpenAPI / Swagger",
        "ar": "انكشاف مواصفة OpenAPI / Swagger للعامة دون مصادقة",
    },
    ("api_security", "exposed_git_head"): {
        "ckb": "ئاشکرابوونی پەڕگەی /.git/HEAD بە شێوەی گشتی",
        "ar": "انكشاف بيانات مستودع Git عبر /.git/HEAD للعامة",
    },
    ("api_security", "exposed_env_file"): {
        "ckb": "ئاشکرابوونی پەڕگەی ڕێکخستنی /.env بە شێوەی گشتی",
        "ar": "انكشاف ملف البيئة الحساس /.env للعامة عبر HTTP",
    },
    ("api_security", "cors_reflected_origin_credentials"): {
        "ckb": "دووبارەکردنەوەی Originـی متمانەپێنەکراو لە CORS لەگەڵ Credentials",
        "ar": "عكس ترويسة Origin غير موثوقة في CORS مع تفعيل Credentials",
    },
}


def _build_localized_copy(
    inp: AITriageInput,
    template: _FallbackTemplate | None,
) -> _LocalizedCopy:
    lang = inp.report_language
    sev_label = _LOCALIZED_SEVERITY[lang].get(inp.severity, inp.severity)
    localized_title = _LOCALIZED_CHECK_TITLES.get((inp.plugin_id, inp.check_id), {}).get(
        lang,
        inp.title,
    )
    cwe_suffix = f" ({inp.cwe_id})" if inp.cwe_id else ""

    if lang == "ckb":
        summary = (
            f"پشکنەری ئاسایشی {inp.plugin_id} ئەم کێشەیەی دۆزییەوە: {localized_title}{cwe_suffix} "
            f"لە ناونیشانی {inp.location} بە پلەی {sev_label}."
        )[:600]
        risk = (
            f"چارەسەرنەکردنی ئەم کێشەیە لەسەر {inp.asset_value} ڕووبەری هێرش فراوانتر دەکات "
            "و دەکرێت ببێتە هۆی دزەپێکردنی زانیاری یان دەستگەیشتنی بێ مۆڵەت بۆ خزمەتگوزارییەکان."
        )[:500]
        fp_reason = (
            "دەرئەنجامەکە بە شێوەی ڕاستەوخۆ لە وەڵامی سێرڤەر یان تۆمارەکانی DNS پشتڕاست کراوەتەوە."
        )
        if template is not None:
            steps = (
                f"ڕێکخستنی پەیوەندیدار بۆ {localized_title} لەسەر سێرڤەر یان CDN نوێ بکەرەوە.",
                f"نموونەی کۆدی چارەسەر (Code Fix) لەسەر {inp.asset_value} جێبەجێ بکە "
                "و دڵنیا ببەوە لە تێکنەچوونی خزمەتگوزارییەکان.",
                "دوای جێبەجێکردن، پشکنینی دووبارە لە SecScan ئەنجام بدە بۆ دڵنیابوون لە چاکبوون.",
            )
        else:
            steps = (
                f"بەڵگە تۆمارکراوەکانی ناونیشانی {inp.location} بپشکنە و کێشەکە پشتڕاست بکەرەوە.",
                f"ڕێنمایی توندوتۆڵکردنی ئاسایش بۆ {localized_title}{cwe_suffix} جێبەجێ بکە.",
                "پشکنینێکی نوێ لە SecScan کارپێبکە بۆ دڵنیابوون لە نەمانی کێشەکە.",
            )
        return _LocalizedCopy(
            executive_summary=summary,
            business_risk=risk,
            false_positive_reason=fp_reason,
            remediation_steps=steps,
        )

    # Arabic (ar)
    summary = (
        f"رصد فاحص الأمان {inp.plugin_id} المشكلة التالية: {localized_title}{cwe_suffix} "
        f"على المسار {inp.location} بمستوى خطورة {sev_label}."
    )[:600]
    risk = (
        f"يؤدي عدم معالجة هذه الثغرة على الأصل {inp.asset_value} إلى توسيع سطح الهجوم "
        "وزيادة احتمالية تسريب البيانات أو الوصول غير المصرح به إلى الأنظمة."
    )[:500]
    fp_reason = (
        "تم التحقق من الملاحظة مباشرة عبر استجابة الخادم أو سجلات DNS المسجلة أثناء الفحص."
    )
    if template is not None:
        steps = (
            f"قم بتحديث إعدادات الخادم أو الوكيل العكسي لمعالجة {localized_title}.",
            f"طبّق مقتطف الإصلاح التقني على {inp.asset_value} وتحقق من توافقه مع التطبيق.",
            "أعد تشغيل فحص SecScan للتأكد من انتقال الحالة إلى تم الإصلاح.",
        )
    else:
        steps = (
            f"راجع الأدلة المسجلة للمسار {inp.location} للتحقق من سياق الإعداد الحالي.",
            f"طبّق إرشادات التحصين الأمني لمعالجة {localized_title}{cwe_suffix}.",
            "أعد تشغيل فحص التحقق عبر SecScan للتأكد من زوال الثغرة.",
        )
    return _LocalizedCopy(
        executive_summary=summary,
        business_risk=risk,
        false_positive_reason=fp_reason,
        remediation_steps=steps,
    )


def build_deterministic_fallback(inp: AITriageInput) -> AITriageResult:
    """Return a deterministic, schema-valid remediation result with zero external LLM calls."""
    template = _TEMPLATES.get((inp.plugin_id, inp.check_id))

    if inp.report_language in {"ckb", "ar"}:
        localized = _build_localized_copy(inp, template)
        return AITriageResult(
            executive_summary=localized.executive_summary,
            business_risk=localized.business_risk,
            false_positive_prob=template.false_positive_prob if template is not None else 0.15,
            false_positive_reason=localized.false_positive_reason,
            remediation_steps=list(localized.remediation_steps),
            code_fix_snippet=template.code_fix_snippet if template is not None else None,
            triage_source="deterministic_fallback",
            model_name=_FALLBACK_MODEL_NAME,
        )

    if template is not None:
        return AITriageResult(
            executive_summary=template.executive_summary,
            business_risk=template.business_risk,
            false_positive_prob=template.false_positive_prob,
            false_positive_reason=template.false_positive_reason,
            remediation_steps=list(template.remediation_steps),
            code_fix_snippet=template.code_fix_snippet,
            triage_source="deterministic_fallback",
            model_name=_FALLBACK_MODEL_NAME,
        )

    cwe_note = f" ({inp.cwe_id})" if inp.cwe_id else ""
    return AITriageResult(
        executive_summary=(
            f"Scanner plugin '{inp.plugin_id}' detected '{inp.title}'{cwe_note} at "
            f"{inp.location} with severity '{inp.severity}'."
        )[:600],
        business_risk=(
            f"Unremediated {inp.severity}-severity exposures on {inp.asset_value} increase "
            "external attack surface and potential unauthorized access risk."
        )[:500],
        false_positive_prob=0.15,
        false_positive_reason=(
            "Deterministic template applied; review captured scanner evidence to confirm context."
        ),
        remediation_steps=[
            f"Inspect the affected endpoint ({inp.location}) and validate the observed behavior.",
            f"Apply vendor hardening guidance addressing '{inp.title}'{cwe_note}.",
            "Re-run a SecScan verification scan to confirm the issue transitions to fixed.",
        ],
        code_fix_snippet=None,
        triage_source="deterministic_fallback",
        model_name=_FALLBACK_MODEL_NAME,
    )
