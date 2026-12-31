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
    ("email_security", "email_spf_multiple_records"): _FallbackTemplate(
        executive_summary=(
            "Multiple v=spf1 TXT records are published at the domain apex, causing an RFC 7208 "
            "PermError that breaks SPF validation at receiving mail servers."
        ),
        business_risk=(
            "SPF PermError causes legitimate emails to fail authentication or be rejected while "
            "undermining anti-spoofing protections against phishing."
        ),
        false_positive_prob=0.02,
        false_positive_reason="Multiple TXT records beginning with v=spf1 were directly observed.",
        remediation_steps=(
            "Combine all authorized include: and ip4:/ip6: mechanisms into a single v=spf1 record.",
            "Delete duplicate v=spf1 TXT records at your DNS provider.",
            "Keep the consolidated SPF record within 10 DNS lookups and end with '-all'.",
        ),
        code_fix_snippet=(
            '@ IN TXT "v=spf1 include:_spf.google.com include:spf.mailprovider.com -all"'
        ),
    ),
    ("email_security", "email_spf_permissive_all"): _FallbackTemplate(
        executive_summary=(
            "The domain's SPF TXT record ends with '+all', explicitly authorizing any host on the "
            "internet to send email pretending to be from your domain."
        ),
        business_risk=(
            "Allowing '+all' completely disables SPF spoofing protection and enables credible "
            "phishing and business email compromise campaigns."
        ),
        false_positive_prob=0.02,
        false_positive_reason="Explicit '+all' qualifier was observed in the live SPF TXT record.",
        remediation_steps=(
            "Replace '+all' with '-all' (hard fail) or '~all' (soft fail during rollout).",
            "Enumerate all legitimate mail sending services via explicit include/ip mechanisms.",
        ),
        code_fix_snippet='@ IN TXT "v=spf1 include:_spf.yourmailprovider.com -all"',
    ),
    ("email_security", "email_spf_lookup_limit_exceeded"): _FallbackTemplate(
        executive_summary=(
            "The domain's SPF record references more than 10 DNS-querying mechanisms, violating "
            "the RFC 7208 §4.6.4 evaluation limit and triggering SPF PermError."
        ),
        business_risk=(
            "Mail providers reject or downgrade messages when SPF exceeds 10 lookups, hurting "
            "deliverability and weakening DMARC alignment enforcement."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Static count of include/a/mx/ptr/exists/redirect exceeded 10.",
        remediation_steps=(
            "Remove retired marketing or transactional email includes from your SPF record.",
            "Consolidate redundant a/mx/include directives or use managed SPF flattening.",
            "Verify total recursive lookups remain <= 10 using an SPF validator.",
        ),
        code_fix_snippet='@ IN TXT "v=spf1 include:_spf.primarymail.com ip4:203.0.113.10 -all"',
    ),
    ("email_security", "email_spf_weak_all"): _FallbackTemplate(
        executive_summary=(
            "The domain's SPF record uses the neutral '?all' qualifier or omits an explicit "
            "terminating 'all' or 'redirect=' policy."
        ),
        business_risk=(
            "Without '-all' or '~all', receiving mail servers treat unauthorized senders neutrally "
            "instead of rejecting or flagging spoofed emails."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Observed SPF record lacked '-all', '~all', and 'redirect='.",
        remediation_steps=(
            "Verify every legitimate outbound email sender is included in your SPF record.",
            "Append '~all' during monitoring and tighten to '-all' once DMARC reports are clean.",
        ),
        code_fix_snippet='@ IN TXT "v=spf1 include:_spf.yourmailprovider.com -all"',
    ),
    ("email_security", "email_spf_missing"): _FallbackTemplate(
        executive_summary=(
            "The mail-enabled domain publishes MX records without any v=spf1 TXT record "
            "authorizing legitimate outbound mail servers."
        ),
        business_risk=(
            "Missing SPF records make it easier for attackers to forge emails from your domain "
            "in phishing attacks targeting customers and staff."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Active MX records exist while no v=spf1 TXT record was published.",
        remediation_steps=(
            "List all legitimate outbound mail providers and transactional email services.",
            "Publish a single v=spf1 TXT record ending in '~all' or '-all'.",
        ),
        code_fix_snippet='@ IN TXT "v=spf1 include:_spf.yourmailprovider.com -all"',
    ),
    ("email_security", "email_dmarc_missing"): _FallbackTemplate(
        executive_summary=(
            "No v=DMARC1 policy TXT record was found at _dmarc for this mail-enabled domain."
        ),
        business_risk=(
            "Without DMARC, receiving mail servers lack policy directives to quarantine or reject "
            "spoofed emails failing SPF/DKIM alignment."
        ),
        false_positive_prob=0.05,
        false_positive_reason="MX records exist while _dmarc TXT returned no v=DMARC1 policy.",
        remediation_steps=(
            "Publish a _dmarc TXT record with p=none and rua= reporting to observe mail flows.",
            "Confirm SPF and DKIM alignment for all authorized mail senders.",
            "Escalate DMARC policy from p=none to p=quarantine and finally p=reject.",
        ),
        code_fix_snippet=(
            '_dmarc IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com; pct=100"'
        ),
    ),
    ("email_security", "email_dmarc_none_no_reporting"): _FallbackTemplate(
        executive_summary=(
            "The domain publishes DMARC with p=none and no rua= aggregate reporting address, "
            "providing neither spoofing enforcement nor telemetry visibility."
        ),
        business_risk=(
            "Spoofed messages are delivered unhindered while security teams remain blind to "
            "impersonation attempts or misconfigured senders."
        ),
        false_positive_prob=0.05,
        false_positive_reason="DMARC record specified p=none without any rua= URI.",
        remediation_steps=(
            "Add a valid rua=mailto: aggregate reporting address to monitor sender alignment.",
            "Review aggregate reports and upgrade DMARC policy to p=quarantine or p=reject.",
        ),
        code_fix_snippet=(
            '_dmarc IN TXT "v=DMARC1; p=quarantine; rua=mailto:dmarc@yourdomain.com; pct=100"'
        ),
    ),
    ("email_security", "email_dmarc_monitoring_only"): _FallbackTemplate(
        executive_summary=(
            "DMARC aggregate reporting (rua=) is configured, but enforcement remains at p=none "
            "(monitoring-only mode)."
        ),
        business_risk=(
            "While p=none provides visibility, unauthenticated spoofed emails impersonating your "
            "domain are still delivered to recipient inboxes."
        ),
        false_positive_prob=0.10,
        false_positive_reason="Organizations may intentionally run p=none during initial rollout.",
        remediation_steps=(
            "Review DMARC rua aggregate reports to verify all legitimate senders pass alignment.",
            "Transition policy from p=none to p=quarantine and ultimately p=reject.",
        ),
        code_fix_snippet=(
            '_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com; pct=100"'
        ),
    ),
    ("email_security", "email_dmarc_partial_pct"): _FallbackTemplate(
        executive_summary=(
            "An enforcing DMARC policy (quarantine/reject) is configured with pct < 100, so a "
            "fraction of unauthenticated spoofed messages bypass enforcement."
        ),
        business_risk=(
            "Partial DMARC enforcement allows a percentage of forged phishing emails to still "
            "reach recipient inboxes."
        ),
        false_positive_prob=0.10,
        false_positive_reason=(
            "Partial pct values are often used transiently during staged rollout."
        ),
        remediation_steps=(
            "Verify no legitimate senders fail SPF/DKIM alignment in DMARC aggregate reports.",
            "Raise pct=100 (or omit pct, which defaults to 100) for full policy enforcement.",
        ),
        code_fix_snippet=(
            '_dmarc IN TXT "v=DMARC1; p=reject; rua=mailto:dmarc@yourdomain.com; pct=100"'
        ),
    ),
    ("email_security", "email_dkim_no_common_selector"): _FallbackTemplate(
        executive_summary=(
            "No DKIM public key TXT record was detected under common provider selectors "
            "(default, google, selector1, selector2, k1, s1, resend)."
        ),
        business_risk=(
            "If DKIM signing is not enabled via a custom selector, forwarded emails fail SPF "
            "and lack cryptographic sender integrity for DMARC alignment."
        ),
        false_positive_prob=0.45,
        false_positive_reason=(
            "Domains using custom or dated DKIM selectors will not match the 7 common names."
        ),
        remediation_steps=(
            "Inspect an outbound message header to confirm whether a custom DKIM selector signs.",
            "Enable 2048-bit DKIM signing in your mail provider if not already active.",
        ),
        code_fix_snippet=(
            'selector1._domainkey IN TXT "v=DKIM1; k=rsa; p=<YOUR_2048BIT_PUBLIC_KEY>"'
        ),
    ),
    ("email_security", "email_mta_sts_missing"): _FallbackTemplate(
        executive_summary=(
            "No MTA-STS policy TXT record (v=STSv1) was found at _mta-sts for this mail domain."
        ),
        business_risk=(
            "Without MTA-STS, active network attackers can strip STARTTLS encryption on inbound "
            "SMTP connections and eavesdrop on sensitive emails in transit."
        ),
        false_positive_prob=0.08,
        false_positive_reason="DNS lookup for _mta-sts TXT returned no v=STSv1 record.",
        remediation_steps=(
            "Publish _mta-sts TXT with 'v=STSv1; id=<timestamp>' and host mta-sts policy file.",
            "Serve https://mta-sts.yourdomain.com/.well-known/mta-sts.txt with mode: enforce.",
        ),
        code_fix_snippet='_mta-sts IN TXT "v=STSv1; id=20260101000000"',
    ),
    ("email_security", "dns_caa_missing"): _FallbackTemplate(
        executive_summary=(
            "No DNS Certification Authority Authorization (CAA) record restricts which "
            "Certificate Authorities are permitted to issue TLS certificates for this domain."
        ),
        business_risk=(
            "Without CAA restrictions, any publicly trusted Certificate Authority could be "
            "misconfigured or abused to issue unauthorized certificates for your domain."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Live DNS CAA query returned zero authorization records.",
        remediation_steps=(
            "Inventory the Certificate Authorities used by your CDN, load balancers, and hosts.",
            "Publish CAA 'issue' (and optional 'issuewild' / 'iodef') records at the domain apex.",
        ),
        code_fix_snippet='@ IN CAA 0 issue "letsencrypt.org"',
    ),
    ("tech_fingerprint", "tech_version_disclosure"): _FallbackTemplate(
        executive_summary=(
            "HTTP response headers expose explicit software version numbers via Server, "
            "X-Powered-By, or X-AspNet-Version banners."
        ),
        business_risk=(
            "Disclosing exact patch levels lets attackers rapidly correlate deployed services "
            "against public CVE databases and automated exploit kits."
        ),
        false_positive_prob=0.05,
        false_positive_reason="Explicit semantic version string matched in response headers.",
        remediation_steps=(
            "Disable server version tokens in your reverse proxy or web server configuration.",
            "Strip X-Powered-By and X-AspNet-Version headers at the edge or application layer.",
        ),
        code_fix_snippet=(
            "# Nginx\n"
            "server_tokens off;\n"
            "proxy_hide_header X-Powered-By;\n"
            "proxy_hide_header X-AspNet-Version;"
        ),
    ),
    ("subfinder", "recon_subdomain_cap_reached"): _FallbackTemplate(
        executive_summary=(
            "Passive subdomain reconnaissance either pruned wildcard DNS entries or reached "
            "the organization's configured maximum subdomain scan cap."
        ),
        business_risk=(
            "Unmonitored subdomains outside the active scan cap can harbor shadow services, "
            "stale staging apps, or dangling DNS records."
        ),
        false_positive_prob=0.10,
        false_positive_reason="Informational notice emitted when subdomain cap or pruning occurs.",
        remediation_steps=(
            "Review discovered subdomains and decommission unused staging or wildcard DNS records.",
            "Increase plan subdomain limits if broader continuous coverage is required.",
        ),
        code_fix_snippet="# Audit DNS zone records and remove unused wildcard (*) A/CNAME entries.",
    ),
    ("js_analyzer", "js_exposed_secret"): _FallbackTemplate(
        executive_summary=(
            "A high-confidence hardcoded API key, token, or private key marker was detected "
            "inside a publicly served client-side JavaScript bundle."
        ),
        business_risk=(
            "Anyone loading the website can extract embedded credentials directly from browser "
            "network responses to access cloud infrastructure, payment accounts, or source code."
        ),
        false_positive_prob=0.05,
        false_positive_reason=(
            "High-precision provider prefix and format matched inside a served same-origin script."
        ),
        remediation_steps=(
            "Immediately revoke and rotate the exposed credential with the upstream provider.",
            (
                "Remove the hardcoded secret from frontend code and move privileged calls "
                "to a backend."
            ),
            (
                "Enable pre-commit and CI secret scanning to block future client-side "
                "credential leaks."
            ),
        ),
        code_fix_snippet=(
            "// Move secret-bearing calls to a server-side API route:\n"
            "// Frontend calls /api/proxy; backend reads process.env.PROVIDER_SECRET_KEY."
        ),
    ),
    ("js_analyzer", "js_sourcemap_exposed"): _FallbackTemplate(
        executive_summary=(
            "A publicly downloadable JavaScript source map (.js.map) was confirmed on the web "
            "server, exposing original unminified source file structure and symbol names."
        ),
        business_risk=(
            "Public source maps accelerate attacker reverse-engineering of proprietary business "
            "logic, hidden API routes, validation rules, and subtle client-side vulnerabilities."
        ),
        false_positive_prob=0.05,
        false_positive_reason=(
            "HTTP 200 response decoded as valid JSON containing integer version and sources array."
        ),
        remediation_steps=(
            "Disable public production source maps in your bundler (e.g., Next.js, Vite, Webpack).",
            "Upload source maps privately to Sentry or Datadog during CI instead of serving them.",
            "Block public access to *.map files at your CDN or reverse proxy.",
        ),
        code_fix_snippet=(
            "# Next.js (next.config.ts)\n"
            "export default { productionBrowserSourceMaps: false };\n"
            "# Nginx\n"
            "location ~* \\.map$ { return 404; }"
        ),
    ),
    ("js_analyzer", "js_internal_endpoints_discovered"): _FallbackTemplate(
        executive_summary=(
            "Client-side JavaScript bundles reference internal, GraphQL, or administrative API "
            "route paths that expand the observable application attack surface."
        ),
        business_risk=(
            "While frontend route references are normal for SPAs, any administrative or internal "
            "endpoint lacking strict server-side authorization can be invoked directly."
        ),
        false_positive_prob=0.20,
        false_positive_reason=(
            "Informational inventory extracted passively from quoted route literals in JS bundles."
        ),
        remediation_steps=(
            "Review every discovered /api, /graphql, /internal, and /admin path in the evidence.",
            "Confirm server-side authentication and RBAC checks protect every non-public endpoint.",
            "Remove dead or debug route references from production frontend builds.",
        ),
        code_fix_snippet=(
            "# Enforce authentication and RBAC server-side on every discovered API route;\n"
            "# never rely on frontend route obscurity for authorization."
        ),
    ),
    ("subdomain_takeover_risk", "dns_dangling_cname_takeover_risk"): _FallbackTemplate(
        executive_summary=(
            "A verified subdomain's DNS CNAME points to a deprovisioned or unclaimed cloud/SaaS "
            "endpoint, creating a high-severity subdomain takeover risk (CWE-350)."
        ),
        business_risk=(
            "An external actor can register the unclaimed cloud resource to serve malicious "
            "content on your trusted domain, steal wildcard cookies, or bypass CSP/CORS policies."
        ),
        false_positive_prob=0.05,
        false_positive_reason=(
            "Confirmed via passive DNS CNAME match combined with provider NXDOMAIN or unclaimed "
            "error fingerprint."
        ),
        remediation_steps=(
            "Delete the stale CNAME record in your authoritative DNS zone if no longer needed.",
            "Alternatively, re-provision and claim the target resource in your cloud account.",
            "Audit DNS zones after tearing down GitHub Pages, S3, Heroku, Azure, or Vercel apps.",
        ),
        code_fix_snippet=(
            "# Remove the dangling DNS record at your DNS provider (Cloudflare/Route53):\n"
            "# DELETE CNAME <subdomain>.yourdomain.com -> <unclaimed-cloud-target>"
        ),
    ),
    ("tls_deep_audit", "tls_cert_expired"): _FallbackTemplate(
        executive_summary=(
            "The TLS certificate presented on port 443 has already expired, causing browser "
            "trust warnings and breaking encrypted API clients."
        ),
        business_risk=(
            "Expired certificates cause immediate customer outage, erode brand trust, and train "
            "users to click through certificate warnings, increasing man-in-the-middle risk."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Direct X.509 peer certificate inspection confirmed notAfter is in the past."
        ),
        remediation_steps=(
            "Issue and install a new TLS certificate immediately via ACME/Certbot or your CDN.",
            "Reload the web server or edge proxy and verify the new leaf certificate chain.",
            "Enable automated renewal timers and monitor certificate expiry alerts.",
        ),
        code_fix_snippet=(
            "# Renew immediately with Certbot and reload Nginx\n"
            "sudo certbot renew --force-renewal --deploy-hook 'systemctl reload nginx'"
        ),
    ),
    ("tls_deep_audit", "tls_cert_expiring_critical"): _FallbackTemplate(
        executive_summary=(
            "The active TLS certificate will expire within 7 days, creating an imminent risk "
            "of HTTPS service outage across browsers and API integrations."
        ),
        business_risk=(
            "If renewal fails before expiration, automated integrations and customer sessions "
            "will fail hard with TLS validation errors."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Observed X.509 certificate notAfter timestamp is within 7 days of current UTC time."
        ),
        remediation_steps=(
            "Trigger manual or ACME certificate renewal immediately and verify deployment.",
            "Check Certbot/systemd renewal logs or DNS-01 challenge permissions for failures.",
            "Confirm the renewed certificate is served via live TLS handshake inspection.",
        ),
        code_fix_snippet=(
            "# Trigger immediate Certbot renewal check\n"
            "sudo certbot renew --dry-run && sudo certbot renew"
        ),
    ),
    ("tls_deep_audit", "tls_cert_expiring_soon"): _FallbackTemplate(
        executive_summary=(
            "The TLS certificate expires within the next 30 days and should be rotated before "
            "entering the critical expiry window."
        ),
        business_risk=(
            "Unmonitored upcoming certificate expiration can lead to unplanned downtime if "
            "automated renewal is misconfigured or DNS challenges fail."
        ),
        false_positive_prob=0.05,
        false_positive_reason=(
            "Observed X.509 certificate notAfter timestamp is between 8 and 30 days away."
        ),
        remediation_steps=(
            "Verify your automated ACME/managed TLS renewal job is healthy and scheduled.",
            "Rotate the certificate early if managed manually and confirm chain validity.",
        ),
        code_fix_snippet=(
            "# Verify systemd Certbot renewal timer\n"
            "systemctl list-timers | grep certbot && sudo certbot renew --dry-run"
        ),
    ),
    ("tls_deep_audit", "tls_protocol_deprecated"): _FallbackTemplate(
        executive_summary=(
            "The server negotiated a deprecated SSL/TLS protocol version (SSLv2/v3, TLS 1.0, "
            "or TLS 1.1) that lacks modern authenticated encryption guarantees."
        ),
        business_risk=(
            "Legacy TLS versions are vulnerable to downgrade and padding-oracle attacks and "
            "violate PCI-DSS, SOC 2, and modern browser security baselines."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Live TLS handshake directly negotiated a deprecated protocol version."
        ),
        remediation_steps=(
            "Disable SSLv2, SSLv3, TLS 1.0, and TLS 1.1 in your TLS termination configuration.",
            "Enforce TLSv1.2 and TLSv1.3 with AEAD cipher suites (ECDHE + AES-GCM / ChaCha20).",
            "Reload the reverse proxy or CDN TLS policy and re-scan to confirm remediation.",
        ),
        code_fix_snippet=(
            "# Nginx TLS 1.2+ / 1.3 hardening\n"
            "ssl_protocols TLSv1.2 TLSv1.3;\n"
            "ssl_prefer_server_ciphers off;"
        ),
    ),
    ("tls_deep_audit", "tls_san_hostname_mismatch"): _FallbackTemplate(
        executive_summary=(
            "The TLS certificate served for this host does not list a matching DNS Subject "
            "Alternative Name (SAN) per RFC 6125."
        ),
        business_risk=(
            "Strict TLS clients and browsers reject mismatched certificates, causing service "
            "failures or pushing users into unsafe certificate override habits."
        ),
        false_positive_prob=0.04,
        false_positive_reason=(
            "RFC 6125 DNS-ID validation confirmed neither SAN entries nor CN match the hostname."
        ),
        remediation_steps=(
            "Verify SNI virtual host routing binds the correct certificate to this hostname.",
            "Re-issue the certificate with the exact hostname included in the SAN DNS list.",
            "Confirm a clean match across root and subdomain entries after deployment.",
        ),
        code_fix_snippet=(
            "# Issue SAN certificate covering exact hostnames via Certbot\n"
            "sudo certbot certonly --nginx -d example.com -d api.example.com"
        ),
    ),
    ("sensitive_exposure", "exposed_git_metadata"): _FallbackTemplate(
        executive_summary=(
            "The web server publicly exposes Git repository metadata at /.git/HEAD, confirming "
            "that source-control internals are reachable from the internet."
        ),
        business_risk=(
            "Attackers can reconstruct proprietary application source code, commit history, "
            "internal architecture, and historically committed credentials directly from the "
            "exposed .git object store."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Non-HTML 200 OK response at /.git/HEAD matched a valid Git symbolic ref or commit SHA."
        ),
        remediation_steps=(
            "Block HTTP access to /.git and all hidden dotfile paths at Nginx, Apache, or the CDN.",
            "Remove .git directories from production build artifacts and container images.",
            "Audit repository history for secrets and rotate any exposed credentials immediately.",
        ),
        code_fix_snippet=(
            "# Nginx: deny access to .git and all hidden files (except .well-known)\n"
            "location ~ /\\.(?!well-known) {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
    ),
    ("sensitive_exposure", "exposed_dotenv_file"): _FallbackTemplate(
        executive_summary=(
            "A publicly downloadable /.env configuration file was detected containing "
            "application environment variable assignments (only key names were recorded)."
        ),
        business_risk=(
            "Exposed .env files frequently hold database URLs, cloud API keys, signing secrets, "
            "and SMTP credentials, enabling immediate full account or infrastructure compromise."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Non-HTML 200 OK response at /.env contained multiple valid KEY=VALUE assignments "
            "distinct from the host soft-404 baseline."
        ),
        remediation_steps=(
            "Remove /.env from the web root and block hidden dotfile paths at the reverse proxy.",
            "Rotate every credential, API key, and signing secret listed in the exposed key names.",
            "Inject runtime configuration via OS environment variables or a secret manager.",
        ),
        code_fix_snippet=(
            "# Apache (.htaccess or vhost): block .env and dotfiles\n"
            '<FilesMatch "^\\.env">\n'
            "    Require all denied\n"
            "</FilesMatch>"
        ),
    ),
    ("sensitive_exposure", "exposed_spring_actuator_or_debug"): _FallbackTemplate(
        executive_summary=(
            "An internal runtime diagnostic endpoint (/actuator/env or /debug/pprof/) is "
            "exposed publicly without authentication or network isolation."
        ),
        business_risk=(
            "Public actuator or profiler interfaces leak runtime configuration, environment "
            "properties, memory/goroutine profiles, and internal service topology—and can be "
            "abused to degrade service availability or harvest credentials."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Confirmed Spring Boot Actuator JSON schema or Go net/http/pprof HTML signature."
        ),
        remediation_steps=(
            "Move management/profiler endpoints onto a private localhost or internal admin port.",
            "Expose only non-sensitive liveness probes (e.g., /actuator/health) externally.",
            "Block /actuator/* and /debug/pprof/* at the edge reverse proxy or API gateway.",
        ),
        code_fix_snippet=(
            "# Spring Boot application.properties\n"
            "management.server.address=127.0.0.1\n"
            "management.endpoints.web.exposure.include=health\n"
            "management.endpoint.env.enabled=false"
        ),
    ),
    ("sensitive_exposure", "exposed_phpinfo_page"): _FallbackTemplate(
        executive_summary=(
            "A publicly accessible /phpinfo.php diagnostics page exposes detailed PHP runtime "
            "versions, loaded extensions, file paths, and server environment settings."
        ),
        business_risk=(
            "Information disclosed by phpinfo() accelerates targeted exploit selection by "
            "revealing exact PHP/OS build versions, filesystem paths, and server variables."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Confirmed 'PHP Version' alongside 'phpinfo()' / 'Zend Engine' markers on 200 OK."
        ),
        remediation_steps=(
            "Delete phpinfo.php and any temporary diagnostic files from production servers.",
            "Add CI/CD checks preventing diagnostic scripts from being deployed to public roots.",
            "Disable phpinfo in production via disable_functions in php.ini if not required.",
        ),
        code_fix_snippet=(
            "# php.ini hardening\n"
            "disable_functions = phpinfo,exec,passthru,shell_exec,system\n"
            "expose_php = Off"
        ),
    ),
    ("sensitive_exposure", "exposed_apache_server_status"): _FallbackTemplate(
        executive_summary=(
            "Apache HTTP Server's /server-status dashboard (mod_status) is publicly accessible "
            "from the internet without IP allowlisting or authentication."
        ),
        business_risk=(
            "Exposed mod_status pages can disclose active client IP addresses, live requested "
            "URLs (including sensitive query tokens), virtual host names, and worker utilization."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Confirmed 'Apache Server Status' with live uptime/access metrics on 200 OK."
        ),
        remediation_steps=(
            "Restrict <Location /server-status> to 'Require local' or an internal subnet.",
            "Disable ExtendedStatus unless explicitly required by internal observability tools.",
            "Disable mod_status completely if Apache server metrics are not actively consumed.",
        ),
        code_fix_snippet=(
            "# Apache httpd.conf / status.conf\n"
            "<Location /server-status>\n"
            "    SetHandler server-status\n"
            "    Require local\n"
            "</Location>"
        ),
    ),
    ("sensitive_exposure", "exposed_ds_store_file"): _FallbackTemplate(
        executive_summary=(
            "A macOS Finder metadata file (/.DS_Store) is publicly downloadable from the web "
            "root, verified via its binary Apple Bud1 magic header."
        ),
        business_risk=(
            "Attackers can parse .DS_Store records to enumerate hidden filenames, backup archives, "
            "and unlinked administrative directories located alongside the web root."
        ),
        false_positive_prob=0.01,
        false_positive_reason=(
            "Non-HTML 200 OK response began with the exact 8-byte Apple Bud1 magic signature."
        ),
        remediation_steps=(
            "Remove all .DS_Store files from the web root and deployment storage buckets.",
            "Add .DS_Store to .gitignore, .dockerignore, and CI deployment packaging filters.",
            "Block public requests matching dotfiles at the web server or CDN edge.",
        ),
        code_fix_snippet=(
            "# Nginx: deny .DS_Store and hidden dotfiles\n"
            "location ~ /\\.DS_Store$ {\n"
            "    deny all;\n"
            "    return 404;\n"
            "}"
        ),
    ),
    ("web_app_surface", "CORS_MISCONFIG_REFLECTED_CREDENTIALS"): _FallbackTemplate(
        executive_summary=(
            "The web application reflects an untrusted Origin header (or 'null') in "
            "Access-Control-Allow-Origin while Access-Control-Allow-Credentials: true is enabled."
        ),
        business_risk=(
            "Any third-party website visited by an authenticated user can issue cross-origin "
            "requests with the victim's cookies and read sensitive account data or API responses."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Direct HTTP probe with an untrusted Origin confirmed reflected ACAO plus "
            "Access-Control-Allow-Credentials: true."
        ),
        remediation_steps=(
            "Replace dynamic Origin reflection with an explicit server-side allowlist of trusted "
            "frontend origins.",
            "Never allow the 'null' origin alongside Access-Control-Allow-Credentials: true.",
            "Include 'Vary: Origin' when serving origin-specific CORS responses.",
        ),
        code_fix_snippet=(
            "# Explicit CORS allowlist (Express / FastAPI)\n"
            'ALLOWED_ORIGINS = {"https://app.yourdomain.com"}\n'
            "if origin in ALLOWED_ORIGINS:\n"
            '    response.headers["Access-Control-Allow-Origin"] = origin\n'
            '    response.headers["Access-Control-Allow-Credentials"] = "true"\n'
            '    response.headers["Vary"] = "Origin"'
        ),
    ),
    ("web_app_surface", "CORS_WILDCARD_API_ENDPOINT"): _FallbackTemplate(
        executive_summary=(
            "A discovered JSON API endpoint responds with Access-Control-Allow-Origin: *, "
            "permitting any external origin to read unauthenticated API responses."
        ),
        business_risk=(
            "Wildcard CORS on JSON APIs exposes internal or user-contextual responses to "
            "cross-site scripts and risks unintended data leakage if sensitive endpoints are "
            "added under the same prefix."
        ),
        false_positive_prob=0.10,
        false_positive_reason=(
            "Direct GET probe on the JSON API path returned Access-Control-Allow-Origin: *."
        ),
        remediation_steps=(
            "Audit whether this JSON endpoint is strictly public or should be restricted to "
            "trusted frontend origins.",
            "Replace Access-Control-Allow-Origin: * with an explicit origin allowlist.",
            "Verify authentication and authorization controls do not rely on browser SOP alone.",
        ),
        code_fix_snippet=(
            "# Nginx: restrict API CORS to your production web origin\n"
            'add_header Access-Control-Allow-Origin "https://app.yourdomain.com" always;\n'
            'add_header Vary "Origin" always;'
        ),
    ),
    ("web_app_surface", "COOKIE_SECURITY_FLAGS_MISSING"): _FallbackTemplate(
        executive_summary=(
            "One or more HTTP Set-Cookie headers emitted across crawled web routes omit mandatory "
            "security attributes (HttpOnly, Secure, or SameSite)."
        ),
        business_risk=(
            "Session or authentication cookies missing HttpOnly, Secure, or SameSite are exposed "
            "to JavaScript theft via XSS, cleartext network sniffing, or cross-site request "
            "forgery (CSRF)."
        ),
        false_positive_prob=0.04,
        false_positive_reason=(
            "Direct Set-Cookie response headers lacked required security flags (values redacted)."
        ),
        remediation_steps=(
            "Add HttpOnly to session and authentication cookies so JavaScript cannot read them.",
            "Add Secure so browsers only transmit the cookie over encrypted HTTPS connections.",
            "Set SameSite=Lax (or SameSite=Strict for sensitive sessions; SameSite=None requires "
            "Secure).",
        ),
        code_fix_snippet=(
            "# Hardened session Set-Cookie header\n"
            "Set-Cookie: sid=<value>; Path=/; HttpOnly; Secure; SameSite=Lax"
        ),
    ),
    ("web_app_surface", "CSP_WEAK_DIRECTIVES"): _FallbackTemplate(
        executive_summary=(
            "The site sends a Content-Security-Policy header, but its directives permit unsafe "
            "script execution ('unsafe-inline', 'unsafe-eval', wildcards) or omit object-src / "
            "frame-ancestors protections."
        ),
        business_risk=(
            "Weak CSP directives allow attackers who discover an injection point to execute "
            "arbitrary JavaScript, load untrusted plugins, or frame the site in clickjacking "
            "attacks despite a CSP header being present."
        ),
        false_positive_prob=0.05,
        false_positive_reason=(
            "Parsed Content-Security-Policy header directly contained unsafe tokens or omitted "
            "object-src 'none' / frame-ancestors."
        ),
        remediation_steps=(
            "Remove 'unsafe-inline', 'unsafe-eval', '*', 'http:', and 'data:' from script-src "
            "by adopting per-request cryptographic nonces or SHA-256 script hashes.",
            "Add object-src 'none' to block legacy Flash/Java plugin execution.",
            "Add frame-ancestors 'none' (or 'self') to prevent clickjacking.",
        ),
        code_fix_snippet=(
            "# Strict baseline Content-Security-Policy\n"
            "Content-Security-Policy: default-src 'self'; script-src 'self' 'nonce-{RANDOM}'; "
            "object-src 'none'; base-uri 'self'; frame-ancestors 'none'"
        ),
    ),
    ("web_app_surface", "API_DOCS_OR_GRAPHQL_EXPOSED"): _FallbackTemplate(
        executive_summary=(
            "Interactive API documentation (Swagger UI / OpenAPI JSON) or a GraphQL endpoint/IDE "
            "is publicly reachable without authentication."
        ),
        business_risk=(
            "Public API schemas and interactive consoles map every backend endpoint, parameter, "
            "and object type for attackers, significantly accelerating authorization and IDOR "
            "exploitation."
        ),
        false_positive_prob=0.04,
        false_positive_reason=(
            "Soft-404-verified 200 OK response matched an OpenAPI/Swagger schema or GraphQL IDE "
            "signature."
        ),
        remediation_steps=(
            "Disable Swagger UI, Redoc, GraphiQL, and GraphQL Playground in production builds.",
            "If partner API documentation is required, serve sanitized public-only specs behind "
            "authentication or a dedicated developer portal.",
            "Disable GraphQL schema introspection for unauthenticated production clients.",
        ),
        code_fix_snippet=(
            "# FastAPI / Express: disable interactive docs in production\n"
            'app = FastAPI(docs_url=None if ENV == "production" else "/docs", '
            'openapi_url=None if ENV == "production" else "/openapi.json")'
        ),
    ),
    ("web_app_surface", "INSECURE_FORM_OR_MIXED_CONTENT"): _FallbackTemplate(
        executive_summary=(
            "Crawled HTML pages contain cleartext http:// form actions, active mixed-content "
            "scripts/iframes on HTTPS pages, or password inputs rendered over unencrypted HTTP."
        ),
        business_risk=(
            "Cleartext credential forms and active HTTP scripts allow network attackers on Wi-Fi "
            "or upstream hops to steal user passwords or inject arbitrary JavaScript into the "
            "application."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Parsed HTML directly contained http:// active references or a password input on an "
            "http:// page."
        ),
        remediation_steps=(
            "Redirect all HTTP traffic permanently (301/308) to HTTPS with HSTS enabled.",
            "Update every <form action>, <script src>, and <iframe src> attribute to use HTTPS "
            "or relative paths.",
            "Add 'upgrade-insecure-requests' in Content-Security-Policy as defense-in-depth.",
        ),
        code_fix_snippet=(
            "# Nginx: force HTTPS and upgrade insecure subresources\n"
            "return 301 https://$host$request_uri;\n"
            'add_header Content-Security-Policy "upgrade-insecure-requests" always;'
        ),
    ),
    ("web_app_surface", "SENSITIVE_HTML_COMMENT_OR_SOURCEMAP"): _FallbackTemplate(
        executive_summary=(
            "Production web assets expose sensitive internal HTML comments or publicly "
            "downloadable JavaScript SourceMap v3 (.js.map) files."
        ),
        business_risk=(
            "Exposed source maps reconstruct original unminified frontend TypeScript/JavaScript "
            "source code, while internal HTML comments leak staging URLs, debug flags, and "
            "sensitive implementation notes to attackers."
        ),
        false_positive_prob=0.06,
        false_positive_reason=(
            "Verified either sensitive comment keywords/redacted secrets in HTML or valid JSON "
            "SourceMap v3 ('version': 3 + 'sources') after soft-404 filtering."
        ),
        remediation_steps=(
            "Configure your frontend bundler (Webpack/Vite/Next.js) to disable public .js.map "
            "emission in production or upload maps privately to Sentry/Datadog.",
            "Remove developer TODO/FIXME comments, internal URLs, and credential hints from "
            "HTML templates.",
            "Rotate any credential or token that appeared inside public comments or source maps.",
        ),
        code_fix_snippet=(
            "# Next.js / Vite: disable public production source maps\n"
            "productionBrowserSourceMaps: false\n"
            "# Nginx: block public access to .map files\n"
            "location ~* \\.map$ { return 404; }"
        ),
    ),
    ("web_app_surface", "OPEN_DIRECTORY_LISTING_EXPOSED"): _FallbackTemplate(
        executive_summary=(
            "A web directory returns an interactive auto-indexed file listing, allowing "
            "unauthenticated users to browse all hosted files, backups, or key material."
        ),
        business_risk=(
            "Open directory listings expose internal archives, encryption keys, log files, "
            "and sensitive customer uploads that were never meant to be discoverable."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Soft-404-verified 200 OK response matched an auto-index or serve-index listing "
            "signature."
        ),
        remediation_steps=(
            "Disable directory auto-indexing across your web server or reverse proxy "
            "(Nginx 'autoindex off', Apache 'Options -Indexes').",
            "Remove Express serve-index middleware or restrict it behind authentication.",
            "Move encryption keys, backups, and operational logs outside public web roots.",
        ),
        code_fix_snippet=(
            "# Nginx: disable autoindex and deny sensitive directories\n"
            "autoindex off;\n"
            "location ~* ^/(ftp|encryptionkeys|backup|logs)/ { deny all; return 404; }"
        ),
    ),
    ("sensitive_exposure", "PROMETHEUS_METRICS_EXPOSED"): _FallbackTemplate(
        executive_summary=(
            "An unauthenticated Prometheus / OpenMetrics exposition endpoint (/metrics or "
            "/actuator/prometheus) is publicly reachable on the internet."
        ),
        business_risk=(
            "Public Prometheus telemetry exposes internal service topology, HTTP route names, "
            "runtime versions, memory pressure, and operational counters useful for targeted "
            "reconnaissance or denial-of-service planning."
        ),
        false_positive_prob=0.02,
        false_positive_reason=(
            "Non-HTML 200 OK response contained multiple verified '# HELP' and '# TYPE' "
            "Prometheus metric family declarations."
        ),
        remediation_steps=(
            "Bind the Prometheus metrics listener to a private internal port or loopback "
            "interface unreachable from the public ingress.",
            "Block public access to /metrics and /actuator/prometheus at your reverse proxy.",
            "Require mTLS or bearer-token authentication for any external scraper.",
        ),
        code_fix_snippet=(
            "# Nginx: restrict Prometheus metrics to internal RFC 1918 scrapers\n"
            "location ~ ^/(metrics|actuator/prometheus)$ {\n"
            "    allow 10.0.0.0/8;\n"
            "    deny all;\n"
            "}"
        ),
    ),
    ("passive_http_hygiene", "MISSING_REFERRER_POLICY"): _FallbackTemplate(
        executive_summary=(
            "The application omits the Referrer-Policy HTTP security header or configures "
            "the unsafe 'unsafe-url' policy on responses."
        ),
        business_risk=(
            "Without a restrictive Referrer-Policy, browsers may transmit full internal URL "
            "paths, password-reset tokens, or query parameters in the Referer header to "
            "external third-party links and analytics scripts."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Direct inspection of root HTTP response headers confirmed Referrer-Policy was "
            "absent or set to 'unsafe-url'."
        ),
        remediation_steps=(
            "Configure 'Referrer-Policy: strict-origin-when-cross-origin' (or 'no-referrer') "
            "globally at your CDN, reverse proxy, or web framework.",
            "Avoid placing sensitive tokens or PII in URL query strings.",
            "Re-run a SecScan check to confirm the header is emitted on all routes.",
        ),
        code_fix_snippet=(
            "# Nginx / Express / FastAPI\n"
            'add_header Referrer-Policy "strict-origin-when-cross-origin" always;'
        ),
    ),
    ("passive_http_hygiene", "MISSING_PERMISSIONS_POLICY"): _FallbackTemplate(
        executive_summary=(
            "The site does not emit a Permissions-Policy header restricting access to "
            "powerful browser APIs such as camera, microphone, geolocation, or payment."
        ),
        business_risk=(
            "Although informational on its own, omitting Permissions-Policy removes a "
            "defense-in-depth browser restriction that limits blast radius if a third-party "
            "widget or embedded iframe is compromised."
        ),
        false_positive_prob=0.03,
        false_positive_reason=(
            "Direct inspection of root HTTP response headers confirmed neither "
            "Permissions-Policy nor Feature-Policy was present."
        ),
        remediation_steps=(
            "Add a baseline Permissions-Policy header disabling unused browser hardware and "
            "sensor capabilities.",
            "Explicitly allow only the origins and features required by your web application.",
            "Verify the header is sent alongside CSP and Referrer-Policy on HTML responses.",
        ),
        code_fix_snippet=(
            "# Nginx: disable unused browser hardware APIs\n"
            'add_header Permissions-Policy "camera=(), microphone=(), geolocation=()" always;'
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
    ("email_security", "email_spf_multiple_records"): {
        "ckb": "بوونی چەندین تۆماری SPF (RFC 7208 PermError)",
        "ar": "وجود عدة سجلات SPF متعارضة (RFC 7208 PermError)",
    },
    ("email_security", "email_spf_permissive_all"): {
        "ckb": "بەکارهێنانی '+all' لە تۆماری SPF کە ڕێگە بە هەموو نێرەرێک دەدات",
        "ar": "استخدام السياسة المتساهلة '+all' في سجل SPF",
    },
    ("email_security", "email_spf_lookup_limit_exceeded"): {
        "ckb": "تێپەڕاندنی سنووری 10 گەڕانی DNS لە تۆماری SPF",
        "ar": "تجاوز حد 10 عمليات استعلام DNS في سجل SPF",
    },
    ("email_security", "email_spf_weak_all"): {
        "ckb": "لاوازی یان نەبوونی مەرجی کۆتایی (?all) لە تۆماری SPF",
        "ar": "ضعف أو غياب محدّد الإغلاق (?all) في سجل SPF",
    },
    ("email_security", "email_spf_missing"): {
        "ckb": "نەبوونی تۆماری SPF لەسەر دۆمەینی ئیمەیڵدار",
        "ar": "غياب سجل SPF على نطاق يمتلك سجلات MX",
    },
    ("email_security", "email_dmarc_missing"): {
        "ckb": "نەبوونی سیاسەتی DMARC لە تۆماری _dmarc",
        "ar": "غياب سياسة DMARC في سجل _dmarc",
    },
    ("email_security", "email_dmarc_none_no_reporting"): {
        "ckb": "سیاسەتی DMARC لەسەر p=none بەبێ ناونیشانی ڕاپۆرت (rua=)",
        "ar": "سياسة DMARC عند p=none بدون عنوان تقارير (rua=)",
    },
    ("email_security", "email_dmarc_monitoring_only"): {
        "ckb": "سیاسەتی DMARC تەنها بۆ چاودێرییە (p=none)",
        "ar": "سياسة DMARC في وضع المراقبة فقط (p=none)",
    },
    ("email_security", "email_dmarc_partial_pct"): {
        "ckb": "جێبەجێکردنی بەشێکی سیاسەتی DMARC (pct < 100)",
        "ar": "تطبيق جزئي لسياسة DMARC بنسبة أقل من 100% (pct < 100)",
    },
    ("email_security", "email_dkim_no_common_selector"): {
        "ckb": "نەدۆزینەوەی تۆماری DKIM لە سلێکتەرە باوەکاندا",
        "ar": "عدم العثور على سجل DKIM ضمن المحدّدات الشائعة",
    },
    ("email_security", "email_mta_sts_missing"): {
        "ckb": "نەبوونی تۆماری سیاسەتی MTA-STS بۆ پاراستنی SMTP TLS",
        "ar": "غياب سجل سياسة MTA-STS لحماية تشفير SMTP TLS",
    },
    ("email_security", "dns_caa_missing"): {
        "ckb": "نەبوونی تۆماری DNS CAA بۆ سنووردارکردنی بڕوانامەی TLS",
        "ar": "غياب سجل DNS CAA لتقييد جهات إصدار شهادات TLS",
    },
    ("tech_fingerprint", "tech_version_disclosure"): {
        "ckb": "ئاشکراکردنی وەشانی نەرمەکاڵا لە هێدەرەکانی HTTP",
        "ar": "كشف إصدار البرنامج صراحةً في ترويسات استجابة HTTP",
    },
    ("subfinder", "recon_subdomain_cap_reached"): {
        "ckb": "گەیشتن بە سنووری ژمارەی سەبدۆمەین یان لابردنی Wildcard DNS",
        "ar": "بلوغ الحد الأقصى للنطاقات الفرعية أو تصفية Wildcard DNS",
    },
    ("js_analyzer", "js_exposed_secret"): {
        "ckb": "ئاشکرابوونی کلیلی نهێنی (API Key یان Token) لە کۆدی JavaScript",
        "ar": "كشف مفتاح سري أو رمز مصادقة مضمّن في ملفات JavaScript العامة",
    },
    ("js_analyzer", "js_sourcemap_exposed"): {
        "ckb": "دەستگەیشتنی گشتی بە پەڕگەی Source Map (.js.map)",
        "ar": "انكشاف ملفات خرائط المصدر (.js.map) للعامة في بيئة الإنتاج",
    },
    ("js_analyzer", "js_internal_endpoints_discovered"): {
        "ckb": "دۆزینەوەی ناونیشانە ناوخۆییەکانی API لە کۆدی JavaScript",
        "ar": "اكتشاف مسارات API داخلية مذكورة في ملفات JavaScript العامة",
    },
    ("subdomain_takeover_risk", "dns_dangling_cname_takeover_risk"): {
        "ckb": "مەترسی دەستبەسەرداگرتنی سەبدۆمەین بەهۆی تۆماری CNAMEـی هەڵواسراو (CWE-350)",
        "ar": "خطر الاستيلاء على النطاق الفرعي بسبب سجل CNAME معلّق (CWE-350)",
    },
    ("tls_deep_audit", "tls_cert_expired"): {
        "ckb": "بەسەرچوونی بڕوانامەی TLS لەسەر پۆرتی 443 (CWE-295)",
        "ar": "انتهاء صلاحية شهادة TLS على المنفذ 443 (CWE-295)",
    },
    ("tls_deep_audit", "tls_cert_expiring_critical"): {
        "ckb": "نزیکبوونەوەی زۆر خێرای بەسەرچوونی بڕوانامەی TLS (کەمتر لە 7 ڕۆژ)",
        "ar": "اقتراب انتهاء شهادة TLS بشكل حرج (أقل من 7 أيام)",
    },
    ("tls_deep_audit", "tls_cert_expiring_soon"): {
        "ckb": "بەسەرچوونی بڕوانامەی TLS لە ماوەی 30 ڕۆژی داهاتوودا",
        "ar": "انتهاء شهادة TLS خلال الـ 30 يوماً القادمة",
    },
    ("tls_deep_audit", "tls_protocol_deprecated"): {
        "ckb": "بەکارهێنانی پرۆتۆکۆڵی کۆن و لاوازی TLS (TLS 1.0 / 1.1)",
        "ar": "استخدام بروتوكول TLS قديم وغير آمن (TLS 1.0 / 1.1)",
    },
    ("tls_deep_audit", "tls_san_hostname_mismatch"): {
        "ckb": "نەگونجانی ناوی دۆمەین لەگەڵ تۆماری SAN لە بڕوانامەی TLS",
        "ar": "عدم تطابق اسم المضيف مع سجلات SAN في شهادة TLS",
    },
    ("sensitive_exposure", "exposed_git_metadata"): {
        "ckb": "ئاشکرابوونی زانیاری کۆگای Git لە ناونیشانی /.git/HEAD (CWE-538)",
        "ar": "انكشاف بيانات مستودع Git على المسار /.git/HEAD (CWE-538)",
    },
    ("sensitive_exposure", "exposed_dotenv_file"): {
        "ckb": "ئاشکرابوونی پەڕگەی ڕێکخستنی ژینگەیی /.env بۆ گشتی (CWE-538)",
        "ar": "انكشاف ملف إعدادات البيئة /.env للعامة (CWE-538)",
    },
    ("sensitive_exposure", "exposed_spring_actuator_or_debug"): {
        "ckb": "ئاشکرابوونی خاڵی دەستنیشانکردنی ناوخۆیی /actuator/env یان /debug/pprof/ (CWE-215)",
        "ar": "انكشاف نقطة تشخيص داخلية /actuator/env أو /debug/pprof/ للعامة (CWE-215)",
    },
    ("sensitive_exposure", "exposed_phpinfo_page"): {
        "ckb": "ئاشکرابوونی پەڕەی زانیاری سیستەمی /phpinfo.php (CWE-200)",
        "ar": "انكشاف صفحة تشخيص الخادم /phpinfo.php للعامة (CWE-200)",
    },
    ("sensitive_exposure", "exposed_apache_server_status"): {
        "ckb": "ئاشکرابوونی داشبۆردی دۆخی سێرڤەری Apache لە /server-status (CWE-200)",
        "ar": "انكشاف لوحة حالة خادم Apache على المسار /server-status (CWE-200)",
    },
    ("sensitive_exposure", "exposed_ds_store_file"): {
        "ckb": "ئاشکرابوونی پەڕگەی مێتاداتای macOS لە /.DS_Store (CWE-538)",
        "ar": "انكشاف ملف بيانات تعريف المجلدات /.DS_Store (CWE-538)",
    },
    ("web_app_surface", "CORS_MISCONFIG_REFLECTED_CREDENTIALS"): {
        "ckb": "گەڕانەوەی Originـی نەناسراو لە CORS لەگەڵ چالاکبوونی Credentials (CWE-942)",
        "ar": "عكس مصدر Origin غير موثوق في CORS مع تفعيل بيانات الاعتماد (CWE-942)",
    },
    ("web_app_surface", "CORS_WILDCARD_API_ENDPOINT"): {
        "ckb": "سیاسەتی CORSـی کراوە (*) لەسەر خاڵی JSON API (CWE-942)",
        "ar": "سياسة CORS مفتوحة (*) على نقطة نهاية JSON API (CWE-942)",
    },
    ("web_app_surface", "COOKIE_SECURITY_FLAGS_MISSING"): {
        "ckb": "نەبوونی ئاڵا ئاسایشییەکانی HttpOnly / Secure / SameSite لەسەر کووکی (CWE-614)",
        "ar": "غياب سمات الأمان HttpOnly أو Secure أو SameSite في ملفات تعريف الارتباط (CWE-614)",
    },
    ("web_app_surface", "CSP_WEAK_DIRECTIVES"): {
        "ckb": (
            "لاوازی ڕێنماییەکانی Content-Security-Policy "
            "(unsafe-inline / unsafe-eval) (CWE-693)"
        ),
        "ar": "توجيهات ضعيفة أو غير آمنة في Content-Security-Policy (CWE-693)",
    },
    ("web_app_surface", "API_DOCS_OR_GRAPHQL_EXPOSED"): {
        "ckb": "ئاشکرابوونی بەڵگەنامەی Swagger/OpenAPI یان خاڵی GraphQL بۆ گشتی (CWE-200)",
        "ar": "انكشاف وثائق Swagger/OpenAPI أو واجهة GraphQL للعامة (CWE-200)",
    },
    ("web_app_surface", "INSECURE_FORM_OR_MIXED_CONTENT"): {
        "ckb": "فۆرمی نائارامی HTTP یان ناوەڕۆکی تێکەڵاوی بێ نهێنیکردن (CWE-319)",
        "ar": "نموذج إدخال غير مشفر أو محتوى نشط مختلط عبر HTTP (CWE-319)",
    },
    ("web_app_surface", "SENSITIVE_HTML_COMMENT_OR_SOURCEMAP"): {
        "ckb": "ئاشکرابوونی کۆمێنتی هەستیاری HTML یان پەڕگەی Source Map (.js.map) (CWE-540)",
        "ar": "انكشاف تعليقات HTML حساسة أو ملفات خريطة المصدر .js.map (CWE-540)",
    },
    ("web_app_surface", "OPEN_DIRECTORY_LISTING_EXPOSED"): {
        "ckb": "ئاشکرابوونی لیستی پەڕگەکانی فۆڵدەری وێب (Open Directory Listing) (CWE-548)",
        "ar": "انكشاف فهرسة المجلدات المفتوحة للعامة (Open Directory Listing) (CWE-548)",
    },
    ("sensitive_exposure", "PROMETHEUS_METRICS_EXPOSED"): {
        "ckb": "ئاشکرابوونی خاڵی ئامارەکانی Prometheus (/metrics) بێ پشتڕاستکردنەوە (CWE-200)",
        "ar": "انكشاف نقطة مقاييس Prometheus (/metrics) دون مصادقة (CWE-200)",
    },
    ("passive_http_hygiene", "MISSING_REFERRER_POLICY"): {
        "ckb": "نەبوونی یان لاوازی هێدەری Referrer-Policy (CWE-200)",
        "ar": "غياب أو ضعف ترويسة Referrer-Policy الأمنية (CWE-200)",
    },
    ("passive_http_hygiene", "MISSING_PERMISSIONS_POLICY"): {
        "ckb": "نەبوونی هێدەری Permissions-Policy بۆ کۆنترۆڵکردنی تواناکانی وێبگەڕ (CWE-693)",
        "ar": "غياب ترويسة Permissions-Policy لتقييد صلاحيات المتصفح (CWE-693)",
    },
}

_LOCALIZED_BUSINESS_RISK: dict[tuple[str, str], dict[str, str]] = {
    ("passive_http_hygiene", "missing_hsts"): {
        "ckb": (
            "بەبێ Strict-Transport-Security (HSTS)، هێرشبەر لەسەر تۆڕە نائارامەکان دەتوانێت "
            "هێرشی SSL-stripping ئەنجام بدات و پەیوەندی یەکەم دابەزێنێت بۆ HTTPـی بێ نهێنیکردن "
            "و تۆکن یان وشەی نهێنی بەکارهێنەران بپچڕێنێت."
        ),
        "ar": (
            "بدون ترويسة Strict-Transport-Security (HSTS)، يمكن للمهاجمين على الشبكات غير "
            "الموثوقة تنفيذ هجمات SSL-stripping لخفض الاتصال الأول إلى HTTP غير مشفر واعتراض "
            "بيانات الدخول ورموز الجلسات."
        ),
    },
    ("passive_http_hygiene", "missing_csp"): {
        "ckb": (
            "بەبێ پاراستنی Content-Security-Policy (CSP)، هەر هێرشێکی XSS یان سکریپتێکی "
            "لاوەکی هاککراو دەتوانێت کۆدی JavaScriptـی نەخوازراو لە وێبگەڕی بەکارهێنەردا "
            "کار پێبکات و زانیاری کڕیاران ببات."
        ),
        "ar": (
            "بدون طبقة الحماية Content-Security-Policy (CSP)، يزداد أثر ثغرات XSS أو اختراق "
            "النصوص البرمجية الخارجية، ما يسمح بتنفيذ JavaScript غير مصرح به في متصفح المستخدم "
            "وسرقة بيانات الجلسة."
        ),
    },
    ("passive_http_hygiene", "missing_x_content_type_options"): {
        "ckb": (
            "بەبێ X-Content-Type-Options: nosniff، وێبگەڕ دەتوانێت پەڕگە جێگیرەکان یان پەڕگە "
            "بارکراوەکانی بەکارهێنەر بە هەڵە وەک سکریپتی جێبەجێکراو بخوێنێتەوە (MIME-sniffing) "
            "کە ڕێگە بۆ هێرشی XSS خۆش دەکات."
        ),
        "ar": (
            "غياب X-Content-Type-Options: nosniff يسمح للمتصفحات بتخمين نوع المحتوى "
            "(MIME-sniffing) وتفسير الملفات الثابتة أو المرفوعة كنصوص برمجية قابلة للتنفيذ، "
            "ما يفتح المجال لهجمات XSS."
        ),
    },
    ("passive_http_hygiene", "missing_clickjacking_protection"): {
        "ckb": (
            "هێرشبەر دەتوانێت پەڕە چوونەژوورەوەکانی ماڵپەڕەکەت لەناو iframeـێکی شاردراودا "
            "بشارێتەوە و بەکارهێنەران فریو بدات کلیک لە دوگمە هەستیارەکان بکەن (Clickjacking)."
        ),
        "ar": (
            "يمكن للمهاجمين تضمين صفحات تطبيقك داخل إطار iframe مخفي وخداع المستخدمين "
            "المسجّلين للنقر على إجراءات غير مقصودة أو تعديل إعدادات حساباتهم (Clickjacking)."
        ),
    },
    ("passive_http_hygiene", "permissive_cors_credentials"): {
        "ckb": (
            "کۆکردنەوەی Access-Control-Allow-Origin: * لەگەڵ Access-Control-Allow-Credentials: "
            "true ڕێکخستنێکی مەترسیدارە و دەکرێت وەڵامە تایبەتەکانی API و زانیاری کڕیاران "
            "بۆ ماڵپەڕە دەرەکییە زیانبەخشەکان ئاشکرا بکات."
        ),
        "ar": (
            "يؤدي الجمع بين Access-Control-Allow-Origin: * وAccess-Control-Allow-Credentials: "
            "true إلى سياسة CORS غير آمنة قد تكشف استجابات API المصادق عليها وبيانات العملاء "
            "لمواقع خارجية خبيثة."
        ),
    },
    ("passive_http_hygiene", "wildcard_cors_root"): {
        "ckb": (
            "کردنەوەی Access-Control-Allow-Origin: * ڕێگە بە هەر ماڵپەڕێکی دەرەکی دەدات "
            "وەڵامی ئەم ناونیشانە لە وێبگەڕی سەردانکەردا بخوێنێتەوە؛ ئەگەر هەرگیز داتای "
            "ناگشتی یان ناوخۆیی لێرە بنێردرێت، مەترسی ئاشکرابوونی هەیە."
        ),
        "ar": (
            "تتيح ترويسة Access-Control-Allow-Origin: * لأي موقع خارجي قراءة استجابة هذا "
            "المسار عبر متصفح الزائر، وهو ما يشكل خطراً إذا تم تقديم أي بيانات غير عامة أو "
            "معلومات داخلية عبر هذا المسار."
        ),
    },
    ("passive_http_hygiene", "insecure_cookie_flags"): {
        "ckb": (
            "کووکی بێ HttpOnly دەکرێت بە هێرشی XSS لە ڕێگەی سکریپتەوە بدزرێت، کووکی بێ "
            "Secure لەسەر HTTPـی بێ نهێنیکردن دەبینرێت، و نەبوونی SameSite مەترسی هێرشی "
            "CSRF و دزینی دانیشتن (Session Hijacking) زیاد دەکات."
        ),
        "ar": (
            "الكوكيز التي تفتقر إلى HttpOnly عرضة للسرقة عبر XSS، وغياب Secure يسمح باعتراضها "
            "عبر اتصالات HTTP غير المشفرة، كما يرفع غياب SameSite خطر هجمات CSRF واختطاف "
            "الجلسات."
        ),
    },
    ("passive_http_hygiene", "server_version_disclosure"): {
        "ckb": (
            "ئاشکراکردنی ژمارەی وەشانی ورد لە هێدەرەکانی Server یان X-Powered-By یارمەتی "
            "هێرشبەران دەدات لە قۆناغی کۆکردنەوەی زانیاریدا (Reconnaissance) خێراتر لاوازییە "
            "ناسراوەکان (CVE) بەراورد بکەن لەگەڵ نەرمەکاڵاکەت."
        ),
        "ar": (
            "يساعد كشف رقم الإصدار الدقيق في ترويسات Server أو X-Powered-By المهاجمين خلال "
            "مرحلة الاستطلاع على مطابقة الثغرات المعروفة (CVE) المرتبطة بهذا الإصدار بسرعة أكبر."
        ),
    },
    ("passive_http_hygiene", "missing_security_txt"): {
        "ckb": (
            "بەبێ پەڕگەی /.well-known/security.txt، توێژەرانی ئاسایش کەناڵێکی فەرمی و "
            "ستانداردیان نییە بۆ ئاگادارکردنەوەی بەرپرسیارانە لە کێشەکان، کە دەکرێت "
            "وەڵامدانەوە دوا بخات یان ببێتە هۆی بڵاوبوونەوەی پێشوەختە."
        ),
        "ar": (
            "يفتقر الباحثون الأمنيون إلى قناة تواصل رسمية ومعتمدة للإبلاغ المسؤول عن الثغرات، "
            "ما قد يؤدي إلى تأخير معالجة البلاغات أو زيادة احتمالية الإفصاح العام غير المنسّق."
        ),
    },
    ("dns_hygiene", "missing_spf"): {
        "ckb": (
            "بەبێ تۆماری SPF لە DNS، هێرشبەران بە ئاسانی دەتوانن ئیمەیڵی ساختە بە ناوی "
            "دۆمەینەکەتەوە بنێرن بۆ فیشینگکردنی کڕیاران، هاوبەشان و کارمەندان."
        ),
        "ar": (
            "بدون سجل SPF في DNS، يسهل على المهاجمين انتحال نطاقك وإرسال رسائل بريد إلكتروني "
            "مزيفة في حملات تصيد احتيالي تستهدف العملاء والشركاء والموظفين."
        ),
    },
    ("dns_hygiene", "permissive_spf_all"): {
        "ckb": (
            "بەکارهێنانی '+all' لە SPF پاراستنی دژی ساختەکردنی ئیمەیڵ بە تەواوی هەڵدەوەشێنێتەوە "
            "و ڕێگە بە هەر سێرڤەرێک دەدات بە ناوی دۆمەینەکەتەوە ئیمەیڵی فیشینگ بنێرێت."
        ),
        "ar": (
            "يُعطّل استخدام '+all' حماية SPF بالكامل، إذ يسمح لأي خادم على الإنترنت بإرسال "
            "رسائل بريد إلكتروني باسم نطاقك، ما يسهّل هجمات التصيد وانتحال الهوية."
        ),
    },
    ("dns_hygiene", "missing_dmarc"): {
        "ckb": (
            "بەبێ سیاسەتی DMARC، سێرڤەرە وەرگرەکانی ئیمەیڵ هیچ ڕێنماییەکیان نییە بۆ "
            "ڕەتکردنەوە یان کەرەنتینەکردنی ئیمەیڵە ساختەکان کە ناوی دامەزراوەکەت بەکاردەهێنن."
        ),
        "ar": (
            "بدون سياسة DMARC، لا تتلقى خوادم البريد المستقبلة تعليمات لعزل أو رفض الرسائل "
            "المزيفة التي تنتحل اسم نطاق مؤسستك وتستهدف عملاءك."
        ),
    },
    ("dns_hygiene", "weak_dmarc_policy"): {
        "ckb": (
            "سیاسەتی DMARC بە p=none تەنها چاودێری دەکات و ڕێگری لە گەیشتنی ئیمەیڵە ساختە "
            "و فیشینگەکان بۆ ناو سندوقی ئیمەیڵی کڕیاران ناکات."
        ),
        "ar": (
            "توفر سياسة DMARC المضبوطة على p=none المراقبة فقط دون منع وصول رسائل التصيد "
            "والانتحال المزيفة باسم نطاقك إلى صناديق البريد الوارد."
        ),
    },
    ("dns_hygiene", "missing_caa"): {
        "ckb": (
            "بەبێ تۆماری DNS CAA، هەر دەسەڵاتێکی بڕوانامە (CA) دەکرێت بە هەڵە یان خراپ "
            "بەکارهێنان بڕوانامەی TLSـی بێ مۆڵەت بۆ دۆمەینەکەت دەربکات."
        ),
        "ar": (
            "بدون قيود سجل DNS CAA، قد تتمكن أي جهة إصدار شهادات عامة من إصدار شهادة TLS "
            "غير مصرح بها لنطاقك نتيجة خطأ تشغيلي أو استغلال."
        ),
    },
    ("api_security", "exposed_openapi_spec"): {
        "ckb": (
            "ئاشکرابوونی گشتی پەڕگەی OpenAPI / Swagger هەموو ناونیشانەکانی API و پارامیتەر "
            "و پێکهاتەی داتاکان دەخاتە بەردەستی هێرشبەران و کارئاسانی دەکات بۆ هێرشی ئامانجدار."
        ),
        "ar": (
            "يتيح انكشاف مخطط OpenAPI / Swagger للعامة للمهاجمين تعداد جميع مسارات API "
            "والمعاملات وهياكل البيانات، ما يسرّع التخطيط لهجمات استغلال موجهة."
        ),
    },
    ("api_security", "exposed_git_head"): {
        "ckb": (
            "ئاشکرابوونی /.git/HEAD ڕێگە بە هێرشبەران دەدات کۆدی سەرچاوەی تایبەت، مێژووی "
            "گۆڕانکارییەکان و کلیلە نهێنییەکانی ناو کۆگای Git دابگرن و بنیات بنێنەوە."
        ),
        "ar": (
            "يمكّن انكشاف /.git/HEAD المهاجمين من إعادة بناء الشيفرة المصدرية الخاصة وسجل "
            "التعديلات واستخراج المفاتيح السرية وبيانات الاعتماد المخزنة في المستودع."
        ),
    },
    ("api_security", "exposed_env_file"): {
        "ckb": (
            "ئاشکرابوونی پەڕگەی /.env زۆربەی کات وشەی نهێنی داتابەیس، کلیلەکانی API و "
            "کلیلی واژۆی JWT دەدزێت، کە ڕاستەوخۆ دەبێتە هۆی داگیرکردنی هەژمار و ژێرخان."
        ),
        "ar": (
            "يؤدي انكشاف ملف /.env غالباً إلى تسريب كلمات مرور قواعد البيانات ومفاتيح API "
            "وأسرار التوقيع، ما يقود مباشرة إلى اختراق كامل للحسابات والبنية التحتية."
        ),
    },
    ("api_security", "cors_reflected_origin_credentials"): {
        "ckb": (
            "دووبارەکردنەوەی هەر Originـێکی نەناسراو لەگەڵ Access-Control-Allow-Credentials: "
            "true ڕێگە بە ماڵپەڕە زیانبەخشەکان دەدات بە ناوی بەکارهێنەری چوونەژوورەوە داواکاری "
            "بنێرن و داتای تایبەتی API بخوێننەوە."
        ),
        "ar": (
            "يسمح عكس أي ترويسة Origin غير موثوقة مع Access-Control-Allow-Credentials: true "
            "للمواقع الخبيثة بإرسال طلبات مصادق عليها نيابةً عن المستخدم وقراءة بيانات API الخاصة."
        ),
    },
    ("email_security", "email_spf_multiple_records"): {
        "ckb": (
            "بوونی زیاتر لە یەک تۆماری v=spf1 هەڵەی RFC 7208 PermError دروست دەکات، کە "
            "دەبێتە هۆی ڕەتکردنەوەی ئیمەیڵە ڕاستەقینەکان و لاوازبوونی پاراستن دژی فیشینگ."
        ),
        "ar": (
            "يؤدي نشر أكثر من سجل v=spf1 إلى خطأ RFC 7208 PermError، ما يتسبب في فشل مصادقة "
            "الرسائل المشروعة وإضعاف الحماية ضد انتحال البريد الإلكتروني."
        ),
    },
    ("email_security", "email_spf_permissive_all"): {
        "ckb": (
            "کۆتاییهاتنی SPF بە '+all' هەموو پاراستنێکی دژی ساختەکردنی نێرەر لەکار دەخات "
            "و ڕێگە بۆ هەڵمەتی فیشینگ و ساختەکردنی ئیمەیڵی کارگێڕی خۆش دەکات."
        ),
        "ar": (
            "يعطّل السماح بـ '+all' في SPF آليات منع الانتحال بالكامل، ما يمكّن المهاجمين "
            "من تنفيذ حملات تصيد واحتيال بريد الأعمال (BEC) باسم نطاقك."
        ),
    },
    ("email_security", "email_spf_lookup_limit_exceeded"): {
        "ckb": (
            "تێپەڕاندنی سنووری 10 گەڕانی DNS لە SPF دەبێتە هۆی PermError؛ ئەمەش گەیشتنی "
            "ئیمەیڵە فەرمییەکان تێک دەدات و جێبەجێکردنی DMARC لاواز دەکات."
        ),
        "ar": (
            "تجاوز حد 10 استعلامات DNS في SPF يسبب خطأ PermError يؤدي إلى رفض الرسائل "
            "المشروعة أو تحويلها للبريد المزعج وإضعاف توافق DMARC."
        ),
    },
    ("email_security", "email_spf_weak_all"): {
        "ckb": (
            "بەبێ '-all' یان '~all' لە کۆتایی SPF، سێرڤەرە وەرگرەکان نێرەرە بێ مۆڵەتەکان "
            "بە بێلایەنی وەردەگرن و ئیمەیڵە ساختەکان بلۆک ناکەن."
        ),
        "ar": (
            "بدون '-all' أو '~all' في نهاية سجل SPF، تعامل الخوادم المستقبلة المرسلين غير "
            "المصرح لهم بشكل محايد بدلاً من رفض أو تمييز الرسائل المنتحلة."
        ),
    },
    ("email_security", "email_spf_missing"): {
        "ckb": (
            "نەبوونی تۆماری SPF لەسەر دۆمەینی ئیمەیڵدار ئاسانکاری دەکات بۆ هێرشبەران کە "
            "ئیمەیڵی ساختە بە ناوی براندەکەتەوە بۆ کڕیاران و کارمەندان بنێرن."
        ),
        "ar": (
            "يسهّل غياب سجل SPF على نطاق يمتلك سجلات MX تزوير رسائل بريد إلكتروني باسم "
            "علامتك التجارية لاستهداف العملاء والموظفين بالتصيد."
        ),
    },
    ("email_security", "email_dmarc_missing"): {
        "ckb": (
            "بەبێ تۆماری DMARC، سێرڤەرەکانی ئیمەیڵ ناتوانن ئیمەیڵە ساختەکانی فیشینگ کە "
            "لە پشکنینی SPF و DKIM دەرنەچوون کەرەنتینە یان ڕەت بکەنەوە."
        ),
        "ar": (
            "بدون سجل DMARC، تعجز خوادم البريد المستقبلة عن عزل أو رفض رسائل التصيد "
            "المزيفة التي تفشل في التحقق من تطابق SPF وDKIM."
        ),
    },
    ("email_security", "email_dmarc_none_no_reporting"): {
        "ckb": (
            "دانانی DMARC لەسەر p=none بەبێ rua= نە ڕێگری لە ئیمەیڵی ساختە دەکات و نە "
            "هیچ ڕاپۆرتێک دەداتە تیمی ئاسایش بۆ بینینی هەوڵەکانی ساختەکاری."
        ),
        "ar": (
            "إعداد DMARC على p=none دون عنوان تقارير rua= لا يمنع الرسائل المنتحلة ولا يمنح "
            "فريق الأمان أي رؤية حول محاولات انتحال النطاق."
        ),
    },
    ("email_security", "email_dmarc_monitoring_only"): {
        "ckb": (
            "هەرچەندە p=none ڕاپۆرتی چاودێری دەدات، بەڵام هێشتا ڕێگە دەدات ئیمەیڵە "
            "ساختە و فیشینگەکان بگەنە ناو سندوقی ئیمەیڵی وەرگران."
        ),
        "ar": (
            "رغم أن وضع p=none يوفر تقارير مراقبة، إلا أن الرسائل المزيفة التي تنتحل نطاقك "
            "لا تزال تصل إلى صناديق الوارد دون حجب."
        ),
    },
    ("email_security", "email_dmarc_partial_pct"): {
        "ckb": (
            "جێبەجێکردنی بەشێکی DMARC (pct < 100) ڕێگە دەدات ڕێژەیەک لە ئیمەیڵە ساختەکان "
            "لە فلتەر دەربچن و بگەنە دەستی کڕیاران."
        ),
        "ar": (
            "يسمح تطبيق DMARC الجزئي بنسبة أقل من 100% بمرور نسبة من رسائل التصيد المزيفة "
            "وتجاوز سياسة العزل أو الرفض نحو صناديق المستخدمين."
        ),
    },
    ("email_security", "email_dkim_no_common_selector"): {
        "ckb": (
            "ئەگەر واژۆی دیجیتاڵی DKIM بە سلێکتەرێکی تایبەت چالاک نەکرابێت، ئیمەیڵە "
            "نێردراوەکان پارێزگاری تەواوی ناوەڕۆک و پشتڕاستکردنەوەی DMARC لەدەست دەدەن."
        ),
        "ar": (
            "إذا لم يكن توقيع DKIM مفعّلاً عبر محدّد مخصص، تفقد الرسائل الصادرة التحقق "
            "التشفيري لسلامة المحتوى وقد تتأثر مطابقة DMARC عند إعادة التوجيه."
        ),
    },
    ("email_security", "email_mta_sts_missing"): {
        "ckb": (
            "بەبێ MTA-STS، هێرشبەرانی سەر هێڵی تۆڕ دەتوانن نهێنیکردنی STARTTLS لەسەر "
            "پەیوەندییەکانی ئیمەیڵی هاتوو لاببەن و ناوەڕۆکی ئیمەیڵە هەستیارەکان لە ڕێگادا ببینن."
        ),
        "ar": (
            "بدون سياسة MTA-STS، يمكن للمهاجمين على الشبكة تنفيذ هجمات خفض تشفير STARTTLS "
            "أثناء نقل البريد عبر SMTP والتنصت على الرسائل الحساسة."
        ),
    },
    ("email_security", "dns_caa_missing"): {
        "ckb": (
            "نەبوونی تۆماری DNS CAA ڕێگە دەدات هەر دەسەڵاتێکی بڕوانامەی گشتی بەبێ سنووردارکردن "
            "بڕوانامەی TLS بۆ دۆمەینەکەت دەربکات لە کاتی هەڵە یان خراپبەکارهێناندا."
        ),
        "ar": (
            "يتيح غياب سجل DNS CAA لأي جهة إصدار شهادات موثوقة عالمياً إصدار شهادة TLS "
            "لنطاقك دون تقييد في حال حدوث خطأ أو إساءة استخدام."
        ),
    },
    ("tech_fingerprint", "tech_version_disclosure"): {
        "ckb": (
            "ئاشکراکردنی ژمارەی وەشانی تەکنەلۆژیا لە هێدەرەکانی HTTP یارمەتی هێرشبەران دەدات "
            "لە قۆناغی کۆکردنەوەی زانیاریدا خێراتر وەشانە کۆنەکان و لاوازییە "
            "ناسراوەکانیان بدۆزنەوە."
        ),
        "ar": (
            "يسرّع الإفصاح عن أرقام إصدارات البرمجيات في ترويسات HTTP عمليات الاستطلاع "
            "الآلي، ما يمكّن المهاجمين من ربط خوادمك بقواعد بيانات الثغرات المعروفة (CVE)."
        ),
    },
    ("subfinder", "recon_subdomain_cap_reached"): {
        "ckb": (
            "سەبدۆمەینە نەچاودێریکراوەکانی دەرەوەی سنووری پشکنین دەکرێت خزمەتگوزارییەکی "
            "سێبەر (Shadow IT)، ژینگەی تاقیکردنەوەی لەبیرکراو یان تۆماری DNSـی کۆنیان تێدا بێت."
        ),
        "ar": (
            "قد تحتوي النطاقات الفرعية الواقعة خارج حد الفحص الحالي على خدمات ظل غير مراقبة "
            "أو بيئات اختبار قديمة تحتاج إلى جرد ومراجعة دورية لسطح الهجوم."
        ),
    },
    ("js_analyzer", "js_exposed_secret"): {
        "ckb": (
            "هەر سەردانکەرێک دەتوانێت ئەم کلیلە نهێنییە ڕاستەوخۆ لە کۆدی JavaScriptـی "
            "وێبگەڕەوە دەربهێنێت و بۆ بەکارهێنانی بێ مۆڵەتی API، تێچووی دارایی یان هاککردنی "
            "هەژمار و ژێرخان بەکاری بهێنێت."
        ),
        "ar": (
            "يستطيع أي زائر استخراج هذا المفتاح السري مباشرة من ملفات JavaScript في المتصفح "
            "واستغلاله للوصول إلى البنية السحابية أو إساءة استخدام واجهات API المدفوعة أو "
            "تسريب البيانات."
        ),
    },
    ("js_analyzer", "js_sourcemap_exposed"): {
        "ckb": (
            "بەردەستبوونی گشتی پەڕگەی Source Map (.js.map) تەواوی کۆدی سەرچاوەی فرۆنتئێند، "
            "تێبینییە ناوخۆییەکان و ناونیشانە شاراوەکانی API بۆ هێرشبەران ئاشکرا دەکات."
        ),
        "ar": (
            "يكشف توفر ملفات خرائط المصدر (.js.map) للعامة الشيفرة المصدرية الأصلية للواجهة "
            "الأمامية والتعليقات الداخلية ومسارات API الخفية، ما يسهل الهندسة العكسية."
        ),
    },
    ("js_analyzer", "js_internal_endpoints_discovered"): {
        "ckb": (
            "ئەم ناونیشانە ناوخۆییانەی لە کۆدی JavaScript دۆزراونەتەوە نەخشەی ڕووبەری "
            "هێرش ڕوونتر دەکەن؛ پێویستە دڵنیا ببیتەوە هەموویان لە لای سێرڤەرەوە بە تۆکن و "
            "دەسەڵاتی گونجاو پارێزراون."
        ),
        "ar": (
            "توضح مسارات API المكتشفة داخل ملفات JavaScript خريطة سطح الهجوم الخارجي؛ لذا "
            "يجب التحقق من أن كل مسار إداري أو داخلي محمي بمصادقة وصلاحيات صارمة على الخادم."
        ),
    },
    ("subdomain_takeover_risk", "dns_dangling_cname_takeover_risk"): {
        "ckb": (
            "هێرشبەر دەتوانێت ئەم سەرچاوە هەورییە بەجێهێڵدراوە لەژێر تۆماری CNAMEـی "
            "دۆمەینەکەتدا تۆمار بکات و پەڕەی فیشینگ بڵاوبکاتەوە یان کووکی دۆمەینەکە بدزێت."
        ),
        "ar": (
            "يمكن لمهاجم خارجي حجز الخدمة السحابية المهجورة المرتبطة بسجل CNAME المعلّق "
            "واستضافة صفحات تصيد باسم نطاقك الموثوق أو سرقة ملفات تعريف الارتباط المشتركة."
        ),
    },
    ("tls_deep_audit", "tls_cert_expired"): {
        "ckb": (
            "بەسەرچوونی بڕوانامەی TLS دەبێتە هۆی ئاگادارکردنەوەی توند لە وێبگەڕەکاندا، "
            "وەستانی خزمەتگوزاری و پچڕانی پەیوەندی کڕیاران و خزمەتگوزارییەکانی API."
        ),
        "ar": (
            "يؤدي انتهاء شهادة TLS إلى ظهور تحذيرات أمنية حادة في المتصفحات وتوقف الخدمة "
            "وفشل تكاملات API وتآكل ثقة العملاء."
        ),
    },
    ("tls_deep_audit", "tls_cert_expiring_critical"): {
        "ckb": (
            "ئەگەر نوێکردنەوەی بڕوانامەی TLS پێش بەسەرچوون لە ماوەی 7 ڕۆژی داهاتوودا "
            "سەرنەکەوێت، خزمەتگوزاری HTTPS و پەیوەندییە خۆکارەکانی API دەوەستن."
        ),
        "ar": (
            "في حال فشل تجديد شهادة TLS قبل انتهائها خلال 7 أيام، ستتعرض خدمات HTTPS "
            "واتصالات API الآلية لتوقف مفاجئ وأخطاء تحقق أمني."
        ),
    },
    ("tls_deep_audit", "tls_cert_expiring_soon"): {
        "ckb": (
            "چاودێرینەکردنی بەسەرچوونی بڕوانامەی TLS لە ماوەی 30 ڕۆژدا دەکرێت ببێتە هۆی "
            "وەستانی نەخوازراوی خزمەتگوزاری ئەگەر سیستەمی نوێکردنەوەی خۆکار کێشەی هەبێت."
        ),
        "ar": (
            "قد يؤدي إهمال متابعة انتهاء شهادة TLS خلال 30 يوماً إلى انقطاع غير مخطط للخدمة "
            "إذا تعطّلت آلية التجديد التلقائي."
        ),
    },
    ("tls_deep_audit", "tls_protocol_deprecated"): {
        "ckb": (
            "وەشانە کۆنەکانی TLS 1.0 و TLS 1.1 لاوازن بەرامبەر هێرشی پچڕاندن و شکاندنی "
            "نهێنیکردن (MITM) و پێچەوانەی ستانداردەکانی پابەندبوونی PCI-DSS و SOC 2ـن."
        ),
        "ar": (
            "تُعد إصدارات TLS 1.0 وTLS 1.1 عرضة لهجمات خفض التشفير وفك التشفير عبر الوسيط "
            "(MITM) وتخالف معايير الامتثال مثل PCI-DSS وSOC 2."
        ),
    },
    ("tls_deep_audit", "tls_san_hostname_mismatch"): {
        "ckb": (
            "وێبگەڕ و کڕیارەکانی TLS بڕوانامەی نەگونجاو لەگەڵ ناوی دۆمەین ڕەت دەکەنەوە، "
            "کە پەیوەندییەکان دەبڕێت و ناهێڵێت ناسنامەی سێرڤەر بە دروستی پشتڕاست بکرێتەوە."
        ),
        "ar": (
            "ترفض المتصفحات وعملاء TLS الشهادات غير المطابقة لاسم المضيف، ما يتسبب في تعطل "
            "الاتصالات وعجز المستخدمين عن التحقق الموثوق من هوية الخادم."
        ),
    },
    ("sensitive_exposure", "exposed_git_metadata"): {
        "ckb": (
            "کرانەوەی بوخچەی /.git ڕێگە بە هێرشبەران دەدات تەواوی کۆدی سەرچاوەی بەرنامە، "
            "مێژووی گۆڕانکارییەکان و کلیلە نهێنییە تۆمارکراوەکان لە کۆگای Git دابگرن."
        ),
        "ar": (
            "يتيح انكشاف مجلد /.git للمهاجمين إعادة بناء الشيفرة المصدرية الكاملة للتطبيق "
            "وسجل التعديلات واستخراج المفاتيح والأسرار التي سبق حفظها في المستودع."
        ),
    },
    ("sensitive_exposure", "exposed_dotenv_file"): {
        "ckb": (
            "پەڕگەی /.env زۆربەی کات کلیلەکانی API، زانیاری چوونەژوورەوەی بنکەدراوە و "
            "نهێنییەکانی واژۆکردنی تێدایە و کرانەوەی بۆ گشتی مەترسی دەستبەسەرداگرتن دروست دەکات."
        ),
        "ar": (
            "غالباً ما يحتوي ملف /.env على بيانات الاتصال بقاعدة البيانات ومفاتيح API وأسرار "
            "التوقيع، ما يجعل انكشافه للعامة خطراً حرجاً يؤدي إلى اختراق فوري للبنية التحتية."
        ),
    },
    ("sensitive_exposure", "exposed_spring_actuator_or_debug"): {
        "ckb": (
            "کرانەوەی خاڵەکانی /actuator/env یان /debug/pprof/ ڕێکخستنی ناوخۆیی سێرڤەر، "
            "زانیاری یادگە و تۆپۆلۆژیای خزمەتگوزارییەکان ئاشکرا دەکات و دەکرێت بۆ خاوکردنەوەی "
            "سێرڤەر یان دزینی کلیلە ژینگەییەکان بەکاربهێنرێت."
        ),
        "ar": (
            "يكشف توفر /actuator/env أو /debug/pprof/ للعامة إعدادات التشغيل الداخلية والخصائص "
            "البيئية ومعلومات الذاكرة، وقد يُستغل لاستخراج بيانات حساسة أو استنزاف موارد الخدمة."
        ),
    },
    ("sensitive_exposure", "exposed_phpinfo_page"): {
        "ckb": (
            "پەڕەی /phpinfo.php وەشانی وردی PHP، مۆدیوڵە چالاکەکان، ڕێڕەوی پەڕگەکان و "
            "ڕێکخستنی سێرڤەر ئاشکرا دەکات و دۆزینەوەی لاوازییەکان بۆ هێرشبەران خێراتر دەکات."
        ),
        "ar": (
            "تكشف صفحة /phpinfo.php إصدار PHP الدقيق والوحدات المحمّلة ومسارات الملفات الداخلية "
            "ومتغيرات البيئة، ما يسهّل على المهاجمين اختيار استغلالات موجهة بدقة ضد الخادم."
        ),
    },
    ("sensitive_exposure", "exposed_apache_server_status"): {
        "ckb": (
            "داشبۆردی /server-status دەکرێت ناونیشانی IPـی بەکارهێنەران و داواکارییە چالاکەکان "
            "پیشان بدات، کە نهێنی کڕیاران و تۆکنەکانی URL دەخاتە مەترسییەوە."
        ),
        "ar": (
            "قد تعرض لوحة /server-status عناوين IP للزوار والطلبات النشطة والروابط الداخلية "
            "الحيّة، ما يعرّض خصوصية المستخدمين والرموز المضمّنة في عناوين URL للانكشاف."
        ),
    },
    ("sensitive_exposure", "exposed_ds_store_file"): {
        "ckb": (
            "شیکردنەوەی پەڕگەی /.DS_Store ڕێگە بە هێرشبەران دەدات ناوی پەڕگە شاردراوەکان، "
            "پاشەکەوتەکان و بوخچە ناوخۆییەکانی ناو ڕووتی ماڵپەڕەکە بناسنەوە."
        ),
        "ar": (
            "يتيح تحليل ملف /.DS_Store للمهاجمين سرد أسماء الملفات المخفية ونسخ الاحتياط "
            "والمجلدات غير المفهرسة الموجودة داخل جذر الموقع."
        ),
    },
    ("web_app_surface", "CORS_MISCONFIG_REFLECTED_CREDENTIALS"): {
        "ckb": (
            "گەڕانەوەی Originـی دەرەکی لەگەڵ Access-Control-Allow-Credentials: true ڕێگە بە "
            "هەر ماڵپەڕێکی زیانبەخش دەدات داواکاری بە ناوی بەکارهێنەری چوونەژوورەوە بنێرێت "
            "و داتای هەستیاری هەژمارەکە بخوێنێتەوە."
        ),
        "ar": (
            "يتيح عكس مصدر Origin غير موثوق مع Access-Control-Allow-Credentials: true لأي موقع "
            "خارجي إرسال طلبات مصادق عليها نيابةً عن المستخدم وقراءة بيانات حسابه الحساسة."
        ),
    },
    ("web_app_surface", "CORS_WILDCARD_API_ENDPOINT"): {
        "ckb": (
            "ڕێگەپێدانی گشتی (*) لەسەر خاڵەکانی JSON API ڕێگە بە سکریپتی هەموو ماڵپەڕێک دەدات "
            "وەڵامەکانی API بخوێنێتەوە و مەترسی دزەپێکردنی زانیاری ناوخۆیی زیاد دەکات."
        ),
        "ar": (
            "تسمح سياسة CORS المفتوحة (*) على نقاط JSON API لأي موقع خارجي بقراءة استجابات "
            "الواجهة البرمجية، ما يزيد خطر تسرب البيانات غير العامة."
        ),
    },
    ("web_app_surface", "COOKIE_SECURITY_FLAGS_MISSING"): {
        "ckb": (
            "نەبوونی HttpOnly یان Secure یان SameSite لەسەر کووکی دانیشتن مەترسی دزینی دانیشتن "
            "بە هێرشی XSS یان گوێگرتنی تۆڕ و هێرشی CSRF لەسەر بەکارهێنەران دروست دەکات."
        ),
        "ar": (
            "يُعرّض غياب HttpOnly أو Secure أو SameSite ملفات تعريف الارتباط للسرقة عبر هجمات "
            "XSS أو الاعتراض عبر الشبكات غير المشفرة أو استغلال هجمات CSRF."
        ),
    },
    ("web_app_surface", "CSP_WEAK_DIRECTIVES"): {
        "ckb": (
            "بوونی 'unsafe-inline' یان 'unsafe-eval' یان نەبوونی object-src 'none' و "
            "frame-ancestors پاراستنی CSP دژی جێبەجێکردنی سکریپتی زیانبەخش و "
            "Clickjacking لاواز دەکات."
        ),
        "ar": (
            "تُضعف التوجيهات مثل 'unsafe-inline' أو 'unsafe-eval' أو غياب object-src 'none' "
            "وframe-ancestors فاعلية سياسة CSP ضد هجمات XSS وClickjacking."
        ),
    },
    ("web_app_surface", "API_DOCS_OR_GRAPHQL_EXPOSED"): {
        "ckb": (
            "ئاشکرابوونی بەڵگەنامەی Swagger/OpenAPI یان کۆنسۆڵی GraphQL نەخشەی تەواوی خاڵەکانی "
            "API و پارامیتەرەکان دەداتە هێرشبەران و دۆزینەوەی کەلێنەکان زۆر خێراتر دەکات."
        ),
        "ar": (
            "يكشف نشر وثائق Swagger/OpenAPI أو واجهة GraphQL للعامة جميع نقاط النهاية والمعاملات "
            "للمهاجمين، ما يسرّع استكشاف الثغرات ومحاولة تجاوز الصلاحيات."
        ),
    },
    ("web_app_surface", "INSECURE_FORM_OR_MIXED_CONTENT"): {
        "ckb": (
            "ناردنی فۆرمی وشەی نهێنی لەسەر HTTP یان بارکردنی سکریپتی HTTP لەناو پەڕەی HTTPS "
            "ڕێگە بە هێرشبەری تۆڕ دەدات وشەی نهێنی بپچڕێنێت یان کۆدی زیانبەخش بخاتە ناو پەڕەکە."
        ),
        "ar": (
            "يسمح عرض نماذج كلمات المرور عبر HTTP أو تحميل سكربتات HTTP داخل صفحات HTTPS "
            "لمهاجمي الشبكة باعتراض بيانات الدخول أو حقن شيفرات خبيثة في المتصفح."
        ),
    },
    ("web_app_surface", "SENSITIVE_HTML_COMMENT_OR_SOURCEMAP"): {
        "ckb": (
            "پەڕگەی .js.map کۆدی سەرچاوەی ئەسڵی فرۆنتئێند ئاشکرا دەکات و کۆمێنتە هەستیارەکانی "
            "HTML زانیاری ناوخۆیی و ناونیشانی شاراوە دەدەنە هێرشبەران."
        ),
        "ar": (
            "تُمكّن ملفات .js.map المكشوفة المهاجمين من إعادة بناء الشيفرة المصدرية للواجهة "
            "الأمامية، بينما تكشف تعليقات HTML الحساسة مسارات داخلية وتفاصيل تطوير غير مقصودة."
        ),
    },
    ("web_app_surface", "OPEN_DIRECTORY_LISTING_EXPOSED"): {
        "ckb": (
            "لیستی کراوەی فۆڵدەر ڕێگە بە سەردانکەرانی بێ مۆڵەت دەدات هەموو پەڕگە شاراوەکان، "
            "کلیلەکانی کۆدکردن، یان پاشەکەوتەکان ببینن و دایانبەزێنن."
        ),
        "ar": (
            "تتيح فهرسة المجلدات المفتوحة للمهاجمين استعراض وتنزيل الملفات الحساسة والنسخ "
            "الاحتياطية ومفاتيح التشفير والسجلات المخزّنة داخل الدليل المكشوف."
        ),
    },
    ("sensitive_exposure", "PROMETHEUS_METRICS_EXPOSED"): {
        "ckb": (
            "ئاشکرابوونی /metricsـی Prometheus زانیاری وردی ناوخۆیی وەک ناوی خاڵەکانی API، "
            "بەکارهێنانی یادگە و وەشانی سیستەم دەداتە هێرشبەران لە قۆناغی کۆکردنەوەی زانیاریدا."
        ),
        "ar": (
            "يكشف وصول غير المصادق عليهم إلى مقاييس Prometheus عن بنية الخدمات الداخلية "
            "ومسارات التطبيق وإصدارات التشغيل ومؤشرات الأداء بما يساعد في الاستطلاع."
        ),
    },
    ("passive_http_hygiene", "MISSING_REFERRER_POLICY"): {
        "ckb": (
            "بەبێ Referrer-Policy، وێبگەڕەکان دەکرێت ناونیشانی تەواوی ناوخۆیی یان پارامیتەرە "
            "هەستیارەکانی URL لە هێدەری Referer بنێرن بۆ ماڵپەڕە دەرەکییەکان."
        ),
        "ar": (
            "بدون ترويسة Referrer-Policy مقيّدة قد تسرّب المتصفحات المسارات الداخلية ومعاملات "
            "الروابط الحساسة ضمن ترويسة Referer إلى مواقع خارجية."
        ),
    },
    ("passive_http_hygiene", "MISSING_PERMISSIONS_POLICY"): {
        "ckb": (
            "ئەم تێبینییە زانیارییە و بە تەنیا هەڕەشەی ڕاستەوخۆ نییە، بەڵام دانانی "
            "Permissions-Policy چینێکی زیادەی بەرگری دروست دەکات دژی بەکارهێنانی کامێرا یان "
            "شوێنپێ لە لایەن سکریپتی دەرەکییەوە."
        ),
        "ar": (
            "تُعد هذه الملاحظة معلوماتية لتحسين الدفاع بالعمق، إذ يحدّ تفعيل Permissions-Policy "
            "من وصول الإطارات المضمّنة والسكربتات الخارجية إلى واجهات المتصفح الحساسة."
        ),
    },
}


def _generic_localized_risk(lang: ReportLanguage, severity: str, asset_value: str) -> str:
    if lang == "ckb":
        if severity == "info":
            return (
                f"ئەم تێبینییە زانیارییە لەسەر {asset_value} یارمەتی باشترکردنی پاکوخاوێنی "
                "ئاسایش و بینینی ڕووبەری هێرش دەدات و کێشەیەکی ڕاستەوخۆی هاککردن نییە."
            )[:500]
        if severity == "low":
            return (
                f"ئەم کێشە نزمە لەسەر {asset_value} دەکرێت زانیاری زیادە بداتە هێرشبەران "
                "لە کاتی کۆکردنەوەی زانیاری یان چینەکانی بەرگری کەمێک لاواز بکات."
            )[:500]
        return (
            f"چارەسەرنەکردنی ئەم کێشەیە لەسەر {asset_value} ڕووبەری هێرش فراوانتر دەکات "
            "و مەترسی کاریگەری نەرێنی لەسەر ئاسایشی خزمەتگوزارییەکان زیاد دەکات."
        )[:500]

    # Arabic (ar)
    if severity == "info":
        return (
            f"تساعد هذه الملاحظة المعلوماتية على {asset_value} في تحسين الممارسات الأمنية "
            "ووضوح سطح الهجوم ولا تمثل بحد ذاتها ثغرة استغلال مباشر."
        )[:500]
    if severity == "low":
        return (
            f"قد تساعد هذه الملاحظة منخفضة الخطورة على {asset_value} المهاجمين في مرحلة "
            "الاستطلاع أو تُضعف إحدى طبقات الدفاع بالعمق."
        )[:500]
    return (
        f"يؤدي عدم معالجة هذه المشكلة على {asset_value} إلى توسيع سطح الهجوم وزيادة "
        "المخاطر التشغيلية والأمنية على الخدمة."
    )[:500]


def _build_localized_copy(
    inp: AITriageInput,
    template: _FallbackTemplate | None,
) -> _LocalizedCopy:
    lang = inp.report_language
    sev_label = _LOCALIZED_SEVERITY[lang].get(inp.severity, inp.severity)
    check_key = (inp.plugin_id, inp.check_id)
    localized_title = _LOCALIZED_CHECK_TITLES.get(check_key, {}).get(
        lang,
        inp.title,
    )
    localized_risk = _LOCALIZED_BUSINESS_RISK.get(check_key, {}).get(lang)
    cwe_suffix = f" ({inp.cwe_id})" if inp.cwe_id else ""

    if lang == "ckb":
        summary = (
            f"پشکنەری ئاسایشی {inp.plugin_id} ئەم کێشەیەی دۆزییەوە: {localized_title}{cwe_suffix} "
            f"لە ناونیشانی {inp.location} بە پلەی {sev_label}."
        )[:600]
        risk = (
            localized_risk
            if localized_risk is not None
            else _generic_localized_risk("ckb", inp.severity, inp.asset_value)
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
        localized_risk
        if localized_risk is not None
        else _generic_localized_risk("ar", inp.severity, inp.asset_value)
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
            language=inp.report_language,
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
            language=inp.report_language,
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
        language=inp.report_language,
    )
