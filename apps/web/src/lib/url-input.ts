/**
 * Clean pasted URLs (e.g. "https://rudaw.net/" or "rudaw.net/kurdish") into bare
 * lowercase hostnames for friendlier UX, while leaving malformed/malicious strings
 * untouched so the backend's strict RFC 7807 validator rejects them explicitly.
 */
export function extractHostnameInput(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) return "";

  // Preserve inputs with whitespace, credentials, or shell metacharacters intact
  // so the backend returns a strict RFC 7807 422 Invalid Hostname error.
  if (/[\s;|&$`\\'"<>()@]/.test(trimmed)) {
    return trimmed;
  }

  const hasHttpScheme = /^https?:\/\//i.test(trimmed);
  const hasPathOrQuery = !trimmed.includes("://") && /[/?#]/.test(trimmed);

  if (!hasHttpScheme && !hasPathOrQuery) {
    return trimmed;
  }

  try {
    const candidate = hasHttpScheme ? trimmed : `https://${trimmed}`;
    const parsed = new URL(candidate);
    if (parsed.username || parsed.password) {
      return trimmed;
    }
    const cleanedHost = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!cleanedHost || !/^[a-z0-9.-]+$/.test(cleanedHost)) {
      return trimmed;
    }
    return cleanedHost;
  } catch {
    return trimmed;
  }
}
