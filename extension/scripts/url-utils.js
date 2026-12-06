/**
 * SentinelAI URL Parsing, Protocol Filtering & Sanitization Utilities.
 */

const UNSUPPORTED_PREFIXES = [
  "chrome://",
  "chrome-extension://",
  "edge://",
  "about:",
  "view-source:",
  "devtools://",
  "file://",
  "data:",
  "blob:",
  "javascript:",
];

/**
 * Return true only for supported HTTP/HTTPS web URLs with a valid hostname.
 */
export function isSupportedHttpUrl(rawUrl) {
  if (!rawUrl || typeof rawUrl !== "string") return false;
  const trimmed = rawUrl.trim();
  const lower = trimmed.toLowerCase();
  if (UNSUPPORTED_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    return false;
  }
  try {
    const parsed = new URL(trimmed);
    return (parsed.protocol === "http:" || parsed.protocol === "https:") && Boolean(parsed.hostname);
  } catch {
    return false;
  }
}

/**
 * Normalize raw user input (adds https:// if user typed a bare domain like example.com).
 */
export function normalizeUserInputUrl(rawInput) {
  const trimmed = (rawInput || "").trim();
  if (!trimmed) return "";
  if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(trimmed)) {
    return trimmed;
  }
  return `https://${trimmed}`;
}

export function extractDomain(rawUrl) {
  try {
    return new URL(rawUrl).hostname.toLowerCase();
  } catch {
    return "";
  }
}

/**
 * Strip query parameters and hash fragments to protect tokens/PII in storage/cache keys.
 */
export function sanitizeUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.protocol}//${parsed.host}${parsed.pathname || "/"}`;
  } catch {
    return rawUrl || "";
  }
}

export function buildCacheKey(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return `${parsed.protocol}//${parsed.host.toLowerCase()}${parsed.pathname || "/"}`;
  } catch {
    return (rawUrl || "").toLowerCase();
  }
}

/**
 * Return true for loopback / local development URLs or the configured SentinelAI backend itself,
 * so automatic scanning never interferes with or blocks local/backend pages.
 */
export function isLocalOrBackendUrl(rawUrl, backendUrl = "") {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname.toLowerCase();
    if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]" || host.endsWith(".local")) {
      return true;
    }
    if (backendUrl) {
      const bParsed = new URL(backendUrl);
      if (parsed.origin === bParsed.origin) {
        return true;
      }
    }
    return false;
  } catch {
    return false;
  }
}
