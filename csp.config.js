/**
 * Single source of truth for the Content-Security-Policy.
 *
 * Consumed by:
 *   - vite.config.js        → injects the meta-tag form into built HTML
 *   - scripts/gen-headers.mjs → regenerates netlify.toml + vercel.json (`npm run headers`)
 *
 * Keeping one list means the meta tag and the HTTP headers cannot drift apart.
 */

/** The only host the app contacts without the user asking: the CISA KEV catalog. */
export const KEV_ORIGIN = "https://raw.githubusercontent.com";

/**
 * @param {string} proxyUrl  VITE_AI_PROXY_URL / VITE_CLAUDE_PROXY_URL, or "" when AI features are off.
 * @param {{ forMeta?: boolean }} opts
 */
export function buildCsp(proxyUrl = "", { forMeta = false } = {}) {
  const connect = ["'self'", KEV_ORIGIN];
  const url = String(proxyUrl || "").trim();
  if (url) {
    let origin;
    try { origin = new URL(url).origin; }
    catch { throw new Error(`Proxy URL is not a valid absolute URL: ${url}`); }
    connect.push(origin);
  }

  const directives = [
    "default-src 'none'",
    "script-src 'self'",
    // Zero third-party font CDNs: visitors never leak their IP to fonts.googleapis.com on load.
    "style-src 'self' 'unsafe-inline'",
    "font-src 'self'",
    "img-src 'self' data:",
    `connect-src ${connect.join(" ")}`,
    "base-uri 'none'",
    "form-action 'none'",
    "frame-ancestors 'none'",
    "object-src 'none'",
    "manifest-src 'self'",
    "upgrade-insecure-requests",
  ];

  return directives
    .filter((d) => !(forMeta && d.startsWith("frame-ancestors")))
    .join("; ");
}

/** Security headers applied to every response by the host configs. */
export const SECURITY_HEADERS = (csp) => ({
  "Content-Security-Policy": csp,
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "Referrer-Policy": "no-referrer",
  "Cross-Origin-Opener-Policy": "same-origin",
  "Cross-Origin-Resource-Policy": "same-origin",
  "Permissions-Policy":
    "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=(), interest-cohort=()",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
});
