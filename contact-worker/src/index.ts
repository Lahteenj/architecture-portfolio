/**
 * Portfolio contact form endpoint.
 *
 * One job: accept a contact message from the portfolio site and e-mail it to the owner,
 * so the owner's address never appears on the site or in this repository.
 *
 * Controls, in the order a request meets them:
 *   1. Route and method: POST /api/contact only (plus CORS preflight). Everything else 404/405.
 *   2. Origin allowlist: the browser Origin header must be in ALLOWED_ORIGINS.
 *   3. Content-Type must be application/json, which forces a CORS preflight (no form-post CSRF).
 *   4. Size limit on the raw body, read before parsing.
 *   5. Rate limit per client IP (Workers Rate Limiting binding, if bound).
 *   6. Honeypot field: bots that fill it get a fake success and nothing is sent.
 *   7. Input validation: types, lengths, no control characters in header-bound fields.
 *   8. Cloudflare Turnstile verified server-side, including hostname and action.
 *   9. Mail sent as plain text only (no HTML rendering of visitor input), recipient from a secret.
 *
 * Responses never echo visitor input and never reveal which check failed beyond a short code.
 */

export interface Env {
  EMAIL: SendEmail;
  RATE_LIMITER?: RateLimit;
  /** Comma-separated list of exact origins, e.g. "https://example.dev,https://www.example.dev". */
  ALLOWED_ORIGINS: string;
  /** Sender address on a domain onboarded to Cloudflare Email Service. */
  CONTACT_FROM: string;
  /** Secret: owner's address. Must be a verified destination address on the free plan. */
  CONTACT_TO: string;
  /** Wrangler secret: the Turnstile server-side key. */
  TURNSTILE_SECRET: string;
  /** Optional: hostnames Turnstile may report. Defaults to the hostnames of ALLOWED_ORIGINS.
   *  Only for local dev with Cloudflare's testing keys, which report "example.com". */
  TURNSTILE_HOSTNAMES?: string;
}

// Minimal shapes of the runtime bindings, so the file type-checks without generated types.
export interface SendEmail {
  send(message: {
    to: string;
    from: string | { email: string; name: string };
    subject: string;
    text?: string;
    html?: string;
    replyTo?: string | { email: string; name: string };
  }): Promise<{ messageId: string }>;
}
export interface RateLimit {
  limit(options: { key: string }): Promise<{ success: boolean }>;
}

export const LIMITS = {
  bodyBytes: 16 * 1024,
  name: { min: 1, max: 100 },
  email: { max: 254 },
  message: { min: 10, max: 5000 },
  token: { max: 2048 },
} as const;

const ROUTE = "/api/contact";
const TURNSTILE_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
const TURNSTILE_ACTION = "contact";

export interface ContactInput {
  name: string;
  email: string;
  message: string;
  token: string;
}

type Result<T> = { ok: true; value: T } | { ok: false; error: string };

// Control characters other than tab, newline, carriage return.
const CONTROL = /[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/;
// Line breaks are forbidden in fields that end up in mail headers (subject, reply-to).
const LINE_BREAK = /[\r\n\u2028\u2029]/;
// Deliberately simple: one @, no spaces, a dot in the domain. The real check is the reply.
const EMAIL = /^[^\s@<>()",;:\\[\]]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+$/;

export function parseOrigins(value: string | undefined): Set<string> {
  return new Set(
    (value ?? "")
      .split(",")
      .map((s) => s.trim().replace(/\/+$/, ""))
      .filter((s) => /^https?:\/\/[^/\s]+$/.test(s)),
  );
}

export function validate(body: unknown): Result<ContactInput> & { honeypot?: boolean } {
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    return { ok: false, error: "invalid_body" };
  }
  const b = body as Record<string, unknown>;

  // Honeypot: a field hidden from people. Any value means a bot.
  if (b.website !== undefined && b.website !== "") {
    return { ok: false, error: "honeypot", honeypot: true };
  }

  const str = (v: unknown) => (typeof v === "string" ? v.normalize("NFC").trim() : null);
  const name = str(b.name);
  const email = str(b.email);
  const message = str(b.message);
  const token = str(b.token);

  if (name === null || name.length < LIMITS.name.min || name.length > LIMITS.name.max
      || CONTROL.test(name) || LINE_BREAK.test(name)) {
    return { ok: false, error: "invalid_name" };
  }
  if (email === null || email.length > LIMITS.email.max || !EMAIL.test(email)) {
    return { ok: false, error: "invalid_email" };
  }
  if (message === null || message.length < LIMITS.message.min || message.length > LIMITS.message.max
      || CONTROL.test(message)) {
    return { ok: false, error: "invalid_message" };
  }
  if (token === null || token.length === 0 || token.length > LIMITS.token.max) {
    return { ok: false, error: "missing_challenge" };
  }
  return { ok: true, value: { name, email, message, token } };
}

export async function verifyTurnstile(
  token: string,
  secret: string,
  ip: string | null,
  allowedHosts: Set<string>,
  fetchImpl: typeof fetch = fetch,
): Promise<boolean> {
  const form = new FormData();
  form.append("secret", secret);
  form.append("response", token);
  if (ip) form.append("remoteip", ip);
  form.append("idempotency_key", crypto.randomUUID());

  let data: { success?: boolean; hostname?: string; action?: string };
  try {
    const res = await fetchImpl(TURNSTILE_URL, { method: "POST", body: form });
    if (!res.ok) return false;
    data = await res.json();
  } catch {
    return false; // fail closed
  }
  if (data.success !== true) return false;
  if (!data.hostname || !allowedHosts.has(data.hostname)) return false;
  if (data.action && data.action !== TURNSTILE_ACTION) return false;
  return true;
}

export function buildMail(input: ContactInput, env: Env, meta: { origin: string; country?: string }) {
  const lines = [
    `Name:    ${input.name}`,
    `E-mail:  ${input.email}`,
    `Origin:  ${meta.origin}`,
    meta.country ? `Country: ${meta.country}` : null,
    `Time:    ${new Date().toISOString()}`,
    "",
    input.message,
    "",
    "--",
    "Sent by the portfolio contact form. Reply goes to the visitor.",
  ].filter((l) => l !== null);
  return {
    to: env.CONTACT_TO,
    from: { email: env.CONTACT_FROM, name: "Portfolio contact form" },
    replyTo: { email: input.email, name: input.name },
    subject: `Portfolio contact: ${input.name}`.slice(0, 150),
    text: lines.join("\n"),
  };
}

function json(status: number, body: Record<string, unknown>, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json; charset=utf-8",
      "Cache-Control": "no-store",
      "X-Content-Type-Options": "nosniff",
      ...headers,
    },
  });
}

function corsHeaders(origin: string): Record<string, string> {
  return {
    "Access-Control-Allow-Origin": origin,
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type",
    "Access-Control-Max-Age": "600",
    Vary: "Origin",
  };
}

async function readLimited(request: Request, max: number): Promise<string | null> {
  const declared = Number(request.headers.get("Content-Length") ?? "0");
  if (declared > max) return null;
  if (!request.body) return "";
  const reader = request.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > max) {
      await reader.cancel();
      return null;
    }
    chunks.push(value);
  }
  const buf = new Uint8Array(total);
  let off = 0;
  for (const c of chunks) { buf.set(c, off); off += c.byteLength; }
  return new TextDecoder("utf-8", { fatal: false }).decode(buf);
}

export async function handle(request: Request, env: Env, fetchImpl: typeof fetch = fetch): Promise<Response> {
  const url = new URL(request.url);
  if (url.pathname !== ROUTE) return json(404, { ok: false, error: "not_found" });

  const allowed = parseOrigins(env.ALLOWED_ORIGINS);
  const origin = request.headers.get("Origin") ?? "";
  if (!allowed.has(origin)) return json(403, { ok: false, error: "origin_not_allowed" });
  const cors = corsHeaders(origin);

  if (request.method === "OPTIONS") return new Response(null, { status: 204, headers: cors });
  if (request.method !== "POST") return json(405, { ok: false, error: "method_not_allowed" }, { ...cors, Allow: "POST, OPTIONS" });

  const ctype = (request.headers.get("Content-Type") ?? "").split(";")[0].trim().toLowerCase();
  if (ctype !== "application/json") return json(415, { ok: false, error: "unsupported_media_type" }, cors);

  const ip = request.headers.get("CF-Connecting-IP");
  if (env.RATE_LIMITER) {
    const { success } = await env.RATE_LIMITER.limit({ key: `contact:${ip ?? "unknown"}` });
    if (!success) return json(429, { ok: false, error: "rate_limited" }, { ...cors, "Retry-After": "60" });
  }

  const raw = await readLimited(request, LIMITS.bodyBytes);
  if (raw === null) return json(413, { ok: false, error: "too_large" }, cors);
  let body: unknown;
  try { body = JSON.parse(raw); } catch { return json(400, { ok: false, error: "invalid_json" }, cors); }

  const v = validate(body);
  if (!v.ok) {
    if (v.honeypot) return json(200, { ok: true }, cors); // look like success; send nothing
    return json(400, { ok: false, error: v.error }, cors);
  }

  if (!env.TURNSTILE_SECRET || !env.CONTACT_TO || !env.CONTACT_FROM) {
    console.error("contact: missing configuration");
    return json(500, { ok: false, error: "not_configured" }, cors);
  }

  const hosts = env.TURNSTILE_HOSTNAMES
    ? new Set(env.TURNSTILE_HOSTNAMES.split(",").map((h) => h.trim()).filter(Boolean))
    : new Set([...allowed].map((o) => new URL(o).hostname));
  if (!(await verifyTurnstile(v.value.token, env.TURNSTILE_SECRET, ip, hosts, fetchImpl))) {
    return json(403, { ok: false, error: "challenge_failed" }, cors);
  }

  const country = (request as Request & { cf?: { country?: string } }).cf?.country;
  try {
    await env.EMAIL.send(buildMail(v.value, env, { origin, country }));
  } catch (e) {
    // Log the error code only; never the visitor's message or address.
    const code = (e as { code?: string }).code ?? (e instanceof TypeError ? "TypeError" : "unknown");
    console.error(`contact: send failed (${code})`);
    return json(502, { ok: false, error: "send_failed" }, cors);
  }
  return json(200, { ok: true }, cors);
}

export default {
  fetch(request: Request, env: Env): Promise<Response> {
    return handle(request, env);
  },
};
