import { describe, expect, it, vi } from "vitest";
import { handle, parseOrigins, validate, buildMail, LIMITS, type Env } from "../src/index";

const ORIGIN = "https://portfolio.example.dev";

function makeEnv(overrides: Partial<Env> = {}) {
  const send = vi.fn(async () => ({ messageId: "m-1" }));
  const env: Env = {
    EMAIL: { send },
    ALLOWED_ORIGINS: `${ORIGIN}, https://other.example.dev/`,
    CONTACT_FROM: "contact@example.org",
    CONTACT_TO: "owner@example.org",
    TURNSTILE_SECRET: "test-secret",
    ...overrides,
  };
  return { env, send };
}

function turnstile(result: Record<string, unknown>) {
  return vi.fn(async () => new Response(JSON.stringify(result), { status: 200 }));
}
const PASS = { success: true, hostname: "portfolio.example.dev", action: "contact" };

const good = { name: "Ana Silva", email: "ana@example.com", message: "Hello, I would like to talk about a role.", token: "tok" };

function req(body: unknown, init: { method?: string; origin?: string | null; ctype?: string; path?: string } = {}) {
  const headers = new Headers();
  if (init.origin !== null) headers.set("Origin", init.origin ?? ORIGIN);
  headers.set("Content-Type", init.ctype ?? "application/json");
  headers.set("CF-Connecting-IP", "192.0.2.10");
  const method = init.method ?? "POST";
  return new Request(`https://worker.example.dev${init.path ?? "/api/contact"}`, {
    method,
    headers,
    body: method === "POST" ? (typeof body === "string" ? body : JSON.stringify(body)) : undefined,
  });
}

describe("parseOrigins", () => {
  it("keeps exact origins, strips trailing slash, drops junk", () => {
    expect([...parseOrigins(" https://a.dev/, http://localhost:8788 ,*, https://b.dev/path,")]).toEqual([
      "https://a.dev",
      "http://localhost:8788",
    ]);
  });
});

describe("validate", () => {
  it("accepts a normal message", () => {
    expect(validate(good).ok).toBe(true);
  });
  it("flags the honeypot", () => {
    const v = validate({ ...good, website: "http://spam" });
    expect(v.ok).toBe(false);
    expect(v.honeypot).toBe(true);
  });
  it.each([
    [{ ...good, name: "" }, "invalid_name"],
    [{ ...good, name: "x".repeat(LIMITS.name.max + 1) }, "invalid_name"],
    [{ ...good, name: "Eve\r\nBcc: victim@example.com" }, "invalid_name"],
    [{ ...good, email: "not-an-email" }, "invalid_email"],
    [{ ...good, email: "a@example.com\r\nBcc: x@example.com" }, "invalid_email"],
    [{ ...good, email: "<a@example.com>" }, "invalid_email"],
    [{ ...good, message: "short" }, "invalid_message"],
    [{ ...good, message: "x".repeat(LIMITS.message.max + 1) }, "invalid_message"],
    [{ ...good, message: "bell \u0007 character inside" }, "invalid_message"],
    [{ ...good, token: "" }, "missing_challenge"],
    [{ ...good, name: 42 }, "invalid_name"],
    [[], "invalid_body"],
    [null, "invalid_body"],
  ])("rejects %#", (input, error) => {
    const v = validate(input);
    expect(v.ok).toBe(false);
    if (!v.ok) expect(v.error).toBe(error);
  });
});

describe("buildMail", () => {
  it("sends plain text to the configured owner with reply-to the visitor", () => {
    const { env } = makeEnv();
    const m = buildMail(good, env, { origin: ORIGIN });
    expect(m.to).toBe("owner@example.org");
    expect(m.replyTo).toEqual({ email: good.email, name: good.name });
    expect(m).not.toHaveProperty("html");
    expect(m.text).toContain(good.message);
  });
});

describe("handle", () => {
  it("sends mail on a valid request", async () => {
    const { env, send } = makeEnv();
    const res = await handle(req(good), env, turnstile(PASS));
    expect(res.status).toBe(200);
    expect(res.headers.get("Access-Control-Allow-Origin")).toBe(ORIGIN);
    expect(send).toHaveBeenCalledOnce();
  });

  it("answers preflight only for allowed origins", async () => {
    const { env } = makeEnv();
    const ok = await handle(req(null, { method: "OPTIONS" }), env);
    expect(ok.status).toBe(204);
    expect(ok.headers.get("Access-Control-Allow-Methods")).toBe("POST, OPTIONS");
    const bad = await handle(req(null, { method: "OPTIONS", origin: "https://evil.example" }), env);
    expect(bad.status).toBe(403);
    expect(bad.headers.get("Access-Control-Allow-Origin")).toBeNull();
  });

  it("rejects unknown or missing origin", async () => {
    const { env, send } = makeEnv();
    expect((await handle(req(good, { origin: "https://evil.example" }), env, turnstile(PASS))).status).toBe(403);
    expect((await handle(req(good, { origin: null }), env, turnstile(PASS))).status).toBe(403);
    expect(send).not.toHaveBeenCalled();
  });

  it("rejects other methods, paths and content types", async () => {
    const { env } = makeEnv();
    expect((await handle(req(null, { method: "GET" }), env)).status).toBe(405);
    expect((await handle(req(good, { path: "/" }), env)).status).toBe(404);
    expect((await handle(req(good, { ctype: "text/plain" }), env)).status).toBe(415);
    expect((await handle(req(good, { ctype: "application/x-www-form-urlencoded" }), env)).status).toBe(415);
  });

  it("rejects oversized and malformed bodies", async () => {
    const { env } = makeEnv();
    const big = { ...good, message: "x".repeat(LIMITS.bodyBytes) };
    expect((await handle(req(big), env)).status).toBe(413);
    expect((await handle(req("{not json"), env)).status).toBe(400);
  });

  it("fakes success for the honeypot and sends nothing", async () => {
    const { env, send } = makeEnv();
    const ts = turnstile(PASS);
    const res = await handle(req({ ...good, website: "x" }), env, ts);
    expect(res.status).toBe(200);
    expect(send).not.toHaveBeenCalled();
    expect(ts).not.toHaveBeenCalled();
  });

  it.each([
    [{ success: false }],
    [{ success: true, hostname: "evil.example", action: "contact" }],
    [{ success: true, hostname: "portfolio.example.dev", action: "login" }],
    [{ success: true }],
  ])("fails closed on a bad Turnstile result %#", async (result) => {
    const { env, send } = makeEnv();
    const res = await handle(req(good), env, turnstile(result));
    expect(res.status).toBe(403);
    expect(send).not.toHaveBeenCalled();
  });

  it("fails closed when Turnstile is unreachable", async () => {
    const { env, send } = makeEnv();
    const down = vi.fn(async () => { throw new Error("network"); });
    expect((await handle(req(good), env, down)).status).toBe(403);
    expect(send).not.toHaveBeenCalled();
  });

  it("honours the rate limiter", async () => {
    const { env, send } = makeEnv({ RATE_LIMITER: { limit: async () => ({ success: false }) } });
    const res = await handle(req(good), env, turnstile(PASS));
    expect(res.status).toBe(429);
    expect(send).not.toHaveBeenCalled();
  });

  it("refuses to run without secrets", async () => {
    const { env } = makeEnv({ CONTACT_TO: "" });
    expect((await handle(req(good), env, turnstile(PASS))).status).toBe(500);
  });

  it("does not leak send errors to the client", async () => {
    const { env } = makeEnv();
    env.EMAIL.send = async () => { throw Object.assign(new Error("boom owner@example.org"), { code: "E_RATE_LIMIT_EXCEEDED" }); };
    const err = vi.spyOn(console, "error").mockImplementation(() => {});
    const res = await handle(req(good), env, turnstile(PASS));
    expect(res.status).toBe(502);
    expect(await res.text()).not.toContain("owner@");
    expect(err.mock.calls.flat().join(" ")).not.toContain("owner@");
    err.mockRestore();
  });
});
