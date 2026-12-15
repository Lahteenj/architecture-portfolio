# Contact form Worker

A Cloudflare Worker that takes a message from the portfolio site's contact form and e-mails it to the owner.
The owner's address lives only in a Worker secret: it never appears on the site, in this repository, or in a response.

```
Browser (site/)                       Cloudflare Worker (this folder)                 Cloudflare Email Service
  form + Turnstile widget  --POST-->   origin allowlist, size limit, rate limit,  -->  plain-text mail to CONTACT_TO
  JSON, no cookies                     honeypot, validation, Turnstile siteverify       reply-to = visitor
```

## Why it is built this way

| Threat | Control | Where |
|---|---|---|
| Address harvesting | Recipient only in a secret; site shows a form, not an address | `CONTACT_TO` secret |
| Spam bots | Turnstile verified server-side (hostname and action checked), plus a honeypot that returns a fake success | `verifyTurnstile`, `validate` |
| Flooding / cost | 5 requests a minute per IP (Workers Rate Limiting), 16 KB body cap read before parsing | `RATE_LIMITER`, `readLimited` |
| Cross-site form posts (CSRF) | Exact `Origin` allowlist (custom domain only); JSON only, so every browser request needs a CORS preflight | `handle` |
| Mail header injection | No line breaks or control characters in name/e-mail; fixed subject prefix; sender pinned in the binding | `validate`, `wrangler.jsonc` |
| HTML / phishing in the mail | Plain text only, never HTML built from visitor input | `buildMail` |
| Information leaks | Short error codes only; logs carry the error code, never the message or addresses | `handle` |
| Fail-open | If Turnstile is unreachable or a secret is missing, nothing is sent | `verifyTurnstile`, `handle` |

The site adds a strict Content-Security-Policy (no inline script), HSTS and `frame-ancestors 'none'` in `site/_headers`.

On the free Workers plan Email Service delivers only to **verified destination addresses**. That is a feature here:
even a compromised Worker could only mail the owner.

## Run the tests

```
npm install
npm test          # 31 unit tests: CORS, methods, size, honeypot, validation, Turnstile fail-closed, rate limit, no leaks
npm run typecheck
```

## Deploy (owner steps)

1. **Email Service**: in the Cloudflare dashboard, onboard the sending domain to Email Service and keep the owner's
   address as a verified destination address. The sender in `wrangler.jsonc` must be on that domain.
2. **Turnstile**: create a widget (Turnstile, *Add widget*), mode *Managed*, hostnames = the site's hostnames.
   Put the **site key** in `site/index.html` (`data-sitekey`); it is public. Keep the **secret key** for step 3.
3. **Secrets**:
   ```
   npx wrangler login
   npx wrangler secret put CONTACT_TO        # the verified destination address
   npx wrangler secret put TURNSTILE_SECRET  # Turnstile secret key
   ```
4. **Origins**: `ALLOWED_ORIGINS` in `wrangler.jsonc` lists the exact site origins (custom domain and Pages URL).
   Turnstile hostnames are checked against the same list.
5. `npm run deploy`. Wrangler attaches the custom domain `contact.auroranorth.dev` (DNS record and certificate are created
   automatically because the zone is on Cloudflare). The `workers.dev` URL is disabled.

Local development: copy `.dev.vars.example` to `.dev.vars` (uses Cloudflare's public Turnstile testing keys) and run `npm run dev`.
