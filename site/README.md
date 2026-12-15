# Portfolio website

A static landing page for this repository, with a contact form backed by the [contact Worker](../contact-worker/).
No build step, no framework, no cookies, no analytics, no inline script.

## Hosting: Cloudflare Pages

Chosen over GitHub Pages because the domain, DNS, Turnstile, Email Service and the Worker all live in one
Cloudflare account, and because Pages honours the `_headers` file, so the site ships a strict
Content-Security-Policy, HSTS and anti-framing headers. GitHub Pages cannot set response headers.

Setup (once): Cloudflare dashboard → Workers & Pages → Create → Pages → *Connect to Git* → this repository.
Production branch `main`, framework preset *None*, build command empty, build output directory `site`.
Add the custom domain under the Pages project's *Custom domains* tab when it is chosen.

## Configure

| Setting | File | Value |
|---|---|---|
| Worker endpoint | `index.html` → `data-endpoint` | `https://<worker>.workers.dev/api/contact`, or `/api/contact` if the Worker is routed on the site's domain |
| Turnstile site key | `index.html` → `data-sitekey` | Public site key (the default is Cloudflare's testing key) |
| CSP `connect-src` | `_headers` | The Worker's origin (or `'self'` when routed on the same domain) |
