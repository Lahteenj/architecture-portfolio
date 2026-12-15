// Contact form: renders Turnstile, validates locally, posts JSON to the contact Worker.
// No inline script, so the page can run under a strict Content-Security-Policy.
(function () {
  "use strict";
  const form = document.getElementById("contact-form");
  if (!form) return;
  const status = document.getElementById("cf-status");
  const submit = document.getElementById("cf-submit");
  const endpoint = form.dataset.endpoint;
  let widgetId = null;

  const MESSAGES = {
    invalid_name: "Please enter your name (up to 100 characters).",
    invalid_email: "Please enter a valid e-mail address.",
    invalid_message: "Please write a message of 10 to 5000 characters.",
    missing_challenge: "Please complete the spam check.",
    challenge_failed: "The spam check failed. Please try again.",
    rate_limited: "Too many messages. Please wait a minute and try again.",
    too_large: "The message is too long.",
  };

  function show(text, kind) {
    status.textContent = text;
    status.className = "status" + (kind ? " " + kind : "");
  }

  function renderTurnstile() {
    if (!window.turnstile || widgetId !== null) return;
    if (!form.dataset.sitekey || form.dataset.sitekey.indexOf("REPLACE_") === 0) {
      show("The contact form is not configured yet.", "error");
      submit.disabled = true;
      return;
    }
    widgetId = window.turnstile.render("#turnstile", {
      sitekey: form.dataset.sitekey,
      action: "contact",
      theme: "dark",
    });
  }
  // api.js loads async; poll briefly until it is ready.
  const timer = setInterval(function () {
    if (window.turnstile) { clearInterval(timer); renderTurnstile(); }
  }, 200);
  setTimeout(function () { clearInterval(timer); }, 15000);

  form.addEventListener("submit", async function (ev) {
    ev.preventDefault();
    if (!form.checkValidity()) {
      form.reportValidity();
      return;
    }
    const data = new FormData(form);
    const token = widgetId !== null ? window.turnstile.getResponse(widgetId) : "";
    if (!token) { show(MESSAGES.missing_challenge, "error"); return; }

    const payload = {
      name: String(data.get("name") || ""),
      email: String(data.get("email") || ""),
      message: String(data.get("message") || ""),
      website: String(data.get("website") || ""),
      token: token,
    };

    submit.disabled = true;
    show("Sending…");
    try {
      const res = await fetch(endpoint, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
        credentials: "omit",
        referrerPolicy: "strict-origin",
      });
      const out = await res.json().catch(function () { return {}; });
      if (res.ok && out.ok) {
        form.reset();
        show("Thank you. Your message was sent.", "ok");
      } else {
        show(MESSAGES[out.error] || "Sorry, the message could not be sent. Please try again later.", "error");
      }
    } catch (e) {
      show("Network error. Please try again later.", "error");
    } finally {
      submit.disabled = false;
      if (widgetId !== null) window.turnstile.reset(widgetId);
    }
  });
})();
