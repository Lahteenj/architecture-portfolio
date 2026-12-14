/* Tessera UI. Everything that comes from logs (domains, names, threat titles) is untrusted:
   it is only ever inserted through esc() or textContent. */
"use strict";

const $ = (s, el = document) => el.querySelector(s);
const $$ = (s, el = document) => [...el.querySelectorAll(s)];
const esc = (v) => String(v ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtBytes = (n) => n < 1024 ? `${n} B` : n < 1048576 ? `${(n / 1024).toFixed(1)} KB` : n < 1073741824 ? `${(n / 1048576).toFixed(1)} MB` : `${(n / 1073741824).toFixed(2)} GB`;
const fmtTime = (ts) => { const d = new Date(ts * 1000); const today = new Date().toDateString() === d.toDateString();
  return today ? d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" }) : d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }); };
const ago = (ts) => { const s = Date.now() / 1000 - ts; return s < 90 ? "just now" : s < 5400 ? `${Math.round(s / 60)} min ago` : s < 172800 ? `${Math.round(s / 3600)} h ago` : `${Math.round(s / 86400)} d ago`; };

const state = { snap: null, nodes: {}, tagFilter: null, search: "", sort: { k: "count", asc: false }, evSev: "all", evSrc: "all", proposal: "",
  obKind: "all", obStatus: "pending", obOpen: {} };
let cy = null, timer = null;
window.tessera = { get cy() { return cy; }, state };  // for debugging in the browser console

/* ---------------------------------------------------------------- api */
async function api(path, opts = {}) {
  const r = await fetch(path, { ...opts, headers: { "X-Tessera-Request": "1", "Content-Type": "text/plain", ...(opts.headers || {}) } });
  const text = await r.text();
  if (!r.ok) throw new Error(text.replace(/^\{"detail":"|"\}$/g, "") || r.statusText);
  return text;
}
function toast(msg) { const t = $("#toast"); t.textContent = msg; t.classList.add("show"); clearTimeout(toast._t); toast._t = setTimeout(() => t.classList.remove("show"), 2600); }

async function load() {
  const hours = $("#hours").value;
  try {
    state.snap = JSON.parse(await api(`/api/snapshot?hours=${hours}`, { method: "GET", headers: {} }));
  } catch (e) { toast(`Could not load: ${e.message}`); return; }
  state.nodes = Object.fromEntries(state.snap.nodes.map((n) => [n.id, n]));
  $("#mode").textContent = state.snap.policy_mode;
  const nStale = state.snap.nodes.filter((n) => n.stale).length;
  $("#stale").textContent = state.showStale ? "Hide stale" : `Stale (${nStale})`;
  $("#stale").style.display = nStale ? "" : "none";
  renderKpis(); renderMap(); renderFlows(); renderEvents(); renderTagMatrix(); renderVerdicts(); renderPerimeter(); renderPaths(); renderNoise(); renderTagbar(); renderVulns(); renderOnboarding();
  health();
}
async function health() {
  try {
    const h = JSON.parse(await api("/api/health", { method: "GET", headers: {} }));
    const item = (ok, label, title) => `<span title="${esc(title)}"><i class="${ok ? "ok" : "bad"}"></i>${label}</span>`;
    $("#health").innerHTML = item(h.docker_api, "Docker", h.error || "read-only Docker API") + item(h.zeek, "Zeek", "conn.log per bridge")
      + item(h.squid, "Squid", "egress access log") + item(h.paloalto, "Palo Alto", "export folder")
      + item(h.intel, "Intel", "threat feeds from tessera-intel") + item(h.scans, "Scans", "Trivy image reports")
      + item(h.paths && !state.snap?.paths?.stale, "Paths", "path probe in WSL (traces/latest.json)");
    const b = $("#banner");
    b.hidden = !!h.docker_api;
    b.textContent = h.docker_api ? "" : `Docker API not reachable (${h.error}). Containers cannot be named, so flows show as unknown IPs and verdicts are unreliable. Is tessera-docker-ro running?`;
  } catch { /* keep last */ }
}

/* ---------------------------------------------------------------- KPIs */
function renderKpis() {
  const s = state.snap.stats;
  const k = (go, v, l, cls = "", accent = "") => `<div class="kpi ${cls}" role="button" tabindex="0" data-go="${go}" style="--accent:${accent}" title="Show these">
    <div class="v">${esc(v)}</div><div class="l">${esc(l)}</div></div>`;
  $("#kpis").innerHTML =
    k("containers", s.containers + (s.ephemeral ? ` +${s.ephemeral}` : ""), s.ephemeral ? "containers (+ ephemeral)" : "containers", "", "rgba(124,140,255,.25)") +
    k("flows", s.flows.toLocaleString(), `sessions · ${s.edges} flow types`, "", "rgba(56,214,196,.22)") +
    k("violations", s.violations, "policy violations", s.violations ? "alert" : "good", "rgba(255,107,138,.25)") +
    k("denied", s.egress_denied, "egress denied (Squid)", s.egress_denied ? "warn" : "", "rgba(245,181,91,.22)") +
    k("firewall", s.panos_threats, `firewall threats · ${s.panos_records} records`, s.panos_threats ? "alert" : "", "rgba(177,140,255,.25)") +
    k("highplus", s.events_high, "high / critical events", s.events_high ? "alert" : "good", "rgba(255,138,76,.22)") +
    k("intel", s.intel_hits, state.snap.intel ? "malicious contacts" : "threat intel not loaded", s.intel_hits ? "alert" : state.snap.intel ? "good" : "", "rgba(255,77,109,.25)") +
    k("cves", s.kev_hits + s.vuln_critical_exposed, state.snap.scanned_images ? "exposed critical / exploited CVEs" : "no image scans yet",
      (s.kev_hits + s.vuln_critical_exposed) ? "alert" : state.snap.scanned_images ? "good" : "", "rgba(245,181,91,.22)");
  const P = s.paths_down, pt = $('#tabs [data-view="paths"]');
  pt.innerHTML = `Paths${state.snap.paths ? (P ? `<span class="badge">${P} down</span>` : `<span class="dot-ok" title="all targets reachable"></span>`) : ""}`;
  const nt = $('#tabs [data-view="noise"]');
  nt.innerHTML = `Internet noise${s.inbound_blocked ? `<span class="badge muted">${s.inbound_blocked > 999 ? Math.round(s.inbound_blocked / 1000) + "k" : s.inbound_blocked}</span>` : ""}`;
  const tab = $('#tabs [data-view="events"]');
  tab.innerHTML = `Events${s.events_high ? `<span class="badge">${s.events_high}</span>` : ""}`;
  const ob = $('#tabs [data-view="onboarding"]');
  const pend = state.snap.baseline_needed ? state.snap.workloads.length : s.pending;
  ob.innerHTML = `Onboarding${pend ? `<span class="badge amber">${pend}</span>` : ""}`;
}

/* Each KPI box jumps to the view that explains its number, with the filter already set. */
function setEventFilter(sev, src) {
  state.evSev = sev; state.evSrc = src;
  $$("#evsev button").forEach((b) => b.classList.toggle("active", b.dataset.s === sev));
  $$("#evsrc button").forEach((b) => b.classList.toggle("active", b.dataset.s === src));
  renderEvents();
}
function goKpi(go) {
  switch (go) {
    case "containers":
      state.search = ""; state.tagFilter = null; $("#search").value = ""; renderTagbar(); applyFilter(); showView("map");
      if (cy) cy.fit(undefined, 40); break;
    case "flows": $("#onlyviol").checked = false; $("#flowfilter").value = ""; renderFlows(); showView("flows"); break;
    case "violations": $("#onlyviol").checked = true; $("#flowfilter").value = ""; renderFlows(); showView("flows"); break;
    case "denied": setEventFilter("all", "squid"); showView("events"); break;
    case "firewall": showView("perimeter"); break;
    case "highplus": setEventFilter("highplus", "all"); showView("events"); break;
    case "intel":
      if (state.snap.intel) { setEventFilter("all", "intel"); showView("events"); } else showView("perimeter"); break;
    case "cves": showView("vulns"); break;
  }
}

/* ---------------------------------------------------------------- map */
const ZONE_STYLE = {
  internal: { c: "#7c8cff", label: "internal · no route out" },
  docker: { c: "#38d6c4", label: "bridge" },
  host: { c: "#b18cff", label: "host network" },
  external: { c: "#f5b55b", label: "outside" },
  lan: { c: "#e0a84f", label: "home network · seen by the firewall" },
  perimeter: { c: "#ff8a4c", label: "perimeter" },
};
const VERDICT_COLOR = { allowed: "#4fd1a5", violation: "#ff4d6d", unknown: "#8b93b3", perimeter: "#ff9f5a" };

function zoneKind(z) { return z.kind === "docker" ? (z.internal ? "internal" : "docker") : z.kind; }
function nodeColor(n) {
  const t = n.tag_names || [];
  if (n.id === "internet") return "#f5b55b";
  if (n.kind === "firewall") return "#ff8a4c";
  if (n.kind === "lan") return "#e0a84f";
  if (n.id === "host") return "#b18cff";
  if (t.includes("control") || t.includes("security-tooling")) return "#38d6c4";
  if (t.includes("ai-model")) return "#ff6b8a";
  if (t.includes("comms-agent") || t.includes("agent-runtime")) return "#b18cff";
  return "#7c8cff";
}
function nodeRisk(n) {
  return state.snap.edges.some((e) => (e.src === n.id || e.dst === n.id) && e.verdict === "violation");
}

const onMap = (n) => state.showStale || !n.stale;
function mapNodes() { return state.snap.nodes.filter(onMap); }
function mapEdges() { return state.snap.edges.filter((e) => onMap(state.nodes[e.src] || {}) && onMap(state.nodes[e.dst] || {})); }

function elements() {
  const els = [];
  for (const z of state.snap.zones) {
    const kind = zoneKind(z);
    els.push({ data: { id: `zone::${z.id}`, label: `${z.id}   ${ZONE_STYLE[kind].label}${z.subnets?.length ? "   " + z.subnets.join(", ") : ""}`, zone: kind } });
  }
  for (const n of mapNodes()) {
    const role = n.likely ? `≈ ${n.likely.like}` : n.role && n.role !== n.name ? n.role : "";
    els.push({ data: { id: n.id, label: role ? `${n.name}\n${role}` : n.name, parent: n.parent ? `zone::${n.parent}` : undefined,
      color: nodeColor(n), eph: n.ephemeral ? 1 : 0, risk: nodeRisk(n) ? 1 : 0,
      special: n.kind !== "container" && n.kind !== "firewall" ? 1 : 0, fw: n.kind === "firewall" ? 1 : 0 } });
  }
  const maxB = Math.max(1, ...state.snap.edges.map((e) => e.bytes));
  for (const e of mapEdges()) {
    const failedOnly = e.failed === e.count;
    // with a perimeter firewall known, container traffic to the internet is drawn through it (it is the real path)
    const viaFw = e.dst === "internet" && e.kind !== "perimeter" && state.nodes.firewall;
    els.push({ data: { id: e.id, source: e.src, target: viaFw ? "firewall" : e.dst,
      label: e.kind === "perimeter" ? (e.services[0] || "") : viaFw ? `${e.dport} → internet` : `${e.dport}`, verdict: e.verdict,
      color: failedOnly ? "#f5c451" : VERDICT_COLOR[e.verdict], failed: failedOnly ? 1 : 0,
      w: 1.2 + 6 * Math.log1p(e.bytes) / Math.log1p(maxB) } });
  }
  return els;
}

function renderMap() {
  const positions = cy ? Object.fromEntries(cy.nodes().map((n) => [n.id(), n.position()])) : null;
  if (cy) cy.destroy();
  cy = cytoscape({
    container: $("#cy"), elements: elements(), minZoom: 0.2, maxZoom: 3,
    style: [
      { selector: "node", style: { "background-color": "data(color)", "background-opacity": 0.16, "border-width": 1.5, "border-color": "data(color)",
        "shape": "round-rectangle", "width": 150, "height": 46, "label": "data(label)", "color": "#e6e9f5", "font-size": 11.5,
        "font-family": "Inter, Segoe UI, system-ui, sans-serif", "text-valign": "center", "text-halign": "center", "text-wrap": "wrap",
        "text-max-width": 140, "line-height": 1.35 } },
      { selector: "node[special = 1]", style: { "shape": "ellipse", "width": 120, "height": 50 } },
      { selector: "node[fw = 1]", style: { "shape": "octagon", "width": 150, "height": 64, "border-width": 2.5, "background-opacity": 0.22, "font-weight": 600 } },
      { selector: "node[eph = 1]", style: { "border-style": "dashed", "background-opacity": 0.08, "color": "#b8bfdc" } },
      { selector: "node[risk = 1]", style: { "border-color": "#ff4d6d", "border-width": 2.5, "underlay-color": "#ff4d6d", "underlay-opacity": 0.18, "underlay-padding": 6 } },
      { selector: ":parent", style: { "shape": "round-rectangle", "background-opacity": 0.05, "border-width": 1, "border-style": "solid",
        "label": "data(label)", "text-valign": "top", "text-halign": "center", "text-margin-y": -6, "font-size": 11, "color": "#9aa3c7",
        "padding": 26, "corner-radius": 18, "text-wrap": "none" } },
      { selector: ":parent[zone = 'internal']", style: { "background-color": "#7c8cff", "border-color": "rgba(124,140,255,.55)" } },
      { selector: ":parent[zone = 'docker']", style: { "background-color": "#38d6c4", "border-color": "rgba(56,214,196,.5)" } },
      { selector: ":parent[zone = 'host']", style: { "background-color": "#b18cff", "border-color": "rgba(177,140,255,.5)", "border-style": "dashed" } },
      { selector: ":parent[zone = 'lan']", style: { "background-color": "#e0a84f", "border-color": "rgba(224,168,79,.45)", "border-style": "dashed" } },
      { selector: ":parent[zone = 'perimeter']", style: { "background-color": "#ff8a4c", "border-color": "rgba(255,138,76,.55)" } },
      { selector: ":parent[zone = 'external']", style: { "background-color": "#f5b55b", "border-color": "rgba(245,181,91,.5)", "border-style": "dashed" } },
      { selector: "edge", style: { "width": "data(w)", "line-color": "data(color)", "target-arrow-color": "data(color)", "target-arrow-shape": "triangle",
        "arrow-scale": 0.9, "curve-style": "bezier", "opacity": 0.85, "label": "data(label)", "font-size": 9.5, "color": "#c9cfe8",
        "text-background-color": "#0b0e17", "text-background-opacity": 0.85, "text-background-padding": 2, "text-background-shape": "round-rectangle" } },
      { selector: "edge[failed = 1]", style: { "line-style": "dashed" } },
      { selector: "edge[verdict = 'violation']", style: { "z-index": 9, "opacity": 1 } },
      { selector: ".faded", style: { "opacity": 0.12 } },
      { selector: ".hl", style: { "border-width": 3, "border-color": "#ffffff" } },
      { selector: ":selected", style: { "border-color": "#ffffff", "border-width": 3, "line-color": "#ffffff", "target-arrow-color": "#ffffff" } },
    ],
    layout: { name: "preset" },
  });
  const allKnown = positions && cy.nodes().every((n) => positions[n.id()]);
  if (allKnown) { cy.nodes().forEach((n) => { if (!n.isParent()) n.position(positions[n.id()]); }); cy.fit(undefined, 40); }
  else layout();
  cy.on("tap", "node", (ev) => { const n = ev.target; if (!n.isParent()) showNode(n.id()); });
  cy.on("tap", "edge", (ev) => showEdge(ev.target.id()));
  cy.on("tap", (ev) => { if (ev.target === cy) closeDrawer(); });
  applyFilter();
}
/* Architecture layout: zones as columns in traffic order (ingress -> internal -> egress -> outside),
   sensors and host below. Predictable, like a network diagram. "Organic" uses fcose. */
function archPositions() {
  const zones = state.snap.zones, byZone = {};
  for (const n of mapNodes()) (byZone[n.parent || "_"] = byZone[n.parent || "_"] || []).push(n);
  const has = (z, tag) => (byZone[z.id] || []).some((n) => (n.tag_names || []).includes(tag));
  const rank = (z) => z.kind === "external" ? 6 : z.kind === "perimeter" ? 5 : z.kind === "lan" ? 4 : z.kind === "host" ? 9
    : z.internal ? 2 : has(z, "ingress-gateway") ? 1 : has(z, "egress-gateway") ? 3 : 2.5;
  const cols = zones.filter((z) => z.kind !== "host").sort((a, b) => rank(a) - rank(b));
  const W = 200, H = 84, GAP = 170, pos = {};
  let x = 0, coreX = 0, coreBottom = 0;
  for (const z of cols) {
    const ns = (byZone[z.id] || []).sort((a, b) => (b.tag_names.includes("control") - a.tag_names.includes("control")) || a.name.localeCompare(b.name));
    const nc = ns.length > 12 ? 3 : ns.length > 3 ? 2 : 1, rows = Math.ceil(ns.length / nc);
    ns.forEach((n, i) => { pos[n.id] = { x: x + (i % nc) * W, y: (Math.floor(i / nc) - (rows - 1) / 2) * H }; });
    if (z.internal && !coreX) { coreX = x; coreBottom = ((rows - 1) / 2) * H; }
    x += nc * W + GAP;
  }
  const host = zones.find((z) => z.kind === "host");
  if (host) (byZone[host.id] || []).forEach((n, i) => { pos[n.id] = { x: coreX + i * W, y: coreBottom + 230 }; });
  (byZone["_"] || []).forEach((n, i) => { pos[n.id] = { x: i * W, y: -320 }; });
  return pos;
}
let organic = false;
function layout() {
  if (!organic) {
    const pos = archPositions();
    cy.layout({ name: "preset", positions: (n) => pos[n.id()] || { x: 0, y: 0 }, fit: true, padding: 70, animate: true, animationDuration: 350 }).run();
    return;
  }
  cy.layout({ name: "fcose", quality: "proof", animate: true, animationDuration: 500, nodeRepulsion: 9000, idealEdgeLength: 140,
    nestingFactor: 0.6, gravity: 0.3, packComponents: true, nodeSeparation: 90, tile: true, padding: 40, randomize: true }).run();
}

function applyFilter() {
  if (!cy) return;
  const q = state.search.toLowerCase(), tag = state.tagFilter;
  cy.elements().removeClass("faded hl");
  if (!q && !tag) return;
  const match = (n) => {
    if (!n) return false;
    const hay = [n.name, n.image, n.role, ...(n.tag_names || []), ...((n.egress || []).map((d) => d.host))].join(" ").toLowerCase();
    return (!q || hay.includes(q)) && (!tag || (n.tag_names || []).includes(tag));
  };
  cy.nodes().forEach((el) => {
    if (el.isParent()) return;
    if (match(state.nodes[el.id()])) el.addClass("hl"); else el.addClass("faded");
  });
  cy.edges().forEach((e) => { if (e.source().hasClass("faded") && e.target().hasClass("faded")) e.addClass("faded"); });
}

function renderTagbar() {
  const counts = {};
  for (const n of state.snap.nodes) for (const t of n.tags || []) if (!t.tag.startsWith("zone:") && n.kind === "container") {
    counts[t.tag] = counts[t.tag] || { n: 0, src: t.source }; counts[t.tag].n++;
  }
  const tags = Object.entries(counts).sort((a, b) => b[1].n - a[1].n);
  $("#tagbar").innerHTML = tags.map(([t, v]) => `<span class="chip s-${esc(v.src)} ${state.tagFilter === t ? "on" : ""}" data-tag="${esc(t)}" title="${esc(v.src)} tag">${esc(t)} · ${v.n}</span>`).join("");
  $$("#tagbar .chip").forEach((c) => c.addEventListener("click", () => {
    state.tagFilter = state.tagFilter === c.dataset.tag ? null : c.dataset.tag; renderTagbar(); applyFilter();
  }));
}

/* ---------------------------------------------------------------- drawer */
function openDrawer(html) { $("#drawerbody").innerHTML = html; $("#drawer").classList.add("open"); $("#drawer").setAttribute("aria-hidden", "false"); }
function closeDrawer() { $("#drawer").classList.remove("open"); $("#drawer").setAttribute("aria-hidden", "true"); }
function flowLine(e, dir) {
  const peer = state.nodes[dir === "out" ? e.dst : e.src];
  return `<div class="flowline"><span>${dir === "out" ? "→" : "←"} ${esc(peer?.name || "?")}:${e.dport} <span class="src">${esc(e.services.join(",") || e.proto)}</span></span>
    <span><span class="pill ${e.verdict}">${e.verdict}</span> ${e.count}× · ${fmtBytes(e.bytes)}</span></div>`;
}
function showNode(id) {
  const n = state.nodes[id]; if (!n) return;
  if (n.kind === "firewall") {
    const f = n.fw || {}, ins = state.snap.edges.filter((e) => e.dst === id), outs = state.snap.edges.filter((e) => e.src === id);
    openDrawer(`<h2>${esc(n.name)}</h2><div class="meta">Palo Alto Networks · perimeter firewall</div>
      <div class="kv"><div>Zones</div><div>${esc((f.zones || []).join(", ") || "– (no config export)")}</div><div>Security rules</div><div>${f.rules ?? "–"}</div>
      <div>Rule findings</div><div>${f.findings ?? "–"}</div><div>Log records</div><div>${(f.records || 0).toLocaleString()} in this window</div>
      <div>LAN hosts</div><div>${ins.length}</div><div>To internet</div><div>${outs.reduce((a, e) => a + e.count, 0).toLocaleString()} sessions</div></div>
      <h4>Busiest LAN hosts</h4>${ins.sort((a, b) => b.count - a.count).slice(0, 10).map((e) => `<div class="flowline"><span>${esc(state.nodes[e.src]?.name)}</span><span>${e.count.toLocaleString()} · ${esc(e.services.slice(0, 2).join(", "))}${e.failed ? ` <span class="pill violation">${e.failed} denied</span>` : ""}</span></div>`).join("")}
      <div class="row"><button class="btn ghost" id="toperim2">Rules, routes and events</button></div>`);
    $("#toperim2").addEventListener("click", () => { closeDrawer(); showView("perimeter"); });
    return;
  }
  const out = state.snap.edges.filter((e) => e.src === id), inn = state.snap.edges.filter((e) => e.dst === id);
  const evs = state.snap.events.filter((ev) => ev.node === id).slice(0, 8);
  const nets = Object.entries(n.networks || {}).map(([k, v]) => `${esc(k)} ${esc(v || "")}`).join("<br>") || "–";
  openDrawer(`
    <h2>${esc(n.name)}</h2><div class="meta">${esc(n.image || n.kind)}${n.ephemeral ? " · ephemeral (no longer running)" : ""}${n.likely ? ` · behaves like <b>${esc(n.likely.like)}</b> (${Math.round(n.likely.score * 100)}% same peers)` : ""}</div>
    <h4>Tags</h4><div class="chips">${(n.tags || []).map((t) => `<span class="chip s-${esc(t.source)}" title="${esc(t.detail)}">${esc(t.tag)}<small>${esc(t.source)}</small></span>`).join("")}</div>
    <h4>Details</h4><div class="kv"><div>Role</div><div>${esc(n.role)}</div><div>State</div><div>${esc(n.status || n.state || "–")}</div>
      <div>Networks</div><div>${nets}</div><div>Compose</div><div>${esc(n.project || "–")}</div>
      <div>Published</div><div>${(n.ports || []).map((p) => `${esc(p.IP || "")}:${esc(p.PublicPort)}`).join(", ") || "none"}</div></div>
    <h4>Outbound (${out.length})</h4>${out.map((e) => flowLine(e, "out")).join("") || '<div class="hint">none observed</div>'}
    <h4>Inbound (${inn.length})</h4>${inn.map((e) => flowLine(e, "in")).join("") || '<div class="hint">none observed</div>'}
    ${n.egress ? `<h4>Egress domains (Squid)</h4>${n.egress.slice(0, 20).map((d) => `<div class="flowline"><span>${esc(d.host)}</span><span>${d.allowed ? `<span class="pill allowed">${d.allowed} allowed</span>` : ""} ${d.denied ? `<span class="pill violation">${d.denied} denied</span>` : ""}</span></div>`).join("")}` : ""}
    ${n.routing ? `<h4>Routing <span class="hint">${esc(n.routing.note)}</span></h4>${n.routing.routes.map((r) => `<div class="flowline"><span class="cve">${esc(r.dest)}</span><span>${r.via === "connected" ? "connected" : "via " + esc(r.via)} · ${esc(r.dev)} (${esc(r.network)})</span></div>`).join("") || '<div class="hint">no routes</div>'}
      <div class="hint" style="margin-top:6px">${n.routing.default_route ? `Default route out via <b>${esc(n.routing.default_via)}</b>.` : "No default route: cannot reach anything outside its networks."}</div>` : ""}
    ${n.vulns ? `<h4>Vulnerabilities <span class="hint">risk ${n.vulns.risk}</span></h4>
      <div class="kv"><div>Severity</div><div><span class="pill critical">${n.vulns.counts.CRITICAL} critical</span> <span class="pill high">${n.vulns.counts.HIGH} high</span> <span class="pill medium">${n.vulns.counts.MEDIUM} medium</span></div>
      <div>Exposure</div><div>${esc(n.vulns.exposure.join(", ") || "none observed")}</div><div>Fixable</div><div>${n.vulns.fixable} by updating the image</div></div>
      ${n.vulns.top.slice(0, 10).map((v) => `<div class="flowline"><span><span class="cve">${esc(v.id)}</span>${v.kev ? '<span class="kevflag" title="CISA: exploited in the wild">KEV</span>' : ""} ${esc(v.pkg)} ${esc(v.installed)}${v.fixed ? " → " + esc(v.fixed) : ""}</span><span class="pill ${esc(v.severity.toLowerCase())}">${esc(v.severity.toLowerCase())}</span></div>`).join("")}` : ""}
    ${evs.length ? `<h4>Events</h4>${evs.map((ev) => `<div class="flowline"><span>${esc(ev.title)}</span><span class="pill ${ev.severity}">${ev.severity}</span></div>`).join("")}` : ""}`);
}
function showEdge(id) {
  const e = state.snap.edges.find((x) => x.id === id); if (!e) return;
  const s = state.nodes[e.src], d = state.nodes[e.dst];
  if (e.kind === "perimeter") {
    openDrawer(`<h2>${esc(s?.name)} → ${esc(d?.name)}</h2><div class="meta">from Palo Alto traffic logs · container policy does not apply here</div>
      <div class="kv"><div>Sessions</div><div>${e.count.toLocaleString()}</div><div>Denied / reset</div><div>${e.failed.toLocaleString()}</div>
      <div>Bytes</div><div>${fmtBytes(e.bytes)}</div><div>Top applications</div><div>${esc(e.services.join(", ") || "–")}</div>
      <div>Most used port</div><div>${e.dport}</div><div>First seen</div><div>${fmtTime(e.first)}</div><div>Last seen</div><div>${fmtTime(e.last)} (${ago(e.last)})</div></div>
      <div class="row"><button class="btn ghost" id="toperim">Open Perimeter view</button></div>`);
    $("#toperim").addEventListener("click", () => { closeDrawer(); showView("perimeter"); });
    return;
  }
  openDrawer(`
    <h2>${esc(s?.name)} → ${esc(d?.name)}</h2><div class="meta">port ${e.dport}/${esc(e.proto)} · ${esc(e.services.join(", ") || "no service detected")}</div>
    <div class="kv"><div>Verdict</div><div><span class="pill ${e.verdict}">${e.verdict}</span> ${esc(e.rule || "")}</div>
      <div>Sessions</div><div>${e.count} (${e.failed} failed)</div><div>Bytes</div><div>${fmtBytes(e.bytes)}</div>
      <div>First seen</div><div>${fmtTime(e.first)}</div><div>Last seen</div><div>${fmtTime(e.last)} (${ago(e.last)})</div>
      <div>Seen by</div><div>Zeek on ${esc(e.sensors.join(", "))}</div>
      <div>Source tags</div><div>${esc((s?.tag_names || []).filter((t) => !t.startsWith("zone:")).join(", "))}</div>
      <div>Target tags</div><div>${esc((d?.tag_names || []).filter((t) => !t.startsWith("zone:")).join(", "))}</div></div>
    <div id="assess" class="assess"><h4>Should this be allowed?</h4><div class="hint">Checking the service catalog…</div></div>`);
  loadAdvice(e.id);
}

/* ---------------------------------------------------------------- assessment & allow */
const VERDICT_LABEL = { expected: ["allowed", "Expected: documented"], conditional: ["medium", "Conditional"],
  unexpected: ["violation", "Unexpected"], undocumented: ["unknown", "Not in the catalog"] };
function docLink(d) {
  if (String(d.url).startsWith("internal:")) return `<li>${esc(d.title)} <span class="src">${esc(d.url.slice(9))}</span></li>`;
  if (!/^https?:\/\//.test(d.url)) return "";
  return `<li><a href="${esc(d.url)}" target="_blank" rel="noopener noreferrer">${esc(d.title)}</a> <span class="hint">checked ${esc(d.checked)}</span></li>`;
}
async function loadAdvice(edgeId) {
  const box = $("#assess"); if (!box) return;
  let a;
  try { a = JSON.parse(await api(`/api/advice?edge=${encodeURIComponent(edgeId)}&hours=${$("#hours").value}`, { method: "GET", headers: {} })); }
  catch (e) { box.innerHTML = `<h4>Should this be allowed?</h4><div class="msg err">${esc(e.message)}</div>`; return; }
  if (!$("#assess") || $("#assess") !== box) return;
  const [cls, label] = VERDICT_LABEL[a.verdict] || VERDICT_LABEL.undocumented;
  const m = a.matches[0];
  let html = `<h4>Should this be allowed?</h4><div class="verdictline"><span class="pill ${cls}">${esc(label)}</span>
    <span class="hint">${a.matches.length ? `catalog: ${esc(m.id)}` : "no catalog entry for this flow: decide from your own design"}</span></div>`;
  if (m) html += `<p class="why">${esc(m.why)}</p>${m.caution ? `<p class="caution">⚠ ${esc(m.caution)}</p>` : ""}
    <ul class="docs">${(m.docs || []).map(docLink).join("")}</ul>`;
  if (a.fingerprint) html += `<div class="fp">Behaves like <b>${esc(a.fingerprint.role)}</b> (${Math.round(a.fingerprint.score * 100)}% same peers:
    ${esc(a.fingerprint.shared.join(", "))}).</div>`;
  const edge = state.snap.edges.find((x) => x.id === edgeId);
  const already = edge && edge.verdict === "allowed";
  if (a.blocked) html += `<div class="blocked">${esc(a.blocked)}</div>`;
  else if (already) html += `<div class="hint">Already allowed by policy rule <b>${esc(edge.rule)}</b>.</div>`;
  else if (a.proposal) {
    const p = a.proposal, opt = (list, v) => list.map((x) => `<option ${x === v ? "selected" : ""}>${esc(x)}</option>`).join("");
    html += `<div class="allowform"><div class="row3">
      <label>From<select id="al-from">${opt(p.from_options, p.from)}</select></label>
      <label>To<select id="al-to">${opt(p.to_options, p.to)}</select></label>
      <label>Ports<input id="al-ports" value="${esc(p.ports.join(", "))}"></label></div>
      <label>Rule name<input id="al-name" value="${esc(p.name)}"></label>
      <label>Reason (saved as a comment)<input id="al-reason" placeholder="e.g. documented Ollama client"></label>
      <pre class="code" id="al-preview"></pre>
      <div class="row"><button class="btn" id="al-add" ${a.verdict === "unexpected" ? 'data-warn="1"' : ""}>Allow: add to policy</button><span class="msg" id="al-msg"></span></div></div>`;
  }
  if (a.ai_available) html += `<div class="row"><button class="btn ghost" id="al-ai">Ask local AI</button><span class="hint">your Ollama model, offline; advisory only</span></div><div id="al-ai-out"></div>`;
  box.innerHTML = html;
  const preview = () => {
    const ports = $("#al-ports").value.split(/[ ,]+/).filter(Boolean).join(", ");
    $("#al-preview").textContent = `- {name: ${$("#al-name").value}, from: ${$("#al-from").value}, to: ${$("#al-to").value}, ports: [${ports}]}`;
  };
  if (a.proposal) {
    ["#al-from", "#al-to", "#al-ports", "#al-name"].forEach((s) => $(s).addEventListener("input", preview));
    $("#al-from").addEventListener("change", () => { $("#al-name").value = `${$("#al-from").value}-to-${$("#al-to").value}`.replace(/:/g, "-"); preview(); });
    $("#al-to").addEventListener("change", () => { $("#al-name").value = `${$("#al-from").value}-to-${$("#al-to").value}`.replace(/:/g, "-"); preview(); });
    preview();
    $("#al-add").addEventListener("click", async (ev) => {
      if (ev.currentTarget.dataset.warn && !confirm("The catalog says this flow is UNEXPECTED. Add an allow rule anyway?")) return;
      const body = { name: $("#al-name").value.trim(), from: $("#al-from").value, to: $("#al-to").value, reason: $("#al-reason").value,
        ports: $("#al-ports").value.split(/[ ,]+/).filter(Boolean).map(Number) };
      try {
        await api("/api/policy/allow", { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } });
        $("#al-msg").className = "msg ok"; $("#al-msg").textContent = "Added. Verdicts recalculated.";
        await Promise.all([load(), loadConfig("policy")]);
      } catch (e) { $("#al-msg").className = "msg err"; $("#al-msg").textContent = e.message; }
    });
  }
  if (a.ai_available) $("#al-ai").addEventListener("click", async (ev) => {
    const b = ev.currentTarget; b.disabled = true; $("#al-ai-out").innerHTML = '<div class="hint">Asking the local model… (up to a minute if it has to load)</div>';
    try {
      const r = JSON.parse(await api(`/api/advice/explain?edge=${encodeURIComponent(edgeId)}&hours=${$("#hours").value}`, { method: "POST" }));
      $("#al-ai-out").innerHTML = `<div class="ai"><div class="hint">${esc(r.model)} · advisory only, the decision is yours</div><p></p></div>`;
      $("#al-ai-out p").textContent = r.text;
    } catch (e) { $("#al-ai-out").innerHTML = `<div class="msg err">${esc(e.message)}</div>`; }
    b.disabled = false;
  });
}

/* ---------------------------------------------------------------- onboarding */
const KIND = { container: ["Container", "k-container"], onprem: ["On-prem", "k-onprem"], azure: ["Azure", "k-azure"] };
function obFacts(w) {
  const n = w.node ? state.nodes[w.node] : null, rows = [];
  if (w.kind === "container" && n) {
    rows.push(["Image", esc(n.image)], ["Zone", esc(w.where)], ["Instances", esc(w.instances.join(", "))]);
    rows.push(["Auto tags", (n.tags || []).filter((t) => !t.tag.startsWith("zone:")).map((t) => `<span class="chip s-${esc(t.source)}" title="${esc(t.detail)}">${esc(t.tag)} <small>${esc(t.source)}</small></span>`).join(" ")]);
    if (n.routing) rows.push(["Route out", n.routing.default_route ? `<span class="pill medium">yes, via ${esc(n.routing.default_via)}</span>` : '<span class="pill allowed">no</span>']);
    if (n.egress) rows.push(["Internet domains", n.egress.slice(0, 6).map((d) => `${esc(d.host)}${d.denied ? ' <span class="pill violation">denied</span>' : ""}`).join(", ")]);
    if (n.vulns) rows.push(["CVEs", `<span class="pill critical">${n.vulns.counts.CRITICAL} critical</span> <span class="pill high">${n.vulns.counts.HIGH} high</span>${n.vulns.kev.length ? ' <span class="pill critical">exploited (KEV)</span>' : ""}`]);
    if ((n.tag_names || []).includes("unmonitored")) rows.push(["Monitoring", '<span class="pill violation">no sensor sees its traffic</span>']);
  } else if (w.kind === "onprem") {
    rows.push(["Address", esc(w.detail)], ["Seen", esc(w.where)], ["Firewall records", esc(w.records || 0)], ["Applications", esc((w.apps || []).join(", ") || "–")]);
  } else if (w.kind === "azure") {
    rows.push(["Type", esc(w.detail)], ["Location", esc(w.where)], ["State", esc(w.state || "–")],
      ["Addresses", `${esc((w.ips || []).join(", ") || "–")}${w.public ? ' <span class="pill high">public IP</span>' : ""}`],
      ["Azure tags", esc(Object.entries(w.azure_tags || {}).map(([k, v]) => `${k}=${v}`).join(", ") || "none")]);
  }
  if (w.first_seen) rows.push(["First seen", `${fmtTime(w.first_seen)} (${ago(w.first_seen)})`]);
  return `<div class="kv">${rows.map(([k, v]) => `<div>${k}</div><div>${v}</div>`).join("")}</div>`;
}
function obRules(w) {
  if (!w.rules || !w.rules.length) return w.kind === "container" ? '<div class="hint">No traffic observed yet.</div>' : "";
  const vc = (v) => ({ expected: "allowed", conditional: "medium", unexpected: "violation" }[v] || "unknown");
  return `<h4>Observed flows → proposed rules</h4><table class="obrules"><tbody>${w.rules.map((r, i) => `<tr>
    <td>${r.rule ? `<input type="checkbox" data-i="${i}" ${r.default_on ? "checked" : ""}>` : ""}</td>
    <td>${r.direction === "out" ? "→" : "←"} ${esc(r.peer)}:${r.port}</td><td class="num">${r.count}×</td>
    <td><span class="pill ${vc(r.verdict_catalog)}" title="${esc(r.why)}">${esc(r.verdict_catalog)}</span></td>
    <td><span class="pill ${esc(r.verdict_policy)}">policy: ${esc(r.verdict_policy)}</span></td>
    <td class="cve">${r.rule ? `${esc(r.rule.from)} → ${esc(r.rule.to)}` : '<span class="hint">peer unidentified</span>'}</td></tr>`).join("")}</tbody></table>
    <div class="hint">@self becomes the role you choose. Rules already allowed by policy are unticked.</div>`;
}
function obCard(w) {
  const [kl, kc] = KIND[w.kind];
  const n = w.node ? state.nodes[w.node] : null;
  const roleGuess = n ? n.role : w.kind === "onprem" ? "onprem-server" : "azure-" + (w.detail.split(" ")[0] || "workload").toLowerCase().replace(/[^a-z0-9]+/g, "-");
  const head = `<div class="obhead"><span class="kind ${kc}">${kl}</span><b>${esc(w.name)}</b><span class="hint">${esc(w.detail)}</span>
    <span class="pill ${w.status === "approved" ? "allowed" : w.status === "rejected" ? "violation" : "medium"}">${esc(w.status)}</span>
    ${w.node ? `<button class="btn ghost sm" data-map="${esc(w.node)}">Show on map</button>` : ""}</div>`;
  if (w.status !== "pending") {
    const reg = w.status === "rejected" ? (w.kind === "container" ? `docker stop ${w.instances?.[0] || w.name}` : w.kind === "azure" ? `az vm deallocate --ids <resource id of ${w.name}>` : `block ${w.detail} in the firewall`) : "";
    return `<div class="obcard done">${head}${reg ? `<div class="hint">Tessera does not block. If you decide to act: <code>${esc(reg)}</code></div>` : ""}</div>`;
  }
  return `<div class="obcard" data-key="${esc(w.key)}">${head}${obFacts(w)}${obRules(w)}
    <div class="obform"><label>Role<input class="ob-role" value="${esc(roleGuess)}"></label>
      <label>Owner<input class="ob-owner" placeholder="who answers for it"></label>
      <label class="wide">Purpose<input class="ob-purpose" placeholder="why does it exist?"></label></div>
    <div class="row"><button class="btn ob-approve">Approve${w.rules && w.rules.some((r) => r.rule) ? " + add ticked rules" : ""}</button>
      <button class="btn ghost ob-reject">Investigate / reject</button><span class="msg ob-msg"></span></div></div>`;
}
function renderOnboarding() {
  const s = state.snap;
  $("#obbaseline").innerHTML = s.baseline_needed ? `<div class="obcard baseline"><b>First run: ${s.workloads.length} workloads found.</b>
    <div class="hint">Record everything that exists today as the approved baseline. After that, every new container, server or cloud
    resource appears here for review. Do this once, when you trust what is running now.</div>
    <div class="row"><button class="btn" id="obbase">Approve all ${s.workloads.length} as the baseline</button><span class="msg" id="obbasemsg"></span></div></div>` : "";
  const list = s.workloads.filter((w) => (state.obKind === "all" || w.kind === state.obKind) && (state.obStatus === "all" || w.status === state.obStatus));
  $("#oblist").innerHTML = list.map(obCard).join("") || `<div class="empty">${state.obStatus === "pending" && !s.baseline_needed ? "Nothing waiting for review. New workloads will appear here." : "Nothing here."}</div>`;
  const base = $("#obbase");
  if (base) base.addEventListener("click", async () => {
    if (!confirm(`Approve all ${s.workloads.length} current workloads as the baseline? Only do this if you trust what is running now.`)) return;
    try { await api(`/api/onboarding/baseline?hours=${$("#hours").value}`, { method: "POST" }); await load(); toast("Baseline recorded."); }
    catch (e) { $("#obbasemsg").className = "msg err"; $("#obbasemsg").textContent = e.message; }
  });
  $$("#oblist [data-map]").forEach((b) => b.addEventListener("click", () => { showView("map"); setTimeout(() => { if (cy) { const el = cy.getElementById(b.dataset.map); cy.animate({ center: { eles: el }, zoom: 1.4 }, { duration: 300 }); el.select(); } showNode(b.dataset.map); }, 60); }));
  $$("#oblist .obcard[data-key]").forEach((card) => {
    const w = s.workloads.find((x) => x.key === card.dataset.key), msg = $(".ob-msg", card);
    $(".ob-approve", card).addEventListener("click", async () => {
      const rules = $$("input[type=checkbox]:checked", card).map((cb) => w.rules[+cb.dataset.i].rule);
      const body = { key: w.key, name: w.name, role: $(".ob-role", card).value.trim(), owner: $(".ob-owner", card).value.trim(),
        purpose: $(".ob-purpose", card).value.trim(), tags: [], rules };
      try {
        const r = JSON.parse(await api("/api/onboarding/approve", { method: "POST", body: JSON.stringify(body), headers: { "Content-Type": "application/json" } }));
        toast(`Approved ${w.name}${r.rules_added ? `, ${r.rules_added} rule(s) added` : ""}.`); await Promise.all([load(), loadConfig("policy")]);
      } catch (e) { msg.className = "msg err ob-msg"; msg.textContent = e.message; }
    });
    $(".ob-reject", card).addEventListener("click", async () => {
      const reason = prompt(`Why should ${w.name} not be here? (saved with the decision)`, "unknown origin, investigate");
      if (reason === null) return;
      try { await api("/api/onboarding/reject", { method: "POST", body: JSON.stringify({ key: w.key, name: w.name, reason }), headers: { "Content-Type": "application/json" } });
        toast(`${w.name} marked for investigation.`); await load(); }
      catch (e) { msg.className = "msg err ob-msg"; msg.textContent = e.message; }
    });
  });
}

/* ---------------------------------------------------------------- flows */
function flowRows() {
  const f = $("#flowfilter").value.toLowerCase(), only = $("#onlyviol").checked;
  return state.snap.edges.map((e) => ({ ...e, srcName: state.nodes[e.src]?.name || e.src, dstName: state.nodes[e.dst]?.name || e.dst, svc: e.services.join(",") }))
    .filter((e) => (!only || e.verdict === "violation") && (!f || `${e.srcName} ${e.dstName} ${e.dport} ${e.svc} ${e.verdict}`.toLowerCase().includes(f)));
}
function renderFlows() {
  const { k, asc } = state.sort;
  const key = { src: "srcName", dst: "dstName" }[k] || k;
  const rows = flowRows().sort((a, b) => (a[key] > b[key] ? 1 : a[key] < b[key] ? -1 : 0) * (asc ? 1 : -1));
  $$("#flowtable th").forEach((th) => th.classList.toggle("sorted", th.dataset.k === k) || th.classList.toggle("asc", th.dataset.k === k && asc));
  $("#flowtable tbody").innerHTML = rows.map((e) => `<tr data-id="${esc(e.id)}"><td>${esc(e.srcName)}</td><td>${esc(e.dstName)}</td><td>${e.dport}/${esc(e.proto)}</td>
    <td>${esc(e.svc)}</td><td class="num">${e.count.toLocaleString()}</td><td class="num">${fmtBytes(e.bytes)}</td><td class="num">${e.failed}</td>
    <td><span class="pill ${e.verdict}">${e.verdict}</span></td><td>${ago(e.last)}</td></tr>`).join("") || `<tr><td colspan="9" class="empty">No flows in this window</td></tr>`;
  $$("#flowtable tbody tr[data-id]").forEach((tr) => tr.addEventListener("click", () => showEdge(tr.dataset.id)));
}

/* ---------------------------------------------------------------- events */
function eventItem(ev) {
  const srcName = { zeek: "Zeek", squid: "Squid", paloalto: "Palo Alto", policy: "Policy", intel: "Threat intel", vuln: "CVE", onboarding: "Onboarding", paths: "Paths" }[ev.source] || ev.source;
  return `<li data-node="${esc(ev.node || "")}"><span class="t">${fmtTime(ev.ts)}</span><span><span class="pill ${ev.severity}">${ev.severity}</span></span>
    <div><div class="title">${esc(ev.title)}</div><div class="detail">${esc(ev.detail)}</div></div><span class="src">${esc(srcName)}</span></li>`;
}
function renderEvents() {
  const sevOk = (e) => state.evSev === "all" || e.severity === state.evSev
    || (state.evSev === "highplus" && (e.severity === "high" || e.severity === "critical"));
  const list = state.snap.events.filter((e) => sevOk(e) && (state.evSrc === "all" || e.source === state.evSrc));
  $("#events").innerHTML = list.map(eventItem).join("") || `<li class="empty">No events match.</li>`;
  $$("#events li[data-node]").forEach((li) => li.dataset.node && li.addEventListener("click", () => showNode(li.dataset.node)));
}

/* ---------------------------------------------------------------- policy & rules */
function renderVerdicts() {
  const c = { allowed: 0, violation: 0, unknown: 0 };
  state.snap.edges.forEach((e) => c[e.verdict]++);
  const viol = state.snap.edges.filter((e) => e.verdict === "violation");
  $("#verdicts").innerHTML = `<div class="vlist"><div><span>Allowed flow types</span><span class="pill allowed">${c.allowed}</span></div>
    <div><span>Violations</span><span class="pill violation">${c.violation}</span></div><div><span>No policy</span><span class="pill unknown">${c.unknown}</span></div>
    ${viol.map((e) => `<div><span>${esc(state.nodes[e.src]?.name)} → ${esc(state.nodes[e.dst]?.name)}:${e.dport}</span><span>${e.count}×</span></div>`).join("")}</div>`;
}
function renderTagMatrix() {
  const rows = state.snap.nodes.filter((n) => n.kind === "container").sort((a, b) => a.name.localeCompare(b.name));
  $("#tagmatrix").innerHTML = `<div class="tablewrap"><table class="matrix"><thead><tr><th>Container</th><th>Tags (source)</th></tr></thead><tbody>
    ${rows.map((n) => `<tr><td>${esc(n.name)}</td><td style="white-space:normal">${n.tags.filter((t) => !t.tag.startsWith("zone:")).map((t) => `<span class="chip s-${esc(t.source)}" title="${esc(t.detail)}">${esc(t.tag)} <small>${esc(t.source)}</small></span>`).join("")}</td></tr>`).join("")}
    </tbody></table></div>`;
}
async function loadConfig(kind) {
  const ta = $(kind === "policy" ? "#policytext" : "#rulestext");
  ta.value = await api(`/api/config/${kind}`, { method: "GET", headers: {} });
}
async function saveConfig(kind) {
  const ta = $(kind === "policy" ? "#policytext" : "#rulestext"), msg = $(kind === "policy" ? "#policymsg" : "#rulesmsg");
  try {
    await api(`/api/config/${kind}`, { method: "PUT", body: ta.value });
    msg.className = "msg ok"; msg.textContent = "Saved. Verdicts recalculated."; await load();
  } catch (e) { msg.className = "msg err"; msg.textContent = e.message; }
}

/* ---------------------------------------------------------------- perimeter */
function bars(items) {
  const max = Math.max(1, ...items.map((i) => i.count));
  return items.map((i) => `<div class="bar"><span>${esc(i.name)}</span><span class="num">${i.count}</span><div class="track"><div class="fill" style="width:${(100 * i.count / max).toFixed(1)}%"></div></div></div>`).join("") || '<div class="hint">no data</div>';
}
function renderPerimeter() {
  const p = state.snap.panos;
  $("#pahint").textContent = p.records ? `${p.records} records in this window, from files in the Palo Alto export folder.`
    : "No Palo Alto records. Export traffic/threat logs as CSV (Monitor > Logs > Export) into the panos folder.";
  $("#pacards").innerHTML = `<div class="card"><h5>Applications</h5>${bars(p.apps)}</div><div class="card"><h5>Zone pairs</h5>${bars(p.zone_pairs)}</div><div class="card"><h5>Actions</h5>${bars(p.actions)}</div>`;
  const evs = state.snap.events.filter((e) => e.source === "paloalto");
  $("#paevents").innerHTML = evs.map(eventItem).join("") || `<li class="empty">No firewall events.</li>`;
  renderFwConfig();
}

function spark(hist, name = "", changes = []) {
  if (!hist?.length) return "";
  const W = 600, H = 44, vals = hist.map((h) => h[1]).filter((v) => v != null), max = Math.max(5, ...vals) * 1.15;
  const x = (i) => (W * i / Math.max(1, hist.length - 1)).toFixed(1), y = (v) => (H - 3 - (H - 6) * v / max).toFixed(1);
  let d = "", pen = false;
  hist.forEach((h, i) => { if (h[1] == null) { pen = false; return; } d += `${pen ? "L" : "M"}${x(i)},${y(h[1])}`; pen = true; });
  const lost = hist.map((h, i) => h[2] >= 100 ? `<rect x="${x(i) - 1}" y="0" width="3" height="${H}" class="lost"/>` : h[2] > 0 ? `<rect x="${x(i) - 1}" y="${H - 6}" width="3" height="6" class="partial"/>` : "").join("");
  // time axis: a tick every 6 hours of local time, and a stronger line with the date where the day changes
  const n = hist.length, step = (hist[n - 1][0] - hist[0][0]) > 8 * 3600 ? 6 : 1;
  const ticks = [];
  const d0 = new Date(hist[0][0] * 1000); d0.setMinutes(0, 0, 0);
  for (let t = d0.getTime() / 1000 + 3600; t <= hist[n - 1][0]; t += 3600) {
    const h = new Date(t * 1000).getHours();
    if (h % step) continue;
    const i = hist.findIndex((p) => p[0] >= t);
    if (i > 0) ticks.push({ i, t, day: h === 0 });
  }
  const tickLines = ticks.map((k) => `<line class="tick${k.day ? " day" : ""}" x1="${x(k.i)}" x2="${x(k.i)}" y1="0" y2="${H}"/>`).join("");
  const tickLabels = ticks.map((k) => {
    const dt = new Date(k.t * 1000);
    const txt = k.day ? dt.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "numeric" }) : dt.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
    return `<span class="${k.day ? "day" : ""}" style="left:${(100 * k.i / Math.max(1, n - 1)).toFixed(2)}%">${txt}</span>`;
  }).join("");
  const marks = (changes || []).filter((c) => c >= hist[0][0] && c <= hist[n - 1][0] + 300).map((c) => {
    const i = Math.max(0, hist.findIndex((p) => p[0] >= c));
    const at = new Date(c * 1000).toLocaleString(undefined, { weekday: "short", hour: "2-digit", minute: "2-digit" });
    return `<i class="rchange" style="left:${(100 * i / Math.max(1, n - 1)).toFixed(2)}%" title="route changed ${at}: hover the line just after it to see the new route"></i>`;
  }).join("");
  return `<div class="sparkwrap"><div class="sparkmarks">${marks}</div><svg class="pspark" data-name="${esc(name)}" viewBox="0 0 ${W} ${H}" preserveAspectRatio="none">${tickLines}${lost}<path d="${d}"/><line class="cur" x1="-5" x2="-5" y1="0" y2="${H}"/></svg><div class="sparktip"></div><div class="sparkaxis">${tickLabels}</div>
    <div class="sparklegend"><span><i class="lg-line"></i>response time (TCP handshake to the service)</span><span><i class="lg-partial"></i>some checks lost</span><span><i class="lg-lost"></i>no answer at all</span><span><i class="lg-day"></i>midnight</span><span><i class="rchange lg"></i>route changed</span></div></div>`;
}

/* Route drawing: one router icon per address, columns per hop. Links come from the probe's fixed-flow
   rounds (observed, not guessed): thin solid = used in the latest trace (thicker = more flows),
   dotted = not active (through a silent router, a route that left, link not observed, target not reached). */
const RTR = { col: 136, row: 76, top: 46, icon: 17 };
// who runs this address: private ranges named here, public ones from the probe's AS lookup
function ownerOf(ip, a = {}) {
  if (/^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/.test(ip)) return { key: "lan", label: "Your network" };
  if (/^100\.(6[4-9]|[7-9]\d|1[01]\d|12[0-7])\./.test(ip)) return { key: "cgnat", label: "Carrier NAT" };
  if (a.asn) return { key: `as${a.asn}`, label: `AS${a.asn} ${a.org || ""}`.trim() };
  return null;
}
function hopGraph(t, view = null) {
  const path = (view ? view.path : t.path) || {}, hops = path.hops || [];
  const statsRows = view ? view.stats : t.hops_now, fault = view ? null : (t.fault?.state === "fault" ? t.fault : null);
  const S = {};                                   // per-router latency and loss from the minute checks
  for (const [ttl, router, rtt, loss] of statsRows || []) S[router || `*${ttl}`] = { rtt, loss };
  const up = view ? view.up : t.up;
  if (!hops.length) return `<div class="hint">${path.error ? "trace failed: " + esc(path.error) : "no trace yet"}</div>`;
  const pos = {}, nodes = [], cols = [];
  const place = (key, col, kind, label, sub, tip = "") => {
    cols[col] = cols[col] || [];
    if (pos[key]) return;
    const row = cols[col].length; cols[col].push(key);
    pos[key] = { x: 70 + col * RTR.col, y: RTR.top + 28 + row * RTR.row };
    nodes.push({ key, kind, label, sub, tip, ...pos[key] });
  };
  const answering = hops.filter((h) => h.addrs.length), lastTtl = answering.length ? answering[answering.length - 1].ttl : 0;
  place("src", 0, "src", state.snap.paths.probe || "probe", "WSL");
  for (const h of hops) {
    if (!h.addrs.length) { place(`*${h.ttl}`, h.ttl, h.ttl < lastTtl ? "silent fwd" : "silent", "* * *", h.ttl < lastTtl ? "silent, forwarding" : "no reply"); continue; }
    for (const a of h.addrs) {
      const isFault = fault && fault.router === a.ip;
      const kind = isFault ? "fault" : a.ip === t.ip ? "target" : !up && h.ttl === lastTtl ? "breaks" : h.addrs.length > 1 ? "multi" : "router";
      const st = S[a.ip], rtt = st?.rtt ?? a.rtt_ms;
      place(a.ip, h.ttl, kind, a.ip, [rtt != null ? (+rtt).toFixed(1) + " ms" : "", st && st.loss > 0 ? st.loss + "% loss" : "", a.org || a.name].filter(Boolean).join(" · "),
        [a.asn ? `AS${a.asn} ${a.org || ""}` : "", a.name].filter(Boolean).join(" · "));
    }
  }
  const gone = new Set(view ? [] : t.gone || []);
  if (!view) for (const h of (t.prev_path?.hops || [])) for (const a of h.addrs) if (gone.has(a.ip)) place(a.ip, h.ttl, "gone", a.ip, "left the path");
  const lines = [];
  const seen = new Set(), maxF = Math.max(1, ...(path.links || []).map((l) => l.flows));
  // a router that stays silent still forwards the traffic if a later hop answers: draw it as active (inferred)
  const lastAnswer = answering.length ? answering[answering.length - 1].ttl : 0;
  for (const l of path.links || []) {
    if (!pos[l.from] || !pos[l.to]) continue;
    seen.add(l.to);
    const quiet = l.from.startsWith("*") || l.to.startsWith("*");
    const silentTtl = Math.max(...[l.from, l.to].filter((k) => k.startsWith("*")).map((k) => +k.slice(1)));
    const forwarded = quiet && silentTtl < lastAnswer;
    lines.push({ a: l.from, b: l.to, cls: !quiet ? "live" : forwarded ? "inferred" : "idle", w: 1 + 1.6 * l.flows / maxF,
                 title: forwarded ? `router does not answer probes, but later hops do: it forwards this traffic (${l.flows} of ${path.flows || "?"} flows)` : `${l.flows} of ${path.flows || "?"} flows` });
  }
  // routers found only by the classic round, or data without links: the link is not observed -> dotted
  for (let c = 1; c < cols.length; c++) for (const k of cols[c] || []) {
    const n = nodes.find((x) => x.key === k);
    if (seen.has(k) || n.kind === "gone") continue;
    for (const p of (cols[c - 1] || []).filter((p) => nodes.find((x) => x.key === p).kind !== "gone")) lines.push({ a: p, b: k, cls: "idle", w: 1, title: "link not observed" });
  }
  const live = new Set(lines.filter((l) => l.cls === "live").flatMap((l) => [l.a, l.b]));
  if (!view) for (const l of t.prev_path?.links || []) if (pos[l.from] && pos[l.to] && (gone.has(l.from) || gone.has(l.to))) lines.push({ a: l.from, b: l.to, cls: "old", w: 1, title: "previous route" });
  // latency added by each link: router rtt minus the rtt of the router before it (the laptop counts as 0)
  const rttOf = (k) => k === "src" ? 0 : S[k]?.rtt ?? null;
  for (const l of lines) {
    if (l.cls !== "live") continue;
    const a = rttOf(l.a), b = rttOf(l.b);
    if (a != null && b != null) l.delta = b - a;
  }
  const bigD = Math.max(5, ...lines.filter((l) => l.delta != null).map((l) => l.delta));
  let W = 70 + (cols.length - 1) * RTR.col + 90;
  if (!up) {
    const c = cols.length; place("__target", c, "down", t.ip || t.host, "not reached");
    for (const k of cols[c - 1] || []) lines.push({ a: k, b: "__target", cls: "lost", w: 1.2, title: "no answer from here on" });
    W += RTR.col;
  }
  const H = RTR.top + 28 + Math.max(...cols.map((c) => (c || []).length)) * RTR.row;
  const mid = (l) => { const p = pos[l.a], q = pos[l.b]; return { x: (p.x + q.x) / 2, y: (p.y + q.y) / 2 - 5 }; };
  const deltaLabel = (l) => {
    if (l.delta == null) return "";
    const m = mid(l), hot = fault && l.b === fault.router, big = l.delta >= bigD && l.delta >= 5;
    const txt = l.delta < 0.5 ? "≈0" : `+${l.delta.toFixed(l.delta < 10 ? 1 : 0)} ms`;
    return `<text class="dl${hot ? " hot" : big ? " big" : ""}" x="${m.x}" y="${m.y}"><title>latency added between these two routers (from the minute checks)</title>${txt}</text>`;
  };
  const curve = (l) => { const p = pos[l.a], q = pos[l.b], mx = (p.x + q.x) / 2; return `M${p.x + 20},${p.y}C${mx},${p.y} ${mx},${q.y} ${q.x - 20},${q.y}`; };
  // provider bands: consecutive hops run by the same operator share one band with its AS and name
  const colOwner = cols.map((c, i) => {
    if (i === 0) return { key: "lan", label: "Your network" };
    const h = hops.find((x) => x.ttl === i);
    const owners = (h?.addrs || []).map((a) => ownerOf(a.ip, a)).filter(Boolean);
    return owners[0] || null;
  });
  for (let i = 1; i < colOwner.length; i++)          // a silent hop between two hops of one operator belongs to it
    if (!colOwner[i] && colOwner[i - 1] && colOwner.slice(i + 1).find(Boolean)?.key === colOwner[i - 1].key) colOwner[i] = colOwner[i - 1];
  const bands = [];
  colOwner.forEach((o, i) => {
    if (!o) return;
    const last = bands[bands.length - 1];
    if (last && last.key === o.key && last.to === i - 1) last.to = i; else bands.push({ ...o, from: i, to: i });
  });
  const bandSvg = bands.map((b, k) => {
    const x0 = 70 + b.from * RTR.col - RTR.col / 2 + 4, x1 = 70 + b.to * RTR.col + RTR.col / 2 - 4;
    return `<g class="asband ${b.key === "lan" ? "lan" : k % 2 ? "odd" : "even"}"><rect x="${x0}" y="4" width="${x1 - x0}" height="${H - 8}" rx="10"/>
      <text x="${(x0 + x1) / 2}" y="18"><title>${esc(b.label)}</title>${esc(b.label.length > (b.to - b.from + 1) * 18 ? b.label.slice(0, (b.to - b.from + 1) * 18 - 1) + "…" : b.label)}</text></g>`;
  }).join("");
  const ttl = cols.map((c, i) => `<text class="ttl${(c || []).length > 1 ? " multi" : ""}" x="${70 + i * RTR.col}" y="36">${i === 0 ? "" : i + ((c || []).length > 1 ? ` · ${c.length} paths` : "")}</text>`).join("");
  const short = (s, n) => s.length > n ? s.slice(0, n - 1) + "…" : s;
  const icon = (n) => `<g class="rt ${n.kind}${live.has(n.key) ? " on" : ""}" transform="translate(${n.x},${n.y})"><title>${esc(n.label)}${n.sub ? " · " + esc(n.sub) : ""}${n.tip ? "\n" + esc(n.tip) : ""}</title>
    <use href="${n.kind === "src" ? "#ico-laptop" : "#ico-router"}" x="-20" y="-14" width="40" height="28"/>
    <text class="ip" y="30">${esc(short(n.label, 20))}</text><text class="sub" y="43">${esc(short(n.sub || "", 24))}</text></g>`;
  return `<div class="routewrap"><svg class="route" width="${W}" height="${H}" viewBox="0 0 ${W} ${H}">${bandSvg}${ttl}
    ${lines.map((l) => `<path class="ln ${l.cls}${fault && l.b === fault.router ? " hot" : ""}" d="${curve(l)}" stroke-width="${l.w.toFixed(1)}"><title>${esc(l.title)}</title></path>`).join("")}
    ${lines.map(deltaLabel).join("")}
    ${nodes.map(icon).join("")}
    ${fault && pos[fault.router] ? `<text class="faultlbl" x="${pos[fault.router].x}" y="${pos[fault.router].y - 22}">problem starts here</text>` : ""}</svg></div>`;
}

function renderPaths() {
  const P = state.snap.paths;
  if (!P) {
    $("#pathgrid").innerHTML = `<div class="hint">No path data yet. Install the probe: <code>C:\dev\tessera\probe\install-probe.ps1</code> (see probe\README.md).</div>`; return;
  }
  $("#pathshint").innerHTML = (P.stale ? `<span class="pill violation">probe silent for ${Math.round(P.age / 60)} min</span> ` : `last check ${P.age}s ago · `) +
    "Service checked with a TCP handshake every minute; every hop measured with probes that expire exactly there (ICMP by default, TCP-only per target). Bands = network operator (AS). Solid = link carrying traffic (thicker = more flows), faint solid = silent router that still forwards, dotted = not active.";
  const order = [...P.targets].sort((a, b) => a.up - b.up || (b.fault?.state === "fault") - (a.fault?.state === "fault"));
  $("#pathgrid").innerHTML = order.map((t) => {
    const f = t.fault || {};
    const st = !t.up ? "down" : t.loss > 0 || f.state === "fault" ? "degraded" : "up";
    const label = { down: `DOWN${t.down_since ? " since " + fmtTime(t.down_since) : ""}`, degraded: t.loss > 0 ? `${t.loss}% loss` : "slower than usual", up: "reachable" }[st];
    const banner = f.state === "fault" && t.up
      ? `<div class="faultbar">Problem starts at <b>hop ${f.ttl}</b> (${esc(f.router || "no reply")}): ${f.kind === "latency" ? `+${f.excess_ms} ms over its usual ${f.usual_ms} ms` : `${f.loss_pct}% loss, usually ${f.usual_loss}%`}, and it carries on to the destination.</div>`
      : f.state === "learning" ? `<div class="pmeta">Learning what is normal for each hop (${f.samples} of ${33} minutes)…</div>` : "";
    return `<div class="pcard ${st}">
      <div class="phead"><i class="pdot ${st}"></i><div><h4>${esc(t.name)}</h4><div class="meta">${esc(t.host)}${t.ip && t.ip !== t.host ? " · " + esc(t.ip) : ""} · ${(t.method || "icmp").toUpperCase()}${t.port ? " " + t.port : ""}${t.refused ? ' · <span title="the host answered with a TCP reset: reachable, but nothing listens on this port">port closed</span>' : ""}</div></div>
        <div class="pnum"><b>${t.rtt_ms != null ? t.rtt_ms.toFixed(1) + " ms" : "–"}</b><span class="${st}">${label}</span></div></div>
      ${spark(t.series?.length ? t.series : t.history, t.name, t.route_changes)}
      ${banner}
      <div class="pmeta"><span class="hint-inline">hover the line to replay the route · </span>${(t.path?.hops || []).length} hops${t.redundant_hops ? ` · <b>${t.redundant_hops}</b> with redundant routers` : ""}${t.path?.ts ? " · traced " + ago(t.path.ts) : ""}${t.path_changed_at ? ` · <span class="pill medium">route changed ${ago(t.path_changed_at)}</span>` : ""}</div>
      <div class="routebox" data-name="${esc(t.name)}">${hopGraph(t)}</div></div>`;
  }).join("");
}

/* Manage probe targets: the probe re-reads the list every minute. */
const SUGGESTED = [
  { name: "Microsoft 365", host: "outlook.office365.com", port: 443 }, { name: "Teams", host: "teams.microsoft.com", port: 443 },
  { name: "Google Workspace", host: "www.google.com", port: 443 }, { name: "Azure portal", host: "portal.azure.com", port: 443 },
  { name: "AWS", host: "aws.amazon.com", port: 443 }, { name: "Quad9 DNS", host: "9.9.9.9", port: 443 }];
async function manageTargets() {
  let data;
  try { data = JSON.parse(await api("/api/paths/targets")); } catch (e) { toast(`Could not load targets: ${e.message}`); return; }
  const list = data.targets.map((t) => ({ ...t }));
  const draw = () => {
    const have = new Set(list.map((t) => t.host));
    openDrawer(`<h2>Probe targets</h2><div class="meta">${list.length} of ${data.max} · the probe picks up changes within a minute</div>
      <div class="tlist">${list.map((t, i) => `<div class="trow"><div><b>${esc(t.name)}</b><small>${esc(t.host)} · TCP ${t.port} · hops ${t.hops}</small></div>
        <button class="btn ghost tdel" data-i="${i}" title="remove">✕</button></div>`).join("") || '<div class="hint">No targets.</div>'}</div>
      <h4>Add a target</h4>
      <div class="tform"><input id="tname" placeholder="Name, e.g. Microsoft 365" maxlength="40">
        <input id="thost" placeholder="Host or IP, e.g. outlook.office365.com" maxlength="253">
        <div class="trow2"><input id="tport" type="number" min="1" max="65535" value="443" title="TCP port of the service">
        <select id="thops" title="how each hop is measured"><option value="icmp">hops: ICMP (most routers answer)</option><option value="tcp">hops: TCP only (strict)</option></select>
        <button class="btn" id="tadd">Add</button></div></div>
      <div class="tsugg">${SUGGESTED.filter((s) => !have.has(s.host)).map((s) => `<button class="tsug" data-h="${esc(s.host)}" data-n="${esc(s.name)}" data-p="${s.port}">+ ${esc(s.name)}</button>`).join("")}</div>
      <div class="row"><button class="btn" id="tsave">Save</button><span class="hint">The service is checked with a TCP handshake on its port; hops with probes that expire at each router.</span></div>`);
    document.querySelectorAll(".tdel").forEach((b) => b.addEventListener("click", () => { list.splice(+b.dataset.i, 1); draw(); }));
    document.querySelectorAll(".tsug").forEach((b) => b.addEventListener("click", () => {
      $("#tname").value = b.dataset.n; $("#thost").value = b.dataset.h; $("#tport").value = b.dataset.p; }));
    $("#tadd").addEventListener("click", () => {
      const t = { name: $("#tname").value.trim(), host: $("#thost").value.trim().toLowerCase(), port: +$("#tport").value || 443, hops: $("#thops").value };
      if (!t.name || !t.host) { toast("Name and host are needed"); return; }
      if (list.some((x) => x.name.toLowerCase() === t.name.toLowerCase())) { toast("That name is already in the list"); return; }
      if (list.length >= data.max) { toast(`At most ${data.max} targets`); return; }
      list.push(t); draw();
    });
    $("#tsave").addEventListener("click", async () => {
      try {
        await api("/api/paths/targets", { method: "PUT", body: JSON.stringify(list) });
        toast("Saved: the probe picks it up within a minute"); closeDrawer();
      } catch (e) { toast(e.message); }
    });
  };
  draw();
}
document.addEventListener("click", (ev) => { if (ev.target.id === "managetargets") manageTargets(); });

/* Timeline replay: hovering the latency line shows the route and per-hop numbers of that moment. */
const pathHist = {};
async function pathHistory(name) {
  const c = pathHist[name];
  if (c && (c.loading || Date.now() - c.at < 5 * 60 * 1000)) return c.loading || c.data;
  const loading = api(`/api/paths/history?name=${encodeURIComponent(name)}&hours=24`).then(JSON.parse);
  pathHist[name] = { loading };
  try { const data = await loading; pathHist[name] = { at: Date.now(), data }; return data; }
  catch (e) { delete pathHist[name]; throw e; }
}
function replayAt(svg, ev) {
  const name = svg.dataset.name, t = state.snap.paths?.targets.find((x) => x.name === name);
  if (!t) return;
  const series = t.series?.length ? t.series : t.history, r = svg.getBoundingClientRect();
  const i = Math.max(0, Math.min(series.length - 1, Math.round((ev.clientX - r.left) / r.width * (series.length - 1))));
  const [ts, rtt, loss] = series[i];
  const W = 600, x = (W * i / Math.max(1, series.length - 1)).toFixed(1), cur = svg.querySelector(".cur");
  cur.setAttribute("x1", x); cur.setAttribute("x2", x);
  const tip = svg.parentElement.querySelector(".sparktip");
  tip.style.left = `${Math.min(r.width - 150, Math.max(0, ev.clientX - r.left - 60))}px`;
  const when = new Date(ts * 1000), today = new Date().toDateString() === when.toDateString();
  const stamp = (today ? "" : when.toLocaleDateString(undefined, { weekday: "short" }) + " ") + when.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit" });
  tip.textContent = `${stamp} · ${rtt != null ? rtt.toFixed(1) + " ms" : "no answer"}${loss ? ` · ${loss}% loss` : ""}`;
  tip.classList.add("show");
  const box = document.querySelector(`.routebox[data-name="${CSS.escape(name)}"]`);
  const h = pathHist[name]?.data;
  if (!h) { pathHistory(name).then(() => replayAt(svg, ev)).catch(() => {}); return; }
  const route = [...h.routes].reverse().find((x) => x.ts <= ts) || h.routes[0];
  const row = h.hops.reduce((best, x) => (Math.abs(x[0] - ts) < Math.abs((best?.[0] ?? 1e12) - ts) ? x : best), null);
  if (!route) return;
  box.innerHTML = `<div class="replay">Route at <b>${stamp}</b> (${ago(ts)}) · traced ${fmtTime(route.ts)} · move off the line to return to now</div>`
    + hopGraph(t, { path: route, stats: row?.[1], up: loss < 100 });
}
function replayEnd(svg) {
  const name = svg.dataset.name, t = state.snap.paths?.targets.find((x) => x.name === name);
  svg.querySelector(".cur")?.setAttribute("x1", -5); svg.querySelector(".cur")?.setAttribute("x2", -5);
  svg.parentElement.querySelector(".sparktip")?.classList.remove("show");
  const box = document.querySelector(`.routebox[data-name="${CSS.escape(name)}"]`);
  if (box && t) box.innerHTML = hopGraph(t);
}
document.addEventListener("mousemove", (ev) => { const s = ev.target.closest?.(".pspark"); if (s) replayAt(s, ev); });
document.addEventListener("mouseover", (ev) => { const s = ev.target.closest?.(".pspark"); if (s) pathHistory(s.dataset.name).catch(() => {}); });
document.addEventListener("mouseout", (ev) => { const s = ev.target.closest?.(".pspark"); if (s && !s.contains(ev.relatedTarget)) replayEnd(s); });

function renderNoise() {
  const n = state.snap.noise || { records: 0 };
  if (!n.records) {
    $("#noisekpis").innerHTML = `<div class="hint">No blocked inbound traffic in this window${state.snap.panos?.records ? "" : " (no Palo Alto logs loaded)"}.</div>`;
    ["#noisespark", "#noisecards", "#noisetable"].forEach((x) => ($(x).innerHTML = "")); return;
  }
  const box = (v, l) => `<div class="nk"><div class="v">${v.toLocaleString()}</div><div class="l">${l}</div></div>`;
  $("#noisekpis").innerHTML = box(n.records, "blocked attempts") + box(n.sources, "source addresses") + box(n.scanners, "port scanners (10+ ports)")
    + box(n.listed, "in threat feeds") + box(n.threats, "threat signatures (blocked)");
  const max = Math.max(1, ...n.hourly.map((h) => h.count));
  $("#noisespark").innerHTML = n.hourly.map((h) => `<i title="${fmtTime(h.ts)}: ${h.count}" style="height:${Math.max(3, 100 * h.count / max).toFixed(0)}%"></i>`).join("");
  $("#noisecards").innerHTML = `<div class="card"><h5>Targeted ports</h5>${bars(n.ports)}</div><div class="card"><h5>Applications</h5>${bars(n.apps)}</div><div class="card"><h5>Blocking rules</h5>${bars(n.rules)}</div>`;
  $("#noisetable").innerHTML = `<thead><tr><th>Source</th><th>Attempts</th><th>Ports tried</th><th>First</th><th>Last</th><th>Notes</th></tr></thead><tbody>${n.top_sources.map((s) =>
    `<tr><td>${esc(s.ip)}</td><td>${s.count.toLocaleString()}</td><td>${s.ports}</td><td>${fmtTime(s.first)}</td><td>${fmtTime(s.last)}</td><td>${s.scanner ? '<span class="pill medium">scanner</span> ' : ""}${s.listed ? `<span class="pill high">${esc(s.listed)}</span>` : ""}</td></tr>`).join("")}</tbody>`;
}

function renderVulns() {
  const rows = state.snap.nodes.filter((n) => n.vulns).sort((a, b) => b.vulns.risk - a.vulns.risk);
  $("#vulnhint").textContent = state.snap.scanned_images
    ? `${state.snap.scanned_images} image report(s). Risk = severity × exposure from observed traffic; CVEs on CISA's exploited list weigh most.`
    : "No image scans yet. Run scripts\\scan-images.cmd (Trivy) and refresh.";
  $("#vulntable tbody").innerHTML = rows.map((n) => { const v = n.vulns, c = v.counts; return `<tr data-node="${esc(n.id)}">
    <td>${esc(n.name)}</td><td class="wrap">${esc(n.image)}</td><td class="num">${c.CRITICAL ? `<span class="pill critical">${c.CRITICAL}</span>` : 0}</td>
    <td class="num">${c.HIGH}</td><td class="num">${c.MEDIUM}</td><td class="num">${v.kev.length ? `<span class="pill critical">${v.kev.length}</span>` : 0}</td>
    <td class="num">${v.fixable}</td><td class="wrap">${esc(v.exposure.join(", ") || "–")}</td><td class="num"><b>${v.risk}</b></td></tr>`; }).join("")
    || `<tr><td colspan="9" class="empty">No scanned containers.</td></tr>`;
  $$("#vulntable tbody tr[data-node]").forEach((tr) => tr.addEventListener("click", () => showNode(tr.dataset.node)));
}
function renderFwConfig() {
  const c = state.snap.fw_config;
  if (!c) { $("#cfghint").textContent = "no config export: drop running-config.xml into the panos folder"; $("#cfgcards").innerHTML = ""; $("#fwrules tbody").innerHTML = `<tr><td colspan="9" class="empty">No configuration export.</td></tr>`; }
  else {
    $("#cfghint").textContent = c.error ? c.error : `from ${c.file}`;
    const sev = (s) => c.findings.filter((f) => f.severity === s).length;
    $("#cfgcards").innerHTML = `<div class="card"><h5>Objects</h5><div class="kv"><div>Zones</div><div>${c.zones.map((z) => esc(z.name)).join(", ") || "–"}</div>
      <div>Security rules</div><div>${c.rules.length}</div><div>NAT rules</div><div>${c.nat.length}</div><div>Address objects</div><div>${c.addresses}</div></div></div>
      <div class="card"><h5>Rule-base findings</h5><div class="kv"><div><span class="pill critical">critical</span></div><div>${sev("critical")}</div><div><span class="pill high">high</span></div><div>${sev("high")}</div>
      <div><span class="pill medium">medium</span></div><div>${sev("medium")}</div><div><span class="pill low">low</span></div><div>${sev("low")}</div></div></div>
      <div class="card"><h5>Top findings</h5>${c.findings.slice(0, 5).map((f) => `<div class="flowline"><span>${esc(f.rule)}: ${esc(f.text)}</span><span class="pill ${f.severity}">${f.severity}</span></div>`).join("") || '<div class="hint">none</div>'}</div>`;
    const j = (a) => esc(a.join(", "));
    $("#fwrules tbody").innerHTML = c.rules.map((r, i) => `<tr${r.disabled ? ' style="opacity:.5"' : ""}><td>${i + 1}</td><td><b>${esc(r.name)}</b></td><td>${j(r.from)} → ${j(r.to)}</td>
      <td class="wrap">${j(r.source)}</td><td class="wrap">${j(r.destination)}</td><td class="wrap">${j(r.application)}</td><td class="wrap">${j(r.service)}</td>
      <td><span class="pill ${r.action === "allow" ? "allowed" : "violation"}">${esc(r.action)}</span></td>
      <td class="wrap">${r.findings.map((f) => `<span class="pill ${f.severity}" title="${esc(f.text)}">${esc(f.text)}</span>`).join(" ")}</td></tr>`).join("");
  }
  const routes = [...(c?.routes || []).map((r) => ({ ...r, src: "config (static)" })), ...state.snap.fw_routes.map((r) => ({ ...r, src: `live (${r.flags})` }))];
  $("#fwroutes tbody").innerHTML = routes.map((r) => `<tr><td class="cve">${esc(r.dest)}${r.default ? ' <span class="pill info">default</span>' : ""}</td><td>${esc(r.nexthop)}</td>
    <td>${esc(r.interface)}</td><td>${esc(r.metric)}</td><td>${esc(r.src)}</td></tr>`).join("") || `<tr><td colspan="5" class="empty">No routes: export the config or save "show routing route" output as panos/routes.txt</td></tr>`;
}

/* ---------------------------------------------------------------- wiring */
function showView(v) {
  $$("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.view === v));
  $$(".view").forEach((s) => s.classList.toggle("active", s.id === `view-${v}`));
  if (v === "map" && cy) { cy.resize(); }
}
function schedule() { clearInterval(timer); if ($("#auto").checked) timer = setInterval(load, 30000); }

document.addEventListener("DOMContentLoaded", async () => {
  cytoscape.use(cytoscapeFcose);
  $$("#tabs button").forEach((b) => b.addEventListener("click", () => showView(b.dataset.view)));
  $("#kpis").addEventListener("click", (e) => { const k = e.target.closest(".kpi"); if (k) goKpi(k.dataset.go); });
  $("#kpis").addEventListener("keydown", (e) => { const k = e.target.closest(".kpi"); if (k && (e.key === "Enter" || e.key === " ")) { e.preventDefault(); goKpi(k.dataset.go); } });
  $("#hours").addEventListener("change", () => { if (cy) { cy.destroy(); cy = null; } load(); });
  $("#refresh").addEventListener("click", load);
  $("#auto").addEventListener("change", schedule);
  $("#search").addEventListener("input", (e) => { state.search = e.target.value; applyFilter(); });
  $("#fit").addEventListener("click", () => cy && cy.fit(undefined, 40));
  $("#stale").addEventListener("click", () => {
    state.showStale = !state.showStale;
    $("#stale").textContent = state.showStale ? "Hide stale" : `Stale (${state.snap.nodes.filter((n) => n.stale).length})`;
    renderMap();
  });
  $("#relayout").addEventListener("click", () => { organic = !organic; $("#relayout").textContent = organic ? "Architecture" : "Organic"; if (cy) layout(); });
  $("#drawerclose").addEventListener("click", closeDrawer);
  document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeDrawer(); });
  $("#flowfilter").addEventListener("input", renderFlows);
  $("#onlyviol").addEventListener("change", renderFlows);
  $$("#flowtable th").forEach((th) => th.addEventListener("click", () => {
    state.sort = { k: th.dataset.k, asc: state.sort.k === th.dataset.k ? !state.sort.asc : false }; renderFlows(); }));
  $$("#obkind button").forEach((b) => b.addEventListener("click", () => { state.obKind = b.dataset.s; $$("#obkind button").forEach((x) => x.classList.toggle("active", x === b)); renderOnboarding(); }));
  $$("#obstatus button").forEach((b) => b.addEventListener("click", () => { state.obStatus = b.dataset.s; $$("#obstatus button").forEach((x) => x.classList.toggle("active", x === b)); renderOnboarding(); }));
  $$("#evsev button").forEach((b) => b.addEventListener("click", () => { state.evSev = b.dataset.s; $$("#evsev button").forEach((x) => x.classList.toggle("active", x === b)); renderEvents(); }));
  $$("#evsrc button").forEach((b) => b.addEventListener("click", () => { state.evSrc = b.dataset.s; $$("#evsrc button").forEach((x) => x.classList.toggle("active", x === b)); renderEvents(); }));
  $("#policysave").addEventListener("click", () => saveConfig("policy"));
  $("#rulessave").addEventListener("click", () => saveConfig("rules"));
  $("#policyreload").addEventListener("click", () => loadConfig("policy"));
  $("#rulesreload").addEventListener("click", () => loadConfig("rules"));
  $("#propose").addEventListener("click", async () => {
    try { state.proposal = await api(`/api/policy/propose?hours=${$("#hours").value}`, { method: "POST" });
      $("#proposal").textContent = state.proposal; $("#proposal").classList.remove("muted"); $("#useproposal").disabled = false;
    } catch (e) { toast(e.message); }
  });
  $("#useproposal").addEventListener("click", () => { $("#policytext").value = state.proposal; toast("Copied into the editor. Review, then Save."); });
  await Promise.all([loadConfig("policy"), loadConfig("rules")]).catch(() => {});
  await load();
  schedule();
});
