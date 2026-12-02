/* Mikrotik Command Center -- core: state, live stream, API, formatting, shared UI (modal, drawer,
   toasts, command palette). Pages live in views.js, the traffic map in map.js, charts in charts.js. */
"use strict";

const $ = (s, el) => (el || document).querySelector(s);
const $$ = (s, el) => Array.from((el || document).querySelectorAll(s));
const esc = (v) => String(v == null ? "" : v).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));

/* ---------------- formatting ---------------- */
const fmt = {
  bps(v) {
    if (v == null || isNaN(v)) return "—";
    const u = ["b/s", "kb/s", "Mb/s", "Gb/s", "Tb/s"];
    let i = 0;
    while (Math.abs(v) >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return (i === 0 ? v.toFixed(0) : v >= 100 ? v.toFixed(0) : v >= 10 ? v.toFixed(1) : v.toFixed(2)) + " " + u[i];
  },
  bpsParts(v) {
    const s = fmt.bps(v).split(" ");
    return [s[0], s[1] || ""];
  },
  bytes(v) {
    if (v == null || isNaN(v)) return "—";
    const u = ["B", "KB", "MB", "GB", "TB", "PB"];
    let i = 0;
    while (Math.abs(v) >= 1024 && i < u.length - 1) { v /= 1024; i++; }
    return (i === 0 ? v.toFixed(0) : v.toFixed(1)) + " " + u[i];
  },
  pct(v) { return v == null || isNaN(v) ? "—" : Math.round(v) + "%"; },
  ago(ts) {
    if (!ts) return "—";
    const t = typeof ts === "number" ? ts * 1000 : Date.parse(ts);
    const s = Math.max(0, (Date.now() - t) / 1000);
    if (s < 5) return "just now";
    if (s < 60) return Math.floor(s) + "s ago";
    if (s < 3600) return Math.floor(s / 60) + "m ago";
    if (s < 86400) return Math.floor(s / 3600) + "h " + Math.floor((s % 3600) / 60) + "m ago";
    return Math.floor(s / 86400) + "d ago";
  },
  dur(s) {
    s = Math.max(0, Math.floor(s || 0));
    const d = Math.floor(s / 86400), h = Math.floor((s % 86400) / 3600), m = Math.floor((s % 3600) / 60);
    if (d) return d + "d " + h + "h";
    if (h) return h + "h " + m + "m";
    if (m) return m + "m " + (s % 60) + "s";
    return s + "s";
  },
  time(ts) {
    const d = typeof ts === "number" ? new Date(ts * 1000) : new Date(ts);
    return d.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit", second: "2-digit", hour12: false });
  },
};

/* ---------------- icons ---------------- */
const ICON = {
  shield: '<svg viewBox="0 0 24 24"><path d="M12 3l7 3v6c0 4.5-3 7.5-7 9-4-1.5-7-4.5-7-9V6z"/></svg>',
  block: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8.5"/><path d="M6 6l12 12"/></svg>',
  cut: '<svg viewBox="0 0 24 24"><path d="M4 12h5M15 12h5M10 8l4 8"/></svg>',
  quarantine: '<svg viewBox="0 0 24 24"><rect x="4" y="4" width="16" height="16" rx="3"/><path d="M9 12h6"/></svg>',
  undo: '<svg viewBox="0 0 24 24"><path d="M9 14L4 9l5-5"/><path d="M4 9h10a6 6 0 0 1 0 12h-3"/></svg>',
  check: '<svg viewBox="0 0 24 24"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg>',
  x: '<svg viewBox="0 0 24 24"><path d="M6 6l12 12M18 6L6 18"/></svg>',
  power: '<svg viewBox="0 0 24 24"><path d="M12 3v8"/><path d="M6.3 7.5a8 8 0 1 0 11.4 0"/></svg>',
  eye: '<svg viewBox="0 0 24 24"><path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12z"/><circle cx="12" cy="12" r="3"/></svg>',
  host: '<svg viewBox="0 0 24 24"><rect x="3" y="4" width="18" height="12" rx="2"/><path d="M8 20h8M12 16v4"/></svg>',
  globe: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c3 3.5 3 14.5 0 18M12 3c-3 3.5-3 14.5 0 18"/></svg>',
  bolt: '<svg viewBox="0 0 24 24"><path d="M13 2L4 14h7l-1 8 9-12h-7z"/></svg>',
  page: '<svg viewBox="0 0 24 24"><rect x="4" y="3" width="16" height="18" rx="2"/><path d="M8 8h8M8 12h8M8 16h5"/></svg>',
  alert: '<svg viewBox="0 0 24 24"><path d="M12 3l9.5 17h-19z"/><path d="M12 10v4M12 17.5v.01"/></svg>',
  pin: '<svg viewBox="0 0 24 24"><path d="M9 3h6l-1 6 3 3v2H7v-2l3-3z"/><path d="M12 14v7"/></svg>',
  target: '<svg viewBox="0 0 24 24"><circle cx="12" cy="12" r="8"/><circle cx="12" cy="12" r="3"/></svg>',
  pause: '<svg viewBox="0 0 24 24"><path d="M8 5v14M16 5v14"/></svg>',
  play: '<svg viewBox="0 0 24 24"><path d="M7 4.5v15l13-7.5z"/></svg>',
};

/* ---------------- API ---------------- */
const api = {
  async get(path) {
    const r = await fetch(path, { headers: { Accept: "application/json" } });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  },
  async post(path, body) {
    const r = await fetch(path, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-MCC": "1" },
      body: JSON.stringify(body || {}),
    });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.statusText);
    return j;
  },
};

/* ---------------- state + events ---------------- */
const S = {
  snap: null, hist: { ifaces: {}, health: [], switch: {} }, threats: new Map(), actions: new Map(), logs: [],
  entries: [], config: {}, rules: {}, ignore: [], pins: [], connected: false, lastTick: 0, seenThreats: new Set(),
};
const HIST_MAX = 1800;
const bus = {};
function on(ev, fn) { (bus[ev] = bus[ev] || []).push(fn); }
function emit(ev, data) { (bus[ev] || []).forEach((fn) => { try { fn(data); } catch (e) { console.error(e); } }); }

function pushHist(arr, row) {
  arr.push(row);
  if (arr.length > HIST_MAX) arr.splice(0, arr.length - HIST_MAX);
}

let es = null;
function connectStream() {
  if (es) es.close();
  es = new EventSource("/api/stream");
  es.addEventListener("state", (e) => {
    const st = JSON.parse(e.data);
    S.snap = st.snapshot;
    S.hist = st.history || { ifaces: {}, health: [], switch: {} };
    S.threats = new Map(st.threats.map((t) => [t.id, t]));
    st.threats.forEach((t) => S.seenThreats.add(t.id + ":" + t.first_seen));
    S.actions = new Map(st.actions.map((a) => [a.id, a]));
    S.logs = st.logs || [];
    S.entries = st.entries || [];
    S.config = st.config || {};
    S.rules = st.rules || {};
    S.ignore = st.ignore || [];
    S.pins = st.pins || [];
    S.categories = st.categories || [];
    S.kinds = st.kinds || [];
    if (onBuild(st.build)) return;
    checkSkew(st);
    S.connected = true;
    setReconnect(false);
    emit("state");
    emit("tick");
    api.get("/api/advisor").then((a) => { S.advisor = a; }).catch(() => {});  // threat cards link to matching advice
  });
  es.addEventListener("tick", (e) => {
    const snap = JSON.parse(e.data);
    S.snap = snap;
    S.lastTick = Date.now();
    const t = snap.t;
    for (const i of snap.ifaces) pushHist(S.hist.ifaces[i.name] = S.hist.ifaces[i.name] || [], [t, i.rx_bps, i.tx_bps]);
    if (snap.router && snap.router.cpu != null) {
      const mem = snap.router.mem_total ? snap.router.mem_used * 100 / snap.router.mem_total : 0;
      pushHist(S.hist.health, [t, snap.router.cpu, mem]);
    }
    if (snap.lan) pushHist(S.hist.lan = S.hist.lan || [], [t, snap.lan.to_clients_bps, snap.lan.to_servers_bps]);
    for (const sw of snap.switches || []) {
      const h = S.hist.switch[sw.id] = S.hist.switch[sw.id] || {};
      for (const p of sw.ports || []) if (p.rx_bps != null) pushHist(h[p.n] = h[p.n] || [], [t, p.rx_bps, p.tx_bps || 0]);
    }
    emit("tick");
  });
  es.addEventListener("threat", (e) => {
    const t = JSON.parse(e.data);
    S.threats.set(t.id, t);
    const key = t.id + ":" + t.first_seen;
    if (!S.seenThreats.has(key)) {
      S.seenThreats.add(key);
      if (t.status === "open") threatToast(t);
    }
    emit("threats", t);
  });
  es.addEventListener("action", (e) => {
    const a = JSON.parse(e.data);
    S.actions.set(a.id, a);
    emit("actions", a);
  });
  es.addEventListener("logs", (e) => {
    const rows = JSON.parse(e.data);
    S.logs.push(...rows);
    if (S.logs.length > 3000) S.logs.splice(0, S.logs.length - 3000);
    emit("logs", rows);
  });
  es.addEventListener("status", () => {});
  es.addEventListener("ignore", (e) => { S.ignore = JSON.parse(e.data); emit("ignore"); });
  es.addEventListener("pins", (e) => { S.pins = JSON.parse(e.data); emit("pins"); });
  es.addEventListener("setup", (e) => emit("setup", JSON.parse(e.data)));
  es.addEventListener("advisor", (e) => { S.advisor = JSON.parse(e.data); emit("advisor"); });
  es.addEventListener("resync", () => { es.close(); setTimeout(connectStream, 300); });
  es.onerror = () => { setReconnect(true); };
}
/* ---------------- traffic types: colours, colour mode, focus ---------------- */
// Category definitions come from the server (mcc/classify.py) with a fixed hue each, so a type is the
// same colour in every theme. by = "type" | "direction"; focus = one type highlighted everywhere.
const Types = {
  by: (() => { try { return localStorage.getItem("mcc-color-by") || "type"; } catch (e) { return "type"; } })(),
  focus: null,
  def(id) { return (S.categories || []).find((c) => c.id === id) || { id, label: id, hue: 0, c: 0, l: 0.56 }; },
  label(id) { return this.def(id).label; },
  // the map and globe ask for a colour per particle per frame: compute each once (cleared on a theme
  // change or new category definitions), never per call
  _cache: new Map(),
  color(id, alpha) {
    const key = alpha === undefined ? id : id + "|" + alpha;
    let c = this._cache.get(key);
    if (c) return c;
    const d = this.def(id), light = document.documentElement.dataset.theme === "light";
    const l = d.l === undefined ? (light ? 0.58 : 0.76) : light ? d.l - 0.18 : d.l;
    c = `oklch(${l} ${d.c} ${d.hue}${alpha === undefined ? "" : " / " + alpha})`;
    this._cache.set(key, c);
    return c;
  },
  setBy(by) {
    this.by = by;
    try { localStorage.setItem("mcc-color-by", by); } catch (e) { /* private mode */ }
    emit("types");
  },
  toggleFocus(id) { this.focus = this.focus === id ? null : id; emit("types"); },
  /* weighted pick from {cat: bps}: a particle carries one type, in proportion to the mix */
  pick(cats) {
    let total = 0;
    for (const k in cats) total += cats[k];
    if (!total) return "other";
    let r = Math.random() * total;
    for (const k in cats) { r -= cats[k]; if (r <= 0) return k; }
    return Object.keys(cats)[0];
  },
  /* "■ Video & music streaming 12 Mb/s" lines for tooltips and the drawer, biggest first */
  mixHtml(cats, max) {
    const rows = Object.entries(cats || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]).slice(0, max || 4);
    return rows.map(([k, v]) => `<div class="tmix"><i style="background:${this.color(k)}"></i>${esc(this.label(k))}<span>${fmt.bps(v)}</span></div>`).join("");
  },
  /* a thin stacked bar of a {cat: bps} mix */
  barHtml(cats) {
    const rows = Object.entries(cats || {}).filter(([, v]) => v > 0).sort((a, b) => b[1] - a[1]);
    const total = rows.reduce((a, [, v]) => a + v, 0) || 1;
    return `<div class="tbar">${rows.map(([k, v]) => `<i style="width:${((v / total) * 100).toFixed(2)}%;background:${this.color(k)}" title="${esc(this.label(k))}: ${fmt.bps(v)} (${Math.round((v / total) * 100)}%)"></i>`).join("")}</div>`;
  },
  /* the legend shown over the map / globe: types present, clickable to focus */
  legend(types) {
    if (this.by !== "type") {
      return '<span><i style="background:var(--in)"></i>download</span><span><i style="background:var(--out)"></i>upload</span><span><i style="background:var(--crit)"></i>threat</span>';
    }
    return (types || []).filter((t) => t.bps > 0).map((t) => `<button class="tl ${this.focus === t.id ? "on" : ""} ${this.focus && this.focus !== t.id ? "dim" : ""}" data-type="${esc(t.id)}" title="${esc(t.label)}: ${fmt.bps(t.bps)} · click to highlight">
        <i style="background:${this.color(t.id)}"></i>${esc(t.label)}</button>`).join("") + '<span><i style="background:var(--crit)"></i>threat</span>';
  },
};
on("state", () => { Types._cache.clear(); emit("types"); });
on("theme", () => Types._cache.clear());

/* MCC restarted on different code? This tab is running the old JavaScript: reload it (the URL,
   and with it the page you're on, is kept). True when a reload is under way. */
function onBuild(build) {
  if (!build) return false;
  if (S.build && S.build !== build) {
    setReconnect(false);
    toast("MCC was updated", "Reloading the console…", { ms: 4000 });
    setTimeout(() => location.reload(), 600);
    return true;
  }
  S.build = build;
  return false;
}
/* The page files are read from disk on every load, but the server process runs the code it started
   with. After an update without a restart the two disagree: the page has features the server doesn't
   feed (everything then looks empty or "other"). Say so plainly. */
function checkSkew(info) {
  const older = !info || !info.build;                       // a server from before build ids existed
  const changed = !older && info.build_disk && info.build_disk !== info.build;
  let bar = $("#update-bar");
  if (!older && !changed) { if (bar) bar.remove(); return; }
  if (!bar) {
    bar = document.createElement("div");
    bar.id = "update-bar";
    bar.className = "update-bar";
    $("#tabs").after(bar);
  }
  bar.innerHTML = `${ICON.alert}<span><b>MCC was updated but is still running the old version.</b> Restart it to apply:
    run <span class="mono">restart-mcc.cmd</span> (or <span class="mono">python mcc.py --replace</span>).
    ${older ? "Until then some features, such as traffic types, stay empty." : ""}</span>`;
}
setInterval(() => {
  if (!S.connected) return;
  api.get("/api/build").then(checkSkew).catch((e) => { if (/no such endpoint/i.test(e.message)) checkSkew(null); });
}, 60000);
let reconnectEl = null;
function setReconnect(on) {
  if (on && !reconnectEl) {
    reconnectEl = document.createElement("div");
    reconnectEl.className = "reconnect";
    reconnectEl.textContent = "Lost the live feed — reconnecting…";
    document.body.appendChild(reconnectEl);
  } else if (!on && reconnectEl) { reconnectEl.remove(); reconnectEl = null; }
}

/* ---------------- header ---------------- */
function chip(label, cls, title, href) {
  const tag = href ? "a" : "span";
  return `<${tag} class="chip ${cls}" title="${esc(title)}"${href ? ` href="${href}"` : ""}><i></i>${esc(label)}</${tag}>`;
}
function renderHeader() {
  const s = S.snap;
  if (!s) return;
  const st = s.status, r = s.router || {};
  const rid = $("#router-id");
  if (st.router.state === "ok" || r.identity) {
    rid.innerHTML = `<b>${esc(r.identity || "router")}</b> · ${esc(r.board || "")} · RouterOS ${esc((r.version || "").split(" ")[0])}` +
      (r.uptime ? ` · up ${esc(fmt.dur(r.uptime_s))}` : "");
  } else rid.innerHTML = '<span class="muted">not connected</span>';
  const rs = st.router.state;
  const chips = [
    chip("Router", rs === "ok" && !st.router.stale ? "ok" : rs === "disconnected" ? "" : "bad",
      rs === "ok" ? "REST API polling OK" : (st.router.error || rs), "#/setup"),
    chip("Flows", st.flows.live ? "ok" : st.flows.packets ? "warn" : "",
      st.flows.live ? `${st.flows.rate.toFixed(1)} records/s on UDP ${st.flows.port}` : "No IPFIX/NetFlow arriving — see Setup", "#/setup"),
    chip("Syslog", st.syslog.live ? "ok" : st.syslog.packets ? "warn" : "",
      st.syslog.live ? `receiving on UDP ${st.syslog.port}` : "No syslog arriving — MCC reads the router's memory log instead", "#/setup"),
    chip(st.switch.count > 1 ? "Switches" : "Switch", st.switch.state === "ok" ? "ok" : st.switch.state === "off" ? "" : "bad",
      st.switch.state === "ok" ? (st.switch.count > 1 ? `${st.switch.ok} switches polling OK` : `${st.switch.kind === "routeros" ? "RouterOS REST" : "SwOS"} polling OK`)
        : st.switch.state === "off" ? (st.switch.count ? "no switch connected — enter the password in Setup" : "no switch added") : st.switch.error, "#/topology"),
  ];
  $("#chips").innerHTML = chips.join("");
  const lvl = s.level || "calm";
  Theme.onLevel(lvl);  // reactive ambience
  const lb = $("#level");
  lb.className = "level " + lvl;
  lb.textContent = lvl.toUpperCase();
  $("#frame").className = "frame lvl-" + lvl;
  const nOpen = s.counts.threats_open;
  $("#nb-threats").textContent = nOpen || "";
  $("#nb-actions").textContent = s.counts.actions_pending || "";
  $("#nb-actions").className = "badge info";
  const nAdv = s.counts.advisor_open || 0;
  $("#nb-advisor").textContent = nAdv || "";
  $("#nb-advisor").className = "badge" + (s.counts.advisor_high ? "" : " info");
  // VPN tab: a tunnel that is down (or silent) shows on the tab wherever you are
  const tun = ((s.vpn || {}).tunnels || []).filter((t) => t.status === "down" || t.status === "stale");
  const nv = $("#nb-vpn");
  if (nv) { nv.textContent = tun.length ? "!" : ""; nv.title = tun.map((t) => `${t.name} ${t.status}`).join(", "); }
  // Plex tab: once a server is configured, a reachability or remote-access problem shows wherever you are
  const pl = st.plex || {}, pnet = (s.plex || {}).net || {};
  const plexIssues = [];
  if (pl.host) {
    if (pl.state === "error" || pl.stale) plexIssues.push(pl.error || "Plex server unreachable");
    if (pnet.nat && pnet.nat !== "ok") plexIssues.push("NAT rule " + pnet.nat);
    if (pnet.ddns_mismatch) plexIssues.push("DDNS address mismatch");
    if (pnet.bth_enabled && pnet.bth_status && pnet.bth_status !== "running") plexIssues.push("Back to Home VPN " + pnet.bth_status);
  }
  const np = $("#nb-plex");
  if (np) { np.textContent = plexIssues.length ? "!" : ""; np.title = plexIssues.join(", "); }
  const needSetup = st.router.state === "ok" && !st.flows.live && !st.syslog.live;
  $("#nb-setup").textContent = st.router.state !== "ok" ? "!" : needSetup ? "1" : "";
  document.title = (nOpen ? `(${nOpen}) ` : "") + "Mikrotik Command Center";
}
function tickClock() {
  const d = new Date();
  $("#clock").innerHTML = `${d.toLocaleTimeString([], { hour12: false })}<br>${d.toISOString().slice(11, 19)} UTC`;
}

/* ---------------- toasts ---------------- */
function toast(title, body, opts) {
  opts = opts || {};
  const el = document.createElement("div");
  el.className = "toast";
  if (opts.sev) el.style.setProperty("--sv", `var(--${{ critical: "crit", high: "high", medium: "med", low: "low" }[opts.sev] || "info"})`);
  if (opts.bad) el.style.setProperty("--sv", "var(--crit)");
  if (opts.good) el.style.setProperty("--sv", "var(--ok)");
  el.innerHTML = `<b>${esc(title)}</b>${body ? `<span class="muted">${esc(body)}</span>` : ""}`;
  el.onclick = () => { el.remove(); if (opts.onclick) opts.onclick(); };
  $("#toasts").appendChild(el);
  setTimeout(() => el.remove(), opts.ms || 6000);
  while ($("#toasts").children.length > 5) $("#toasts").firstChild.remove();
}
function threatToast(t) {
  if (!["critical", "high", "medium"].includes(t.severity)) return;
  toast(t.title, t.summary, { sev: t.severity, ms: t.severity === "critical" ? 12000 : 7000, onclick: () => go("threats", { id: t.id }) });
}

/* ---------------- tooltip ---------------- */
const tip = {
  show(html, x, y) {
    const el = $("#tip");
    el.innerHTML = html;
    el.style.display = "block";
    const w = el.offsetWidth, h = el.offsetHeight;
    el.style.left = Math.min(window.innerWidth - w - 8, x + 14) + "px";
    el.style.top = Math.min(window.innerHeight - h - 8, y + 14) + "px";
  },
  hide() { $("#tip").style.display = "none"; },
};

/* ---------------- modal ---------------- */
function openModal(html, onMount) {
  const wrap = $("#modal");
  wrap.innerHTML = `<div class="modal" role="dialog" aria-modal="true">${html}</div>`;
  wrap.classList.add("open");
  wrap.setAttribute("aria-hidden", "false");
  wrap.onclick = (e) => { if (e.target === wrap) closeModal(); };
  if (onMount) onMount($(".modal", wrap));
  const f = $("[autofocus]", wrap) || $(".btn", wrap);
  if (f) f.focus();
}
function closeModal() {
  const wrap = $("#modal");
  wrap.classList.remove("open");
  wrap.setAttribute("aria-hidden", "true");
  wrap.innerHTML = "";
  if (closeModal.after) { const f = closeModal.after; closeModal.after = null; f(); }
}

function changesHtml(changes) {
  if (!changes || !changes.length) return '<div class="note">No changes needed.</div>';
  return `<div class="changes">${changes.map((c) => `
    <div class="change">
      <div class="note-line"><span class="method ${esc(c.method)}">${esc(c.method === "KILL" ? "DELETE ×n" : c.method)}</span>
        <span class="grow">${esc(c.note || "")}</span>${c.keep ? '<span class="pill" title="Stays in place after undo; Setup › Remove takes it out">one-time</span>' : ""}</div>
      <pre>${esc(c.cli)}</pre>
      ${c.method !== "KILL" ? `<pre class="rest">${esc(c.method)} /rest${esc(c.path)}${c.body && Object.keys(c.body).length ? "  " + esc(JSON.stringify(c.body)) : ""}</pre>` : ""}
    </div>`).join("")}</div>`;
}
function stepsHtml(steps) {
  return `<div class="steps">${(steps || []).map((s) => `<div><span class="${s.ok ? "okk" : "bad"}">${s.ok ? "✓" : "✗"}</span><span>${esc(s.cli || "")} <span class="faint">→ ${esc(s.result || "")}</span></span></div>`).join("")}</div>`;
}

/* ---------------- responses: propose -> review -> confirm ---------------- */
const TIMEOUT_LABEL = { "15m": "15 min", "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "0": "permanent" };

async function respond(kind, params, reason, threatId) {
  let rec;
  try {
    rec = await api.post("/api/actions/propose", { kind, params, reason: reason || "", threat_id: threatId || "" });
  } catch (e) {
    toast("Can't prepare that", e.message, { bad: true, ms: 9000 });
    return;
  }
  showProposal(rec);
}

function showProposal(rec) {
  const needsAck = rec.params && rec.params.acknowledge_risk === false;
  const hasTimeout = rec.kind === "block_ip" || rec.kind === "quarantine_host";
  openModal(`
    <header><div class="grow"><div class="faint" style="font-size:12px;letter-spacing:.1em;text-transform:uppercase">Proposed response · ${esc(rec.id)}</div>
      <h2>${esc(rec.title)}</h2></div><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="mbody">
      <div>${esc(rec.summary)}</div>
      ${hasTimeout ? `<div class="btnrow"><span class="muted">Duration</span><div class="seg" id="dur">${Object.keys(TIMEOUT_LABEL).map((k) => `<button data-t="${k}" class="${String(rec.params.timeout) === k ? "on" : ""}">${TIMEOUT_LABEL[k]}</button>`).join("")}</div></div>` : ""}
      ${(rec.warnings || []).map((w) => `<div class="callout ${/DANGER/.test(w) ? "bad" : "warn"}">${esc(w)}</div>`).join("")}
      <div><h4 style="margin:4px 0 8px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">Exactly what will change on the router</h4>${changesHtml(rec.changes)}</div>
      <div class="note">${rec.undo && rec.undo.possible ? `Undo: ${esc(rec.undo.why)}.` : `Can't be undone: ${esc((rec.undo || {}).why || "")}.`} Logged as ${esc(rec.id)}.</div>
      ${needsAck ? `<label class="check"><input type="checkbox" id="ack"> I understand this can cut MCC off from the router.</label>` : ""}
    </div>
    <footer><span class="grow faint">Nothing has changed yet.</span>
      <button class="btn" data-dismiss>Don't do it</button>
      <button class="btn danger" data-confirm ${needsAck ? "disabled" : ""} autofocus>${ICON.check} Confirm — apply now</button></footer>`,
  (m) => {
    $("[data-x]", m).onclick = () => { dismiss(rec.id); closeModal(); };
    $("[data-dismiss]", m).onclick = () => { dismiss(rec.id); closeModal(); };
    const ack = $("#ack", m);
    if (ack) ack.onchange = () => { $("[data-confirm]", m).disabled = !ack.checked; };
    const dur = $("#dur", m);
    if (dur) dur.onclick = async (e) => {
      const b = e.target.closest("button[data-t]");
      if (!b || b.classList.contains("on")) return;
      await dismiss(rec.id);
      closeModal();
      respond(rec.kind, Object.assign({}, rec.params, { timeout: b.dataset.t }), rec.reason, rec.threat_id);
    };
    $("[data-confirm]", m).onclick = async (e) => {
      e.target.disabled = true;
      e.target.textContent = "Applying…";
      try {
        const done = await api.post(`/api/actions/${rec.id}/confirm`, { confirm: true, acknowledge_risk: ack ? ack.checked : false });
        showResult(done);
      } catch (err) {
        toast("Not applied", err.message, { bad: true, ms: 10000 });
        closeModal();
      }
    };
  });
}
async function dismiss(id) { try { await api.post(`/api/actions/${id}/dismiss`, {}); } catch (e) { /* already gone */ } }

function showResult(rec) {
  const ok = rec.status === "done";
  openModal(`
    <header><div class="grow"><div class="faint" style="font-size:12px;letter-spacing:.1em;text-transform:uppercase">${esc(rec.id)} · ${ok ? "applied" : "failed"}</div>
      <h2>${ok ? "✓ " : "✗ "}${esc(rec.title)}</h2></div><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="mbody">
      ${ok ? "" : `<div class="callout bad">${esc(rec.error || "")}</div>`}
      ${stepsHtml(rec.steps)}
      ${rec.undo && rec.undo.possible ? `<div class="note">You can undo this any time from Actions.</div>` : ""}
    </div>
    <footer><span class="grow"></span>
      ${rec.undo && rec.undo.possible ? `<button class="btn" data-undo>${ICON.undo} Undo now</button>` : ""}
      <button class="btn primary" data-x autofocus>Close</button></footer>`,
  (m) => {
    $$("[data-x]", m).forEach((b) => (b.onclick = closeModal));
    const u = $("[data-undo]", m);
    if (u) u.onclick = () => askUndo(rec);
  });
  toast(ok ? `${rec.title} — done` : `${rec.title} — failed`, ok ? rec.summary : rec.error, ok ? { good: true } : { bad: true });
}

function askUndo(rec) {
  const created = (rec.created_ids || []).filter((c) => !c.keep && c.id);
  openModal(`
    <header><h2>Undo ${esc(rec.id)}: ${esc(rec.title)}?</h2><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="mbody"><div>${esc(rec.undo.why)}.</div>
      ${created.length ? `<div class="changes">${created.map((c) => `<div class="change"><pre>${esc(cliRemove(c))}</pre></div>`).join("")}</div>` : ""}
    </div>
    <footer><span class="grow"></span><button class="btn" data-x>Cancel</button><button class="btn danger" data-go autofocus>${ICON.undo} Undo</button></footer>`,
  (m) => {
    $$("[data-x]", m).forEach((b) => (b.onclick = closeModal));
    $("[data-go]", m).onclick = async (e) => {
      e.target.disabled = true;
      try {
        const r = await api.post(`/api/actions/${rec.id}/undo`, { confirm: true });
        closeModal();
        toast(r.status === "undone" ? `Undone: ${r.title}` : "Undo failed", r.undo_error || "", r.status === "undone" ? { good: true } : { bad: true });
      } catch (err) { toast("Undo failed", err.message, { bad: true }); closeModal(); }
    };
  });
}
function cliRemove(c) {
  const p = c.path.split("/").filter(Boolean).join(" ");
  return `/${p} remove [find .id=${c.id}]`;
}

/* ---------------- what a device is (mcc/identify.py) ---------------- */
// The server's best guess for each device, with the clues behind it. Shown in Devices, the drawer,
// "New device" threats, Setup and the command palette (type a MAC).
const Ident = {
  ICONS: {
    phone: '<rect x="7" y="2.5" width="10" height="19" rx="2"/><path d="M11 18.5h2"/>',
    tablet: '<rect x="4.5" y="3" width="15" height="18" rx="2"/><path d="M11 18h2"/>',
    computer: '<rect x="3.5" y="4.5" width="17" height="11" rx="1.5"/><path d="M1.5 19.5h21"/>',
    server: '<rect x="4" y="3.5" width="16" height="7" rx="1.5"/><rect x="4" y="13.5" width="16" height="7" rx="1.5"/><path d="M7.5 7h.01M7.5 17h.01"/>',
    nas: '<rect x="5" y="3" width="14" height="18" rx="2"/><path d="M8.5 7.5h7M8.5 11.5h7M8.5 15.5h7"/>',
    tv: '<rect x="2.5" y="4" width="19" height="13" rx="1.5"/><path d="M8 21h8"/>',
    streamer: '<rect x="4" y="8" width="16" height="9" rx="2.5"/><path d="M10.5 10.5l3.5 2-3.5 2z"/>',
    speaker: '<rect x="6" y="2.5" width="12" height="19" rx="3"/><circle cx="12" cy="14.5" r="3.5"/><path d="M12 7h.01"/>',
    console: '<path d="M7 8h10a4 4 0 0 1 4 4v2.5a2.5 2.5 0 0 1-4.5 1.5L15 14H9l-1.5 2A2.5 2.5 0 0 1 3 14.5V12a4 4 0 0 1 4-4z"/><path d="M8 11v2M7 12h2M15.5 11.5h.01M17 13h.01"/>',
    camera: '<rect x="3" y="7" width="13" height="10" rx="2"/><path d="M16 11l5-3v8l-5-3"/>',
    printer: '<path d="M7 9V3h10v6"/><rect x="3" y="9" width="18" height="8" rx="1.5"/><path d="M7 14h10v7H7z"/>',
    smarthome: '<path d="M3.5 11L12 4l8.5 7"/><path d="M6 9.5V20h12V9.5"/><path d="M9.5 14.5a3.5 3.5 0 0 1 5 0M12 17.5h.01"/>',
    network: '<rect x="3" y="13" width="18" height="6" rx="1.5"/><path d="M7 16h.01M10 16h.01"/><path d="M8.5 9.5a5 5 0 0 1 7 0M6 7a8.5 8.5 0 0 1 12 0"/>',
    voip: '<path d="M6 3h3l1.5 4.5-2 1.5a11 11 0 0 0 6.5 6.5l1.5-2L21 15v3a2 2 0 0 1-2 2A16 16 0 0 1 4 5a2 2 0 0 1 2-2z"/>',
    wearable: '<rect x="7" y="7" width="10" height="10" rx="2.5"/><path d="M9 7l.7-4h4.6L15 7M9 17l.7 4h4.6l.6-4"/>',
    car: '<path d="M4 15l1.5-5.5A2 2 0 0 1 7.4 8h9.2a2 2 0 0 1 1.9 1.5L20 15v4H4z"/><path d="M7 19v2M17 19v2M7.5 15h.01M16.5 15h.01"/>',
    vm: '<rect x="3" y="3" width="13" height="13" rx="1.5"/><rect x="8" y="8" width="13" height="13" rx="1.5"/>',
    unknown: '<circle cx="12" cy="12" r="9"/><path d="M9.5 9.5a2.5 2.5 0 1 1 3.5 2.3c-.6.3-1 .9-1 1.6v.6M12 17h.01"/>',
  },
  SOURCE: { you: "You", mac: "MAC", hostname: "Host name", label: "Name", dhcp: "DHCP", neighbor: "Discovery", wifi: "Wi-Fi", traffic: "Traffic", service: "Service" },
  icon(kind) { return `<svg viewBox="0 0 24 24" class="kicon" aria-hidden="true">${this.ICONS[kind] || this.ICONS.unknown}</svg>`; },
  conf(c) {
    const n = { high: 3, medium: 2, low: 1 }[c] || 0;
    return `<span class="conf" title="${esc(c && c !== "none" ? c + " confidence" : "not enough to go on")}" aria-label="${esc(c || "no")} confidence">${[1, 2, 3].map((i) => `<i class="${i <= n ? "on" : ""}"></i>`).join("")}</span>`;
  },
  // "Wi-Fi · iOS · Apple": the second line under a guess
  sub(id) {
    if (!id) return "";
    const bits = [];
    if (id.overridden) bits.push("set by you");
    if (id.os) bits.push(id.os);
    if (id.random) bits.push("private MAC");
    else if (id.vendor && !(id.brand && id.vendor.toLowerCase().includes(id.brand.toLowerCase()))) bits.push(id.vendor);  // "Giga-byte Technology", not "Wyze Labs" again
    if (id.wifi) bits.push("Wi-Fi");
    return bits.join(" · ");
  },
  /* a compact table cell: icon, guess, and what it runs / who made it */
  cell(id) {
    if (!id) return '<span class="faint">—</span>';
    return `<div class="ident" title="${esc(Ident.why(id))}">${this.icon(id.kind)}<div class="who"><b>${esc(id.label)}</b><span>${esc(this.sub(id))}</span></div>${this.conf(id.confidence)}</div>`;
  },
  why(id) { return (id.clues || []).filter((c) => c.w > 0).slice(0, 4).map((c) => "• " + c.text).join("\n") || "No clue yet"; },
  clues(list) {
    return `<ul class="clues">${(list || []).map((c) => `<li class="${c.w > 0 ? "" : "faint"}"><span class="src">${esc(this.SOURCE[c.source] || c.source)}</span><span>${esc(c.text)}</span></li>`).join("")}</ul>`;
  },
  /* the drawer / lookup block: the guess, then every clue behind it */
  block(id) {
    if (!id) return "";
    return `<div class="ident-hero">${this.icon(id.kind)}<div class="grow"><b>${esc(id.label)}</b><div class="note">${esc([id.kind_label, this.sub(id)].filter(Boolean).join(" · ") || "Not enough to go on yet")}</div></div>
      <span class="pill ${{ high: "green", medium: "blue", low: "yellow" }[id.confidence] || ""}">${esc(id.confidence === "none" ? "unknown" : id.confidence + " confidence")}</span></div>
      ${this.clues(id.clues)}`;
  },
  /* "Not right?": MCC's other candidates, each with its own confidence, a manual pick, and a way back to MCC's guess */
  editor(id, mac) {
    if (!id || !mac) return "";
    const word = (c) => ({ high: "High", medium: "Medium", low: "Low" }[c] || "");
    const alts = id.alternatives || [];
    const set = id.overridden ? `<div class="ident-set"><span class="pill blue">set by you</span><span>MCC guessed <b>${esc(id.auto.label)}</b> (${esc(word(id.auto.confidence) || "no")} confidence)</span><button class="btn sm" data-id-reset>Use MCC's guess</button></div>` : "";
    const kinds = (S.kinds || []).map((k) => `<option value="${esc(k.id)}" ${k.id === id.kind ? "selected" : ""}>${esc(k.label)}</option>`).join("");
    return `${set}<details class="ident-fix"><summary>${id.overridden ? "Change it again" : "Not right? Change what it is"}</summary>
      ${alts.length ? `<div class="note">It could also be:</div><div class="ident-alts">${alts.map((a, i) => `<button class="ident-alt" data-id-alt="${i}" title="${esc(a.why || "")}">${this.icon(a.kind)}<span class="who"><b>${esc(a.label)}</b><span>${esc(a.auto ? "MCC's own best guess" : a.why || a.kind_label)}</span></span>${this.conf(a.confidence)}<span class="cw">${esc(word(a.confidence))}</span></button>`).join("")}</div>` : '<div class="note">MCC has no other candidates: pick what it is below.</div>'}
      <div class="ident-manual"><label for="id-kind">Or say what it is</label>
        <select id="id-kind">${kinds}</select>
        <input type="text" id="id-label" maxlength="60" placeholder="Name it (optional), e.g. Kitchen tablet" value="${id.overridden ? esc(id.label) : ""}">
        <button class="btn primary sm" data-id-save>Save</button></div>
      <div class="note">Your answer wins over every clue and is remembered for this device.</div></details>`;
  },
  bindEditor(el, id, mac, done) {
    const send = async (body, msg) => {
      try { await api.post("/api/identity", Object.assign({ mac }, body)); toast(msg, ""); const f = $(".ident-fix", el); if (f) f.open = false; done(); }
      catch (err) { toast("Couldn't save", err.message, { bad: true }); }
    };
    $$("[data-id-alt]", el).forEach((b) => (b.onclick = () => {
      const a = id.alternatives[+b.dataset.idAlt];
      if (a.auto) send({ reset: true }, "Back to MCC's guess");
      else send({ kind: a.kind, brand: a.brand || "", model: a.model || "" }, "Set to " + a.label);
    }));
    $$("[data-id-reset]", el).forEach((b) => (b.onclick = () => send({ reset: true }, "Back to MCC's guess")));
    $$("[data-id-save]", el).forEach((b) => (b.onclick = () => send({ kind: $("#id-kind", el).value, label: $("#id-label", el).value }, "Saved")));
  },
  isMac(q) { return /^[0-9a-f]{2}([:\-]?[0-9a-f]{2}){5}$/i.test(q.trim()) || /^[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}$/i.test(q.trim()); },
  async lookup(mac) {
    let r;
    try { r = await api.get("/api/identify?mac=" + encodeURIComponent(mac)); } catch (err) { toast("Couldn't look it up", err.message, { bad: true }); return; }
    const v = r.vendor || {};
    openModal(`<header><div class="grow"><div class="faint mono">${esc(r.mac)}</div><h2>${esc(v.vendor ? v.vendor : v.random ? "Private (randomized) address" : "Not in the IEEE registry")}</h2></div><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
      <div class="mbody">
        ${v.vendor ? `<dl class="kv"><dt>Prefix</dt><dd>${esc(v.prefix)}</dd><dt>Registry</dt><dd>IEEE ${esc(v.registry)}</dd></dl>` : ""}
        ${r.device ? `<div class="note">On your network now as <b>${esc(r.device.name || r.device.hostname || r.device.ip)}</b> (${esc(r.device.ip || "no address")}).</div>` : '<div class="note">Not on your network right now: this guess comes from the MAC alone.</div>'}
        ${this.block(r.identity)}
        <div id="ident-sec">${this.editor(r.identity, r.mac)}</div>
      </div>
      <footer><span class="grow"></span>${r.device && r.device.ip ? `<button class="btn" data-open="${esc(r.device.ip)}">Open device</button>` : ""}<button class="btn primary" data-x>Close</button></footer>`,
    (mm) => {
      $$("[data-x]", mm).forEach((b) => (b.onclick = closeModal));
      this.bindEditor($("#ident-sec", mm), r.identity, r.mac, () => { closeModal(); this.lookup(mac); });
      $$("[data-open]", mm).forEach((b) => (b.onclick = () => { closeModal(); openHost(b.dataset.open); }));
    });
  },
};

/* ---------------- pinned devices ---------------- */
// Pinned devices are always on the traffic map and first in every list (the server orders them).
// Kept on the MCC server (data/pins.json), so every browser sees the same pins.
const Pins = {
  has(ip) { return (S.pins || []).some((p) => p.ip === ip); },
  async toggle(ip) {
    const pinned = !this.has(ip);
    try {
      const r = await api.post("/api/pins", { ip, pinned });
      S.pins = r.pins;
      emit("pins");
      toast(pinned ? "Pinned " + ip : "Unpinned " + ip, pinned ? "Always on the traffic map and at the top of the lists." : "", { good: true });
    } catch (err) { toast("Couldn't change the pin", err.message, { bad: true }); }
  },
  /* the small pin toggle in a table row (shown on hover, always when pinned) */
  button(ip) {
    const on = this.has(ip);
    return `<button class="pin-btn ${on ? "on" : ""}" data-pin="${esc(ip)}" title="${on ? "Unpin" : "Pin: always on the map and at the top of the lists"}" aria-label="${on ? "Unpin" : "Pin"} ${esc(ip)}" aria-pressed="${on}">${ICON.pin}</button>`;
  },
};
// capture phase: a pin button sits inside a clickable row, and the row must not open the host as well
document.addEventListener("click", (e) => {
  const b = e.target.closest && e.target.closest("[data-pin]");
  if (!b) return;
  e.stopPropagation(); e.preventDefault();
  Pins.toggle(b.dataset.pin);
}, true);
on("pins", () => {
  $$("[data-pin]").forEach((b) => {
    const on = Pins.has(b.dataset.pin);
    b.classList.toggle("on", on);
    b.setAttribute("aria-pressed", on);
  });
  if (drawerIp) loadHost();
});

/* ---------------- one device singled out ---------------- */
// Opening a device (click it on the map or globe, or in any list) singles it out: the map and globe
// show only it and its traffic paths while its drawer is open. Closing the drawer shows everything.
const Select = {
  ip: null, data: null,
  set(ip) { if (this.ip !== ip) { this.ip = ip; this.data = null; emit("select"); } },
  clear() { if (this.ip) { this.ip = null; this.data = null; emit("select"); } },
  loaded(h) { if (h && h.ip === this.ip) { this.data = h; emit("select"); } },
  /* its traffic paths: one per device it talks to, biggest first.
     up/down are seen from the LAN side, like everywhere else */
  paths() {
    const h = this.data;
    if (!h) return [];
    const by = new Map();
    for (const p of h.pairs || []) {
      const mine = p.local === h.ip;
      const other = mine ? p.remote : p.local;
      let x = by.get(other);
      if (!x) {
        x = { ip: other, name: (mine ? p.remote_name : p.local_name) || "", up: 0, down: 0, conns: 0, cats: {}, services: [],
          geo: p.other_geo || null, lan: !h.lan || p.dir === "lan", via: [] };
        by.set(other, x);
      }
      // a LAN-to-LAN conversation where the singled-out host is the far end: turn it around
      const flip = h.lan && !mine;
      x.up += flip ? p.down : p.up; x.down += flip ? p.up : p.down;
      x.conns += p.conns;
      const c = p.cat || "other";
      x.cats[c] = (x.cats[c] || 0) + p.up + p.down;
      if (p.service && !x.services.includes(p.service)) x.services.push(p.service);
      if (p.via && !x.via.includes(p.via)) x.via.push(p.via);
    }
    const list = [...by.values()];
    list.forEach((x) => { x.cat = Object.entries(x.cats).sort((a, b) => b[1] - a[1]).map((e) => e[0])[0] || "other"; });
    return list.sort((a, b) => b.up + b.down - (a.up + a.down));
  },
  /* the strip over the map / globe while something is singled out */
  banner(shown) {
    if (!this.ip) return "";
    const h = this.data, n = h ? this.paths().length : 0;
    const name = (h && h.name) || this.ip;
    return `<span class="sb-dot"></span><span class="sb-t"><b>${esc(name)}</b>${name !== this.ip ? ` <span class="mono faint">${esc(this.ip)}</span>` : ""}
      <span class="faint">· ${h ? `${n} path${n === 1 ? "" : "s"}${shown != null && shown < n ? ` (top ${shown} shown)` : ""}` : "loading…"}</span></span>
      ${Pins.button(this.ip)}<button class="btn sm ghost" data-unselect title="Show all traffic (Esc)">${ICON.x} Show all</button>`;
  },
};
document.addEventListener("click", (e) => { if (e.target.closest("[data-unselect]")) closeDrawer(); });

/* ---------------- host / peer drawer ---------------- */
let drawerIp = null, drawerTimer = null, drawerChart = null;
function openHost(ip) {
  if (!ip) return;
  drawerIp = ip;
  const d = $("#drawer");
  d.classList.add("open");
  d.setAttribute("aria-hidden", "false");
  Select.set(ip);  // (after opening: the map lays itself out around the drawer)
  d.innerHTML = `<header><div class="grow"><div class="faint">${esc(ip)}</div><h2>Loading…</h2></div><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>`;
  $("[data-x]", d).onclick = closeDrawer;
  loadHost();
  clearInterval(drawerTimer);
  drawerTimer = setInterval(loadHost, 2000);
}
function closeDrawer() {
  drawerIp = null;
  clearInterval(drawerTimer);
  const d = $("#drawer");
  d.classList.remove("open");
  d.setAttribute("aria-hidden", "true");
  Select.clear();
  drawerChart = null;
}
async function loadHost() {
  const ip = drawerIp;
  if (!ip) return;
  let h;
  try { h = await api.get("/api/host?ip=" + encodeURIComponent(ip)); } catch (e) { return; }
  if (ip !== drawerIp) return;
  if ($("#drawer .ident-fix[open]")) return;  // don't redraw under someone choosing what a device is
  Select.loaded(h);
  const d = $("#drawer");
  const peer = !h.lan;
  const dev = h.device || {};
  const blocked = h.entries.some((e) => e.list === "mcc-blocked");
  const quarantined = h.entries.some((e) => e.list === "mcc-quarantine");
  const now = h.history.length ? h.history[h.history.length - 1] : null;
  const scrollTop = $(".dbody", d) ? $(".dbody", d).scrollTop : 0;
  const badges = [
    `<span class="pill ${peer ? "blue" : "green"}">${peer ? "Internet" : "LAN"}</span>`,
    h.blocklisted ? '<span class="pill red">on blocklist</span>' : "",
    blocked ? '<span class="pill red">blocked</span>' : "",
    quarantined ? '<span class="pill amber">quarantined</span>' : "",
    h.protected ? `<span class="pill" title="${esc(h.protected)}">protected</span>` : "",
    h.pinned ? '<span class="pill blue">pinned</span>' : "",
  ].join(" ");
  const paths = Select.ip === ip ? Select.paths() : [];
  const where = (g) => (g ? [g.city, g.cc].filter(Boolean).join(", ") : "");
  const pmax = Math.max(1, ...paths.map((x) => Math.max(x.up, x.down)));
  // rate history is kept for LAN hosts; an Internet host's rates are the sum of its paths
  const rateNow = (i, k) => (now ? now[i] : paths.reduce((a, x) => a + x[k], 0));
  const acts = [`<button class="btn sm ${h.pinned ? "on" : ""}" data-pin="${esc(ip)}" title="Pinned devices are always on the traffic map and first in every list">${ICON.pin} ${h.pinned ? "Pinned" : "Pin"}</button>`];
  if (!h.protected) {
    if (blocked) acts.push(`<button class="btn sm" data-act="remove_entry" data-list="mcc-blocked">${ICON.undo} Unblock</button>`);
    else acts.push(`<button class="btn sm danger" data-act="block_ip">${ICON.block} Block</button>`);
    if (!peer) {
      if (quarantined) acts.push(`<button class="btn sm" data-act="remove_entry" data-list="mcc-quarantine">${ICON.undo} Release</button>`);
      else acts.push(`<button class="btn sm" data-act="quarantine_host">${ICON.quarantine} Quarantine</button>`);
    }
    if (h.pairs.length) acts.push(`<button class="btn sm" data-act="kill_connections">${ICON.cut} Drop connections</button>`);
  }
  d.innerHTML = `
    <header><div class="grow"><div class="faint mono">${esc(ip)}</div><h2>${esc(h.name || dev.name || dev.hostname || (peer ? "Internet host" : "LAN host"))}</h2>
      <div style="margin-top:6px">${badges}</div></div><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="dbody">
      ${h.protected ? `<div class="callout">MCC won't block or cut off this address: ${esc(h.protected)}.</div>` : ""}
      <div class="btnrow">${acts.join("")}</div>
      <div class="kpis" style="grid-template-columns:repeat(3,1fr);margin:0">
        <div class="panel kpi"><div class="k in">↓ ${peer ? "to LAN" : "download"}</div><div class="v">${fmt.bps(rateNow(1, "down"))}</div></div>
        <div class="panel kpi"><div class="k out">↑ ${peer ? "from LAN" : "upload"}</div><div class="v">${fmt.bps(rateNow(2, "up"))}</div></div>
        <div class="panel kpi"><div class="k">Conversations</div><div class="v">${h.pairs.length}</div></div>
      </div>
      ${!peer ? `<div class="panel"><div class="body" style="padding:8px"><div class="chart short"><canvas id="hchart"></canvas></div></div></div>` : ""}
      ${h.pairs.length ? (() => { const cats = {}; h.pairs.forEach((p) => { cats[p.cat || "other"] = (cats[p.cat || "other"] || 0) + p.up + p.down; });
        return `<div><h4>Traffic types</h4>${Types.barHtml(cats)}<div style="margin-top:8px">${Types.mixHtml(cats, 8)}</div></div>`; })() : ""}
      ${h.geo ? `<div><h4>Location</h4><dl class="kv"><dt>Where</dt><dd>${esc([h.geo.city, h.geo.region, h.geo.country].filter(Boolean).join(", "))}</dd>
        <dt>Coordinates</dt><dd>${h.geo.lat}, ${h.geo.lon}${h.geo.precision === "country" ? " (country centre)" : ""}</dd></dl></div>` : ""}
      ${dev.identity ? `<div id="ident-sec"><h4>What it is</h4>${Ident.block(dev.identity)}
        ${Ident.editor(dev.identity, dev.mac)}
        <div class="note" style="margin-top:6px">A best guess from what MCC can see. MCC never scans or probes a device to identify it.</div></div>` : ""}
      ${h.device ? `<div><h4>Device</h4><dl class="kv"><dt>MAC</dt><dd>${esc(dev.mac)}</dd>
        <dt>Vendor</dt><dd>${dev.vendor && dev.vendor.vendor ? esc(dev.vendor.vendor + " · " + dev.vendor.prefix) : dev.vendor && dev.vendor.random ? "private (randomized) address" : "—"}</dd>
        <dt>Hostname</dt><dd>${esc(dev.hostname || "—")}</dd>${dev.class_id ? `<dt>DHCP class</dt><dd>${esc(dev.class_id)}</dd>` : ""}
        <dt>Port</dt><dd>${esc(dev.port || dev.iface || "—")}</dd><dt>DHCP</dt><dd>${dev.dhcp ? esc(dev.status || "yes") : "no (ARP only)"}</dd></dl></div>` : ""}
      <div><h4>Traffic paths · ${paths.length}</h4>
        <div class="note" style="margin-bottom:8px">${ICON.target} Singled out on the traffic map and globe. Close this panel (Esc) to see everything again.</div>
        ${paths.length ? `<table class="t paths"><thead><tr><th>${peer ? "LAN host" : "Talks to"}</th><th>Type · services</th><th class="r">Conns</th><th class="r">↓</th><th class="r">↑</th><th></th></tr></thead><tbody>
        ${paths.map((x) => `<tr class="click" data-ip="${esc(x.ip)}"><td><div class="who"><b>${esc(x.name || x.ip)}</b><span>${esc(x.name ? x.ip : "")}${x.lan ? (x.name ? " · " : "") + "LAN" : where(x.geo) ? (x.name ? " · " : "") + esc(where(x.geo)) : ""}</span></div></td>
          <td><span class="tchip" title="${esc(Object.keys(x.cats).map((k) => Types.label(k)).join(", "))}"><i class="tdot" style="background:${Types.color(x.cat)}"></i>${esc(Types.label(x.cat))}</span>${vpnChip(x.via)}
            <div class="faint" style="font-size:11.5px">${esc(x.services.slice(0, 4).join(", "))}${x.services.length > 4 ? ` +${x.services.length - 4}` : ""}</div></td>
          <td class="r num">${x.conns}</td><td class="r num in">${fmt.bps(x.down)}</td><td class="r num out">${fmt.bps(x.up)}</td><td style="width:70px">${rateBars(x.down, x.up, pmax)}</td></tr>`).join("")}
        </tbody></table>` : '<div class="note">No traffic right now.</div>'}</div>
      ${h.threats.length ? `<div><h4>Threats</h4>${h.threats.map((t) => `<div class="tcard ${t.status !== "open" ? "dim" : ""}" style="--sv:var(--${sevVar(t.severity)});border:1px solid var(--line-soft);border-radius:8px;margin-bottom:6px" data-tid="${esc(t.id)}">
        <div class="row1"><span class="sev sv-${esc(t.severity)}">${esc(t.severity)}</span><span class="grow"></span><span class="pill">${esc(t.status)}</span></div><h3>${esc(t.title)}</h3><p>${esc(t.summary)}</p></div>`).join("")}</div>` : ""}
      ${h.actions.length ? `<div><h4>Actions</h4>${h.actions.map((a) => `<div class="btnrow" style="justify-content:space-between;padding:4px 0;border-bottom:1px solid var(--line-soft)"><span><b>${esc(a.id)}</b> ${esc(a.title)}</span><span class="pill ${a.status === "done" ? "green" : a.status === "failed" ? "red" : ""}">${esc(a.status)}</span></div>`).join("")}</div>` : ""}
    </div>`;
  $(".dbody", d).scrollTop = scrollTop;
  $("[data-x]", d).onclick = closeDrawer;
  $$("[data-act]", d).forEach((b) => {
    b.onclick = () => {
      const k = b.dataset.act;
      const params = { ip };
      if (k === "remove_entry") params.list = b.dataset.list;
      respond(k, params, "from the console");
    };
  });
  if (dev.identity) Ident.bindEditor($("#ident-sec", d), dev.identity, dev.mac, loadHost);
  $$("tr[data-ip]", d).forEach((tr) => (tr.onclick = () => openHost(tr.dataset.ip)));
  $$("[data-tid]", d).forEach((c) => (c.onclick = () => { closeDrawer(); go("threats", { id: c.dataset.tid }); }));
  const cv = $("#hchart", d);
  if (cv && window.Charts) {
    Charts.line(cv, [
      { data: h.history.map((r) => [r[0], r[1]]), color: cssVar("--in"), fill: true, label: "↓" },
      { data: h.history.map((r) => [r[0], r[2]]), color: cssVar("--out"), fill: true, label: "↑" },
    ], { window: 600, yfmt: fmt.bps });
  }
}
function sevVar(s) { return { critical: "crit", high: "high", medium: "med", low: "low" }[s] || "info"; }
function cssVar(n) { return getComputedStyle(document.documentElement).getPropertyValue(n).trim(); }

/* ---------------- routing ---------------- */
const VIEWS = {};
let current = null;
function parseHash() {
  const h = location.hash.replace(/^#\/?/, "");
  const [page, qs] = h.split("?");
  const params = {};
  new URLSearchParams(qs || "").forEach((v, k) => (params[k] = v));
  return { page: VIEWS[page] ? page : "overview", params };
}
function go(page, params) {
  const qs = params ? new URLSearchParams(params).toString() : "";
  const target = "#/" + page + (qs ? "?" + qs : "");
  if (location.hash === target) route(); else location.hash = target;
}
function route() {
  const { page, params } = parseHash();
  if (current && current.view.leave) current.view.leave();
  $$("#tabs a").forEach((a) => a.classList.toggle("on", a.dataset.page === page));
  const main = $("#main");
  main.innerHTML = "";
  current = { name: page, view: VIEWS[page], params };
  if (S.snap) current.view.render(main, params); else main.innerHTML = '<div class="empty"><b>Connecting to MCC…</b></div>';
  rendered = !!S.snap;
  Theme.frameWatch();  // Auto rendering: notice a machine that draws slowly
}
/* "state" arrives on the first connect and again on every reconnect. The first time the page is
   drawn; after that it is refreshed in place -- rebuilding it would throw away the globe and the
   map, and every particle in flight with them (a visible restart on any connection hiccup). */
let rendered = false;
on("state", () => {
  if (!current) return;
  if (!rendered) {
    const m = $("#main");
    m.innerHTML = "";
    current.view.render(m, current.params);
    rendered = true;
    return;
  }
  S.reconnects = (S.reconnects || 0) + 1;
  const v = current.view;
  if (v.tick) v.tick();
  if (v.onThreat) v.onThreat();
  if (v.onAction) v.onAction();
  if (v.onLogs) v.onLogs([]);
});
on("tick", () => {
  renderHeader();
  if (current && current.view.tick && S.snap) current.view.tick();
});
on("threats", (t) => { if (current && current.view.onThreat) current.view.onThreat(t); });
on("actions", (a) => { if (current && current.view.onAction) current.view.onAction(a); });
on("logs", (rows) => { if (current && current.view.onLogs) current.view.onLogs(rows); });
on("ignore", () => { if (current && current.view.onIgnore) current.view.onIgnore(); });
on("advisor", () => { if (current && current.view.onAdvisor) current.view.onAdvisor(); });

/* ---------------- command palette ---------------- */
const cmdk = {
  items: [], sel: 0,
  open() {
    const w = $("#cmdk");
    w.innerHTML = `<div class="cmdk"><input type="text" placeholder="Jump to a page, host, IP or threat… (type an IP to act on it)" aria-label="Search"><ul></ul>
      <div class="foot">↑↓ to move · Enter to open · Esc to close</div></div>`;
    w.classList.add("open");
    w.setAttribute("aria-hidden", "false");
    const inp = $("input", w);
    inp.oninput = () => { cmdk.sel = 0; cmdk.search(inp.value); };
    inp.onkeydown = (e) => {
      if (e.key === "ArrowDown") { cmdk.sel = Math.min(cmdk.items.length - 1, cmdk.sel + 1); cmdk.draw(); e.preventDefault(); }
      else if (e.key === "ArrowUp") { cmdk.sel = Math.max(0, cmdk.sel - 1); cmdk.draw(); e.preventDefault(); }
      else if (e.key === "Enter") { const it = cmdk.items[cmdk.sel]; if (it) { cmdk.close(); it.run(); } }
      else if (e.key === "Escape") cmdk.close();
    };
    w.onclick = (e) => { if (e.target === w) cmdk.close(); };
    cmdk.search("");
    inp.focus();
  },
  close() { const w = $("#cmdk"); w.classList.remove("open"); w.setAttribute("aria-hidden", "true"); w.innerHTML = ""; },
  search(q) {
    q = q.trim().toLowerCase();
    const out = [];
    const pages = ["overview", "topology", "vlans", "traffic", "lan", "vpn", "plex", "threats", "actions", "devices", "interfaces", "logs", "setup"];
    const titles = { lan: "LAN: device to device", vpn: "VPN", plex: "Plex", vlans: "VLANs" };
    pages.forEach((p) => out.push({ kind: "page", label: titles[p] || p[0].toUpperCase() + p.slice(1), key: p, run: () => go(p) }));
    out.push({ kind: "layout", label: "Reset this page's layout", run: () => Layout.resetPage() });
    out.push({ kind: "look & feel", label: "Open Theme Studio", key: "theme", run: () => Theme.open() });
    Theme.THEMES.forEach((t) => out.push({ kind: "theme", label: "Theme: " + t.label, key: "theme " + t.label.toLowerCase(),
      run: () => Theme.set({ theme: t.id }) }));
    const snap = S.snap || { traffic: { hosts: [], peers: [] } };
    snap.traffic.hosts.forEach((h) => out.push({ kind: "LAN host", label: `${h.name || h.ip}  ${h.name ? h.ip : ""}`, key: h.ip, run: () => openHost(h.ip) }));
    snap.traffic.peers.forEach((p) => out.push({ kind: "Internet", label: `${p.name || p.ip}  ${p.name ? p.ip : ""}`, key: p.ip, run: () => openHost(p.ip) }));
    for (const t of S.threats.values()) if (t.status === "open" || t.status === "acknowledged") out.push({ kind: "threat", label: t.title, run: () => go("threats", { id: t.id }) });
    let res = q ? out.filter((i) => fuzzy(q, i.label.toLowerCase()) || (i.key || "").startsWith(q)) : out.slice(0, 12);
    if (Ident.isMac(q)) {
      res = [{ kind: "identify", label: `What is ${q.toUpperCase()}? (MAC vendor and best guess)`, run: () => Ident.lookup(q) }].concat(res);
    } else if (/^[0-9a-f.:]{3,}$/i.test(q) && /^\d{1,3}(\.\d{1,3}){3}$|:/.test(q)) {
      res = [{ kind: "inspect", label: `Inspect ${q}`, run: () => openHost(q) },
        { kind: "respond", label: `Block ${q}…`, run: () => respond("block_ip", { ip: q }, "from the command palette") }].concat(res);
    }
    cmdk.items = res.slice(0, 40);
    cmdk.draw();
  },
  draw() {
    const ul = $("#cmdk ul");
    if (!ul) return;
    ul.innerHTML = cmdk.items.map((it, i) => `<li class="${i === cmdk.sel ? "on" : ""}" data-i="${i}"><span class="grow">${esc(it.label)}</span><span class="kind">${esc(it.kind)}</span></li>`).join("") ||
      '<li class="muted">Nothing matches</li>';
    $$("li[data-i]", ul).forEach((li) => (li.onclick = () => { const it = cmdk.items[+li.dataset.i]; cmdk.close(); it.run(); }));
    const on = $("li.on", ul);
    if (on) on.scrollIntoView({ block: "nearest" });
  },
};
function fuzzy(q, s) {
  let i = 0;
  for (const c of s) if (c === q[i]) i++;
  return i === q.length && (s.includes(q.slice(0, 2)));
}

/* ---------------- boot ---------------- */
document.addEventListener("DOMContentLoaded", () => {
  Theme.init();  // theme.js: Theme Studio, palettes, ambience, motion / rendering / density
  $("#theme-btn").onclick = () => (Theme.isOpen() ? Theme.close() : Theme.open());
  $("#cmdk-btn").onclick = () => cmdk.open();
  $("#layout-btn").onclick = () => { Layout.resetPage(); toast("Layout reset", "Drag a panel's right or bottom edge to resize it; double-click an edge to reset one panel.", { good: true }); };
  $("#level").onclick = () => go("threats");
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); cmdk.open(); }
    else if (e.key === "Escape") {
      if ($("#cmdk").classList.contains("open")) cmdk.close();
      else if ($("#modal").classList.contains("open")) { const d = $("[data-dismiss]", $("#modal")); if (d) d.click(); else closeModal(); }
      else if (drawerIp) closeDrawer();
    }
  });
  window.addEventListener("hashchange", route);
  tickClock();
  setInterval(tickClock, 1000);
  setInterval(() => { if (S.lastTick && Date.now() - S.lastTick > 6000) setReconnect(true); }, 2000);
  route();
  connectStream();
});
