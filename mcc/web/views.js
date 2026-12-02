/* Pages. Each view: render(main, params), optional tick(), onThreat(), onAction(), onLogs(), leave(). */
"use strict";

/* ---------------- shared bits ---------------- */
const SEV_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };
const STATUS_PILL = { open: "red", acknowledged: "amber", mitigated: "green", quiet: "", resolved: "", ignored: "blue" };
const IGNORE_FOR = { "24h": "24 hours", "7d": "7 days", "30d": "30 days", "0": "Forever" };

function swKind(sw) { return sw && sw.kind === "routeros" ? "RouterOS" : sw && sw.kind === "swos" ? "SwOS" : "switch"; }
/* "CRS309-1G-8S+ · SwOS 2.17" */
function swSub(sw) {
  const y = (sw && sw.sys) || {};
  return [y.model, y.version && (y.os === "routeros" || /RouterOS/.test(y.version) ? y.version : "SwOS " + y.version)].filter(Boolean).join(" · ");
}

function connected() { return S.snap && S.snap.status.router.state === "ok"; }

function connectBanner() {
  if (!S.snap) return "";
  const r = S.snap.status.router;
  if (r.state === "ok") return "";
  return `<div class="callout ${r.state === "error" ? "bad" : ""}" style="margin-bottom:14px">
    <b>${r.state === "error" ? "Lost the router" : "No router connected"}.</b> ${r.error ? esc(r.error) + ". " : ""}
    <a href="#/setup">Connect it in Setup</a> — passwords stay in memory only, so this is needed after every restart.
    ${S.snap.traffic.conns ? "Until then, traffic still arrives from flow export, but devices show by address or by names MCC remembers: device names come from the router's DHCP leases and DNS cache." : ""}</div>`;
}
function telemetryNudge() {
  if (!connected()) return "";
  const st = S.snap.status;
  if (st.flows.live || st.syslog.live) return "";
  return `<div class="callout warn" style="margin-bottom:14px"><b>Running on the router's REST API only.</b>
    Live connections and the memory log work now; flow export and syslog give MCC complete traffic accounting and
    real-time scan detection. <a href="#/setup">Review the exact router changes</a> — nothing is applied until you approve.</div>`;
}

function whoCell(name, ip) {
  return `<div class="who"><b>${esc(name || ip)}</b>${name ? `<span>${esc(ip)}</span>` : ""}</div>`;
}
function rateBars(down, up, max) {
  max = max || 1;
  const w = (v) => Math.max(1, Math.round(Math.sqrt(v / max) * 100));
  return `<div class="ratebar"><div style="width:${w(down)}%"></div><div class="u" style="width:${w(up)}%"></div></div>`;
}
function hostsTable(list, kind, limit) {
  if (!list.length) return `<div class="empty"><b>No traffic yet</b>${connected() ? "Waiting for the first connection-table read…" : "Connect a router to see traffic."}</div>`;
  const max = Math.max(...list.map((h) => Math.max(h.down, h.up)), 1);
  return `<table class="t"><thead><tr><th>${kind === "peer" ? "Remote" : "Host"}</th><th class="r">↓</th><th class="r">↑</th><th></th></tr></thead><tbody>
    ${list.slice(0, limit || 12).map((h) => `<tr class="click ${h.pinned ? "pinned" : ""} ${h.ip === Select.ip ? "selected" : ""}" data-ip="${esc(h.ip)}">
      <td><div class="who-row">${typeDot(h.cat)}${whoCell(h.name, h.ip + (h.geo ? " · " + (h.geo.city ? h.geo.city + ", " : "") + h.geo.cc : ""))}${Pins.button(h.ip)}</div>${h.threat ? ` <span class="sev sv-${esc(h.threat)}"></span>` : ""}${h.blocked ? ' <span class="pill red">blocked</span>' : ""}</td>
      <td class="r num in">${h.idle ? '<span class="faint">idle</span>' : fmt.bps(h.down)}</td><td class="r num out">${h.idle ? "" : fmt.bps(h.up)}</td><td style="width:90px">${rateBars(h.down, h.up, max)}</td></tr>`).join("")}
  </tbody></table>`;
}
function servicesHtml(list) {
  if (!list.length) return '<div class="empty">No services yet.</div>';
  const max = Math.max(...list.map((s) => s.bps), 1);
  return list.slice(0, 10).map((s) => `<div class="svc"><span>${esc(s.label)} <span class="faint">· ${s.conns}</span></span><span class="num r" style="text-align:right">${fmt.bps(s.bps)}</span>
    <div class="bar"><i style="width:${Math.max(1, (s.bps / max) * 100).toFixed(1)}%"></i></div></div>`).join("");
}
/* ---- traffic types (mcc/classify.py): panel, legend, colour-mode switch ---- */
function typesHtml(types) {
  const list = (types || []).filter((t) => t.bps > 0);
  if (!list.length) return '<div class="empty">No classified traffic yet.</div>';
  const total = list.reduce((a, t) => a + t.bps, 0) || 1;
  return `<div class="tbar big">${list.map((t) => `<i style="width:${((t.bps / total) * 100).toFixed(2)}%;background:${Types.color(t.id)}" title="${esc(t.label)}"></i>`).join("")}</div>
    <div class="types">${list.map((t) => `<div class="trow ${Types.focus === t.id ? "on" : ""} ${Types.focus && Types.focus !== t.id ? "dim" : ""}" data-type="${esc(t.id)}" title="Click to highlight ${esc(t.label)} in the map, globe and conversations">
      <i class="tdot" style="background:${Types.color(t.id)}"></i><span class="tl-name">${esc(t.label)}</span>
      <span class="num faint">${Math.round((t.bps / total) * 100)}%</span><span class="num in">${fmt.bps(t.down)}</span><span class="num out">${fmt.bps(t.up)}</span>
      <span class="faint tl-sub">${t.hosts} host${t.hosts === 1 ? "" : "s"} · ${t.peers} peer${t.peers === 1 ? "" : "s"}</span></div>`).join("")}</div>`;
}
/* VPN: the tunnel interfaces MCC knows, and a chip for a path that went through one */
function vpnNames() { return new Set(((S.snap && S.snap.vpn) || {}).tunnels ? S.snap.vpn.tunnels.map((t) => t.name) : []); }
function vpnChip(via) {
  const vias = Array.isArray(via) ? via : via ? [via] : [];
  const names = vpnNames(), hit = vias.filter((v) => names.has(v));
  return hit.length ? ` <span class="pill vpn" title="through the VPN tunnel ${esc(hit.join(", "))}">VPN</span>` : "";
}
/* qBittorrent torrent states (mcc/qbt.py passes the raw state straight through) */
const QBT_STATE = {
  downloading: ["blue", "downloading"], metaDL: ["blue", "fetching metadata"], forcedDL: ["blue", "downloading"],
  stalledDL: ["amber", "stalled"], queuedDL: ["", "queued"], checkingDL: ["", "checking"],
  pausedDL: ["", "paused"], stoppedDL: ["", "paused"],
  uploading: ["green", "seeding"], stalledUP: ["amber", "stalled"], forcedUP: ["green", "seeding"],
  queuedUP: ["", "queued"], checkingUP: ["", "checking"], pausedUP: ["", "completed"], stoppedUP: ["", "completed"],
  checkingResumeData: ["", "checking"], moving: ["", "moving"], error: ["red", "error"],
  missingFiles: ["red", "missing files"], unknown: ["", "unknown"],
};
function qbtState(s) { return QBT_STATE[s] || ["", s || "unknown"]; }
function qbtPaused(s) { return /^(paused|stopped)/i.test(s || ""); }
function sumSeries(names) {
  const rows = names.map((n) => S.hist.ifaces[n] || []).filter((r) => r.length);
  if (!rows.length) return [[], []];
  const base = rows.reduce((a, r) => (r.length > a.length ? r : a));
  const rx = [], tx = [];
  base.forEach((r, i) => {
    let a = 0, b = 0;
    rows.forEach((o) => { const q = o[o.length - base.length + i]; if (q) { a += q[1]; b += q[2]; } });
    rx.push([r[0], a]); tx.push([r[0], b]);
  });
  return [rx, tx];
}

/* a pinned device in a conversation row */
function pinMark(ip) { return Pins.has(ip) ? `<span class="pin-mark" title="pinned">${ICON.pin}</span>` : ""; }
function typeDot(cat) {
  return cat ? `<i class="tdot" style="background:${Types.color(cat)}" title="${esc(Types.label(cat))}"></i>` : "";
}
/* every live panel: legend over the map/globe and the Type/Direction switch */
function legendTypes(el) {
  const snap = S.snap;
  if (!snap) return [];
  // the LAN and VPN maps colour their own traffic, so their keys list the types that appear there
  const pairs = el.closest("#lan-map") ? (snap.lan || {}).pairs : el.closest("#vpn-map") ? (snap.traffic.vpn || {}).pairs : null;
  if (!pairs) return snap.traffic.types;
  const by = {};
  for (const p of pairs) {
    const t = by[p.cat] || (by[p.cat] = { id: p.cat, label: Types.label(p.cat), bps: 0 });
    t.bps += (p.up || 0) + (p.down || 0);
  }
  return Object.values(by).sort((a, b) => b.bps - a.bps);
}
function refreshTypeUI() {
  $$(".type-legend").forEach((el) => { el.innerHTML = Types.legend(legendTypes(el)); });
  $$(".color-by button").forEach((b) => b.classList.toggle("on", b.dataset.by === Types.by));
}
document.addEventListener("click", (e) => {
  const t = e.target.closest(".type-legend [data-type], .types [data-type], [data-type-filter]");
  if (t) { Types.toggleFocus(t.dataset.type || t.dataset.typeFilter); return; }
  const b = e.target.closest(".color-by [data-by]");
  if (b) Types.setBy(b.dataset.by);
});
on("types", () => {
  refreshTypeUI();
  if (current && current.view.onTypes) current.view.onTypes();
});
on("pins", () => {
  if (!current) return;
  if (current.view.onPins) current.view.onPins();
  else if (current.view.tick && S.snap && (current.name === "overview" || current.name === "traffic")) current.view.tick();
});

function bindRows(root) {
  $$("tr[data-ip]", root).forEach((tr) => (tr.onclick = () => openHost(tr.dataset.ip)));
}

/* Per-second panel refreshes without stutter. Rewriting a few thousand table cells every second costs
   one long frame, and the globe and flow map visibly hitch on it. So a refresh
   - is dropped when the HTML hasn't changed,
   - waits while its panel is scrolled out of view (it's applied the moment the panel comes back),
   - and is applied a few panels per animation frame, never all in one. */
const Live = (() => {
  const queue = new Map();  // element -> after() callback
  let raf = 0;
  const seen = new IntersectionObserver((entries) => entries.forEach((e) => {
    e.target._onScreen = e.isIntersecting;
    if (e.isIntersecting && e.target._pending != null) queue.set(e.target, e.target._after), kick();
  }), { rootMargin: "200px" });
  function kick() { if (!raf) raf = requestAnimationFrame(flush); }
  function flush() {
    raf = 0;
    const t0 = performance.now();
    for (const [el, after] of queue) {
      queue.delete(el);
      if (el.isConnected && el._pending != null) {
        el.innerHTML = el._html = el._pending;
        el._pending = null;
        if (after) after(el);
      }
      if (performance.now() - t0 > 4) break;  // the rest next frame
    }
    if (queue.size) kick();
  }
  /* set(el, html, after): after(el) runs once the HTML is in (e.g. to bind row clicks) */
  function set(el, html, after) {
    if (!el) return;
    if (!el._watched) { el._watched = true; el._onScreen = true; seen.observe(el); }
    if (html === el._html) { el._pending = null; return; }
    el._pending = html; el._after = after;
    if (el._onScreen) { queue.set(el, after); kick(); }
  }
  return { set };
})();

/* one switch's ports; data-port is "<switch id>:<port n>" */
function portsHtml(sw) {
  const ports = (sw && sw.ports) || [];
  if (!ports.length) {
    const title = sw.state === "error" ? "Switch unreachable" : sw.state === "ok" ? "Connected — waiting for port data" : "Not connected";
    return `<div class="empty"><b>${title}</b>${sw.error ? esc(sw.error) : sw.state === "ok" ? 'If this doesn\'t fill in, open <a href="#/setup">Setup › Switches › Probe</a>.' : 'Enter its password in <a href="#/setup">Setup › Switches</a>.'}</div>`;
  }
  const cap = (sp) => ({ "10G": 1e10, "1G": 1e9, "2.5G": 2.5e9, "5G": 5e9, "100M": 1e8, "10M": 1e7, "25G": 2.5e10 }[sp] || 1e9);
  const down = new Set([...S.threats.values()].filter((t) => t.rule === "link_down" && t.status === "open").map((t) => t.key));
  return `<div class="ports">${ports.map((p) => {
    const util = p.rx_bps != null ? Math.min(100, ((p.rx_bps + (p.tx_bps || 0)) / cap(p.speed)) * 100) : 0;
    const cls = p.enabled === false ? "disabled" : p.link ? "up" : "down";
    return `<div class="port ${cls} ${down.has(`switch:${sw.id}:${p.name}`) ? "alert" : ""}" data-port="${esc(sw.id)}:${p.n}" title="${esc(p.name)} — ${p.link ? "link up" : "no link"}${p.speed ? " · " + esc(p.speed) : ""}">
      <div class="pn"><span>${esc(p.name)}</span><span class="led"></span></div>
      <div class="sp">${p.link ? esc(p.speed || "up") : "—"}</div>
      <div class="rates"><span class="in">↓${p.tx_bps != null ? fmt.bps(p.tx_bps) : "—"}</span><br><span class="out">↑${p.rx_bps != null ? fmt.bps(p.rx_bps) : "—"}</span></div>
      <div class="util"><i style="width:${util.toFixed(1)}%"></i></div></div>`;
  }).join("")}</div>`;
}

/* every switch: its name and what it runs, then its ports */
function switchesHtml(list) {
  if (!list || !list.length) return '<div class="empty"><b>No switch added</b>Add your switches in <a href="#/setup">Setup › Switches</a> (RouterOS or SwOS, read-only).</div>';
  return list.map((sw) => `<div class="sw-block"><div class="sw-head"><b>${esc(sw.label)}</b><span class="faint">${esc(swSub(sw) || sw.host)}</span><span class="grow"></span>
    ${sw.state === "ok" ? "" : `<span class="pill ${sw.state === "error" ? "red" : ""}">${sw.state === "error" ? "unreachable" : "not connected"}</span>`}</div>${portsHtml(sw)}</div>`).join("");
}

function wanSeries() {
  const names = (S.snap && S.snap.wan.names) || [];
  if (!names.length) return [[], []];
  const base = S.hist.ifaces[names[0]] || [];
  if (names.length === 1) return [base.map((r) => [r[0], r[1]]), base.map((r) => [r[0], r[2]])];
  const others = names.slice(1).map((n) => S.hist.ifaces[n] || []);
  const rx = [], tx = [];
  base.forEach((r, i) => {
    let a = r[1], b = r[2];
    others.forEach((o) => { const q = o[o.length - base.length + i]; if (q) { a += q[1]; b += q[2]; } });
    rx.push([r[0], a]); tx.push([r[0], b]);
  });
  return [rx, tx];
}

/* ---------------- threats ---------------- */
function sortedThreats(filter) {
  const list = [...S.threats.values()].filter(filter || (() => true));
  const live = (t) => (t.status === "open" ? 2 : t.status === "acknowledged" ? 1 : 0);
  return list.sort((a, b) => live(b) - live(a) || SEV_ORDER[b.severity] - SEV_ORDER[a.severity] || b.last_ts - a.last_ts);
}
function threatCard(t, full) {
  const rule = S.rules[t.rule] || {};
  const props = t.proposals || [];
  const live = t.status === "open" || t.status === "acknowledged";
  const acts = [];
  if (live && props.length) acts.push(`<button class="btn sm danger" data-respond="${esc(t.id)}">${ICON.shield} Respond…</button>`);
  if (t.status === "open") acts.push(`<button class="btn sm" data-status="acknowledged" data-tid="${esc(t.id)}">${ICON.check} Acknowledge</button>`);
  if (live && full) acts.push(`<button class="btn sm ghost" data-status="resolved" data-tid="${esc(t.id)}">Resolve</button>`);
  if (!live && full) acts.push(`<button class="btn sm ghost" data-status="open" data-tid="${esc(t.id)}">Reopen</button>`);
  if (t.subject) acts.push(`<button class="btn sm ghost" data-host="${esc(t.subject)}">${ICON.eye} ${esc(t.subject)}</button>`);
  const advice = live ? ((S.advisor || {}).findings || []).filter((f) => (f.rules || []).includes(t.rule)) : [];
  if (advice.length) acts.push(`<a class="btn sm" href="#/advisor?focus=${encodeURIComponent(advice[0].key)}" title="${esc(advice[0].title)}">${ICON.shield} Harden against this…</a>`);
  if (t.rule === "new_device" && live) acts.push(`<button class="btn sm" data-known="${esc(t.target)}">Mark as known</button>`);
  const sup = t.status === "ignored" ? S.ignore.find((x) => x.id === t.ignored_by) : null;
  if (t.status !== "ignored") acts.push(`<button class="btn sm ghost" data-ignore="${esc(t.id)}" title="Confirmed false positive: stop alerting on it">${ICON.x} Ignore…</button>`);
  else if (sup) acts.push(`<button class="btn sm" data-unignore="${esc(sup.id)}">${ICON.undo} Stop ignoring</button>`);
  const ignoredLine = t.status === "ignored"
    ? `<div class="why" style="border-left-color:var(--accent)">False positive${sup ? ` · ${esc(sup.id)} · ${esc(ignoreScopeText(sup))}${sup.note ? ` — “${esc(sup.note)}”` : ""} · ${sup.hits} silenced since` : " · ignore rule since removed"}</div>` : "";
  return `<div class="tcard ${live ? "" : "dim"}" id="th-${esc(t.id)}" data-tid="${esc(t.id)}" style="--sv:var(--${sevVar(t.severity)})">
    <div class="row1"><span class="sev sv-${esc(t.severity)}">${esc(t.severity)}</span><span class="faint" style="font-size:12px">${esc(t.rule_name || rule.name || t.rule)}</span>
      <span class="grow"></span>${t.status !== "open" ? `<span class="pill ${STATUS_PILL[t.status] || ""}">${esc(t.status)}</span>` : ""}<span class="faint" style="font-size:12px">${fmt.ago(t.last_ts)}</span></div>
    <h3>${esc(t.title)}</h3><p>${esc(t.summary)}</p>
    ${t.identity ? `<div class="ident tline" title="${esc(Ident.why(t.identity))}">${Ident.icon(t.identity.kind)}<span><b>${esc(t.identity.label)}</b>${Ident.sub(t.identity) ? ` <span class="faint">· ${esc(Ident.sub(t.identity))}</span>` : ""}</span>${Ident.conf(t.identity.confidence)}</div>` : ""}
    ${full && t.identity ? `<div><h4 class="mini">Why MCC thinks so</h4>${Ident.clues(t.identity.clues)}</div>` : ""}
    <div class="meta"><span>×${t.count}</span><span>first ${fmt.ago(t.first_ts)}</span>${t.target && t.target !== t.subject ? `<span>target ${esc(t.target)}</span>` : ""}
      ${t.reopened ? `<span class="pill amber">came back after mitigation</span>` : ""}${(t.mitigated_by || []).length ? `<span>by ${t.mitigated_by.map(esc).join(", ")}</span>` : ""}</div>
    ${ignoredLine}
    ${full ? `<div class="why">${esc(rule.why || "")}</div>${(t.evidence || []).length ? `<div class="evidence">${t.evidence.slice().reverse().map((e) => esc(fmt.time(e.ts) + "  " + e.text)).join("\n")}</div>` : ""}` : ""}
    <div class="acts">${acts.join("")}</div></div>`;
}
function bindThreatCards(root, onOpen) {
  $$("[data-respond]", root).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); chooseResponse(S.threats.get(b.dataset.respond)); }));
  $$("[data-status]", root).forEach((b) => (b.onclick = async (e) => {
    e.stopPropagation();
    try { const t = await api.post(`/api/threats/${b.dataset.tid}/status`, { status: b.dataset.status }); S.threats.set(t.id, t); emit("threats", t); }
    catch (err) { toast("Couldn't update", err.message, { bad: true }); }
  }));
  $$("[data-host]", root).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); openHost(b.dataset.host); }));
  $$("[data-known]", root).forEach((b) => (b.onclick = async (e) => {
    e.stopPropagation();
    try { await api.post("/api/devices/known", { mac: b.dataset.known }); toast("Marked as known", b.dataset.known, { good: true }); }
    catch (err) { toast("Couldn't update", err.message, { bad: true }); }
  }));
  $$("[data-ignore]", root).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); ignoreThreat(S.threats.get(b.dataset.ignore)); }));
  $$("[data-unignore]", root).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); stopIgnoring(b.dataset.unignore); }));
  if (onOpen) $$(".tcard[data-tid]", root).forEach((c) => (c.onclick = () => onOpen(c.dataset.tid)));
}

/* ---------------- false positives: ignore rules ---------------- */
function ignoreScopeText(x) {
  if (x.scope === "exact") return `${x.rule_name}, this exact case (${x.key})`;
  if (x.scope === "subject") return `${x.rule_name} for ${x.subject}`;
  return `every rule for ${x.subject}`;
}
function ignoreThreat(t) {
  if (!t) return;
  const rn = t.rule_name || t.rule;
  const scopes = [["exact", `Just this alert`, `${esc(rn)} for <span class="mono">${esc(t.key)}</span>. Anything else from the same address still alerts.`]];
  if (t.subject) {
    scopes.push(["subject", `${esc(rn)} for anything involving ${esc(t.subject)}`, "Any port, any target — this rule stays quiet for this address."]);
    scopes.push(["subject_any", `Every rule for ${esc(t.subject)}`, `<span style="color:var(--high)">MCC won't alert on anything this address does.</span> Only for hosts you fully trust.`]);
  }
  openModal(`<header><div class="grow"><div class="faint" style="font-size:12px;letter-spacing:.1em;text-transform:uppercase">Mark ${esc(t.id)} as a false positive</div><h2>${esc(t.title)}</h2></div>
      <button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="mbody">
      <div class="muted">${esc(t.summary)}</div>
      <div><h4 style="margin:0 0 8px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">Stop alerting on</h4>
        ${scopes.map(([k, label, hint], i) => `<label class="check" style="align-items:flex-start;margin:0 0 10px"><input type="radio" name="iscope" value="${k}" ${i === 0 ? "checked" : ""} style="margin-top:3px">
          <span><b>${label}</b><br><span class="note">${hint}</span></span></label>`).join("")}</div>
      <div class="btnrow"><span class="muted">For</span><div class="seg" id="idur">${Object.entries(IGNORE_FOR).map(([k, l]) => `<button type="button" data-d="${k}" class="${k === "0" ? "on" : ""}">${l}</button>`).join("")}</div></div>
      <div><label class="muted" for="inote" style="font-size:13px">Why is it a false positive?</label>
        <textarea id="inote" rows="2" placeholder="e.g. the NAS's nightly offsite backup to S3" style="margin-top:6px"></textarea></div>
      <div class="note">Matching events are still counted against the ignore rule, so you can see what it silences, but they no longer raise threats, toasts or the threat level. Review or remove it any time in Threats › Ignore list. The router is not changed.</div>
    </div>
    <footer><span class="grow"></span><button class="btn" data-x>Cancel</button><button class="btn primary" data-go autofocus>${ICON.check} Ignore</button></footer>`,
  (m) => {
    $$("[data-x]", m).forEach((b) => (b.onclick = closeModal));
    let dur = "0";
    $("#idur", m).onclick = (e) => { const b = e.target.closest("[data-d]"); if (!b) return; dur = b.dataset.d; $$("#idur button", m).forEach((x) => x.classList.toggle("on", x === b)); };
    $("[data-go]", m).onclick = async (e) => {
      e.target.disabled = true;
      const scope = $("input[name=iscope]:checked", m).value;
      try {
        const r = await api.post(`/api/threats/${t.id}/ignore`, { scope, duration: dur, note: $("#inote", m).value });
        S.threats.set(r.threat.id, r.threat);
        closeModal();
        toast(`Ignoring: ${ignoreScopeText(r.ignore)}`, dur === "0" ? "Until you remove it." : `For ${IGNORE_FOR[dur]}.`, { good: true });
        emit("threats", r.threat);
      } catch (err) { e.target.disabled = false; toast("Couldn't ignore", err.message, { bad: true, ms: 9000 }); }
    };
  });
}
async function stopIgnoring(id) {
  try {
    const r = await api.post(`/api/ignore/${id}/remove`, {});
    toast(`Stopped ignoring (${r.id})`, "It alerts again if it recurs.", { good: true });
  } catch (err) { toast("Couldn't remove", err.message, { bad: true }); }
}

/* ---------------- bulk actions (low-severity threat groups) ---------------- */
async function bulkSetStatus(ids, status) {
  if (!ids.length) return;
  try {
    const r = await api.post("/api/threats/bulk", { ids, action: status });
    (r.updated || []).forEach((t) => S.threats.set(t.id, t));
    const skipped = (r.skipped || []).length;
    toast(`${r.updated.length} ${status}`, skipped ? `${skipped} skipped — no longer eligible` : "", { good: true });
    if (r.updated.length) emit("threats", r.updated[r.updated.length - 1]);
  } catch (err) { toast("Couldn't update", err.message, { bad: true }); }
}
function bulkIgnoreGroup(ids, sev) {
  if (!ids.length) return;
  openModal(`<header><div class="grow"><div class="faint" style="font-size:12px;letter-spacing:.1em;text-transform:uppercase">Bulk ignore · ${esc(sev)}</div><h2>Mark ${ids.length} threats as false positives</h2></div>
      <button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="mbody">
      <div class="muted">Each becomes its own ignore rule for its exact case. Anything else from the same address, or a new case, still alerts.</div>
      <div class="btnrow"><span class="muted">For</span><div class="seg" id="idur">${Object.entries(IGNORE_FOR).map(([k, l]) => `<button type="button" data-d="${k}" class="${k === "0" ? "on" : ""}">${l}</button>`).join("")}</div></div>
      <div><label class="muted" for="inote" style="font-size:13px">Why are these false positives?</label>
        <textarea id="inote" rows="2" placeholder="e.g. new-device alerts for a batch of devices you just set up" style="margin-top:6px"></textarea></div>
      <div class="note">Matching events are still counted against each rule. Review or remove them any time in Threats › Ignore list. The router is not changed.</div>
    </div>
    <footer><span class="grow"></span><button class="btn" data-x>Cancel</button><button class="btn primary" data-go autofocus>${ICON.check} Ignore ${ids.length}</button></footer>`,
  (m) => {
    $$("[data-x]", m).forEach((b) => (b.onclick = closeModal));
    let dur = "0";
    $("#idur", m).onclick = (e) => { const b = e.target.closest("[data-d]"); if (!b) return; dur = b.dataset.d; $$("#idur button", m).forEach((x) => x.classList.toggle("on", x === b)); };
    $("[data-go]", m).onclick = async (e) => {
      e.target.disabled = true;
      try {
        const r = await api.post("/api/threats/bulk", { ids, action: "ignore", duration: dur, note: $("#inote", m).value });
        (r.results || []).forEach((x) => S.threats.set(x.threat.id, x.threat));
        closeModal();
        const skipped = (r.skipped || []).length;
        toast(`Ignoring ${r.results.length} threats`, (dur === "0" ? "Until you remove them." : `For ${IGNORE_FOR[dur]}.`) + (skipped ? ` ${skipped} skipped.` : ""), { good: true });
        if (r.results.length) emit("threats", r.results[r.results.length - 1].threat);
      } catch (err) { e.target.disabled = false; toast("Couldn't ignore", err.message, { bad: true, ms: 9000 }); }
    };
  });
}
function chooseResponse(t) {
  if (!t) return;
  const props = t.proposals || [];
  if (props.length === 1) return respond(props[0].kind, props[0].params, t.title, t.id);
  openModal(`<header><div class="grow"><div class="faint" style="font-size:12px;letter-spacing:.1em;text-transform:uppercase">Respond to ${esc(t.id)}</div><h2>${esc(t.title)}</h2></div>
      <button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
    <div class="mbody"><div class="muted">${esc(t.summary)}</div><div class="note">Pick a response. You'll see exactly what it changes on the router before anything happens.</div>
      <div class="changes">${props.map((p, i) => `<button class="btn" style="justify-content:flex-start;padding:10px 12px" data-i="${i}">${ICON[{ block_ip: "block", quarantine_host: "quarantine", kill_connections: "cut" }[p.kind] || "shield"]} ${esc(p.label)}</button>`).join("")}</div></div>
    <footer><span class="grow"></span><button class="btn" data-x>Cancel</button></footer>`,
  (m) => {
    $$("[data-x]", m).forEach((b) => (b.onclick = closeModal));
    $$("[data-i]", m).forEach((b) => (b.onclick = () => { const p = props[+b.dataset.i]; closeModal(); respond(p.kind, p.params, t.title, t.id); }));
  });
}

/* ================= Overview ================= */
VIEWS.overview = {
  render(m) {
    m.innerHTML = `${connectBanner()}${telemetryNudge()}
      <div class="kpis" id="kpis"></div>
      <div class="grid">
        <section class="panel s8" data-pid="overview:live"><header><h2>Live traffic</h2><span class="grow"></span><span class="hint" id="map-src"></span>
          <div class="seg color-by" title="Colour the traffic by type or by direction"><button data-by="type">Type</button><button data-by="direction">Direction</button></div>
          <div class="seg" id="live-kind"><button data-k="globe">Globe</button><button data-k="map">Flow map</button></div></header>
          <div id="live" class="globe-wrap"></div></section>
        <section class="panel s4"><header><h2>Threat feed</h2><span class="grow"></span><a class="hint" href="#/threats">all threats →</a></header><div class="feed" id="feed" style="height:470px"></div></section>
        <section class="panel s7"><header><h2>Internet throughput</h2><span class="grow"></span><span class="legend"><span><i style="background:var(--in)"></i>download</span><span><i style="background:var(--out)"></i>upload</span></span></header>
          <div class="body"><div class="chart"><canvas id="wan-chart"></canvas></div></div></section>
        <section class="panel s5"><header><h2>Switches</h2><span class="grow"></span><a class="hint" id="sw-id" href="#/topology"></a></header><div class="body scroll" style="max-height:380px" id="ports"></div></section>
        <section class="panel s4"><header><h2>Top LAN talkers</h2><span class="grow"></span><a class="hint" href="#/traffic">traffic →</a></header><div class="body flush scroll" style="max-height:340px" id="talkers"></div></section>
        <section class="panel s4"><header><h2>Top destinations</h2></header><div class="body flush scroll" style="max-height:340px" id="dests"></div></section>
        <section class="panel s4" data-pid="overview:types"><header><h2>Traffic types</h2><span class="grow"></span><a class="hint" href="#/traffic">by conversation →</a></header>
          <div class="body scroll" style="max-height:340px" id="types"></div></section>
      </div>`;
    this.mountLive(liveKind());
    $("#live-kind", m).onclick = (e) => { const b = e.target.closest("[data-k]"); if (b) this.mountLive(b.dataset.k); };
    this.feedKey = null;
    this.n = 0;
    this.tick();
  },
  tick() {
    const s = S.snap, r = s.router || {}, tr = s.traffic;
    const [rx, tx] = wanSeries();
    const spark = (arr) => arr.slice(-90).map((p) => p[1]);
    const capD = s.wan.down_mbps ? s.wan.down_mbps * 1e6 : 0, capU = s.wan.up_mbps ? s.wan.up_mbps * 1e6 : 0;
    const memPct = r.mem_total ? (r.mem_used * 100) / r.mem_total : null;
    const [dv, du] = fmt.bpsParts(s.wan.rx_bps), [uv, uu] = fmt.bpsParts(s.wan.tx_bps);
    const usage = (bps, cap, mbps) => { const pct = Math.round((bps / cap) * 100); return `<span style="color:${pct >= 90 ? "var(--crit)" : "inherit"}">${pct}% of ${mbps} Mb/s</span>`; };
    const pctColor = (v) => (v >= 90 ? "var(--crit)" : v >= 70 ? "var(--high)" : "var(--accent)");
    $("#kpis").innerHTML = `
      <div class="panel kpi"><div class="k in">↓ Download</div><div class="v">${dv}<small>${du}</small></div>
        <div class="sub">${capD ? usage(s.wan.rx_bps, capD, s.wan.down_mbps) : esc(s.wan.names.join(", ") || "WAN")}</div><canvas class="spark" id="sp-d"></canvas></div>
      <div class="panel kpi"><div class="k out">↑ Upload</div><div class="v">${uv}<small>${uu}</small></div>
        <div class="sub">${capU ? usage(s.wan.tx_bps, capU, s.wan.up_mbps) : esc(s.wan.names.join(", ") || "WAN")}</div><canvas class="spark" id="sp-u"></canvas></div>
      <div class="panel kpi"><div class="k">CPU</div><div class="v">${fmt.pct(r.cpu)}</div><div class="sub">${r.cpu_count || "?"} cores · ${esc(r.arch || "")}</div>${Charts.gauge(r.cpu, pctColor(r.cpu || 0))}</div>
      <div class="panel kpi"><div class="k">Memory</div><div class="v">${fmt.pct(memPct)}</div><div class="sub">${fmt.bytes(r.mem_used)} of ${fmt.bytes(r.mem_total)}</div>${Charts.gauge(memPct, pctColor(memPct || 0))}</div>
      <div class="panel kpi"><div class="k">Temperature</div><div class="v">${r.temp != null ? Math.round(r.temp) + "<small>°C</small>" : "—"}</div><div class="sub">${r.voltage ? r.voltage + " V" : "router health"}</div></div>
      <div class="panel kpi clickable" data-go="traffic"><div class="k">Connections</div><div class="v">${tr.conns.toLocaleString()}</div><div class="sub">${tr.host_count} hosts · ${tr.peer_count} peers</div></div>
      <div class="panel kpi clickable" data-go="threats"><div class="k">Open threats</div><div class="v" style="color:${s.counts.threats_open ? "var(--crit)" : "var(--ok)"}">${s.counts.threats_open}</div>
        <div class="sub">${s.counts.blocked} blocked · ${s.counts.actions_pending} pending</div></div>`;
    $$("[data-go]", $("#kpis")).forEach((k) => (k.onclick = () => go(k.dataset.go)));
    Charts.spark($("#sp-d"), spark(rx), cssVar("--in"));
    Charts.spark($("#sp-u"), spark(tx), cssVar("--out"));
    this.map.update(s);
    $("#map-src").textContent = geoHint(s);
    if (this.kind === "map") $("#map-src").textContent = { conntrack: "live · connection table", flows: "flow records (IPFIX)", none: "no data yet" }[tr.source];
    Charts.line($("#wan-chart"), [{ data: rx, color: cssVar("--in"), fill: true, label: "↓" }, { data: tx, color: cssVar("--out"), fill: true, label: "↑" }],
      { window: 1800, yfmt: fmt.bps, mirror: true });
    Live.set($("#ports"), switchesHtml(s.switches),
      (el) => $$("[data-port]", el).forEach((p) => (p.onclick = () => go("interfaces", { port: p.dataset.port }))));
    $("#sw-id").textContent = s.switches.length ? `${s.switches.length} switch${s.switches.length === 1 ? "" : "es"} · topology →` : "";
    Live.set($("#talkers"), hostsTable(tr.hosts, "host", 10), bindRows);
    Live.set($("#dests"), hostsTable(tr.peers, "peer", 10), bindRows);
    Live.set($("#types"), typesHtml(tr.types));
    refreshTypeUI();
    if (++this.n % 10 === 0) this.feedKey = null;
    this.drawFeed();
  },
  drawFeed() {
    const cutoff = Date.now() / 1000 - 3600;
    const list = sortedThreats((t) => t.status === "open" || t.status === "acknowledged" || (t.last_ts > cutoff && t.status === "mitigated")).slice(0, 30);
    const key = list.map((t) => t.id + t.status + t.count + t.severity).join("|");
    if (key === this.feedKey) return;
    const fresh = new Set(list.filter((t) => !(this.feedKey || "").includes(t.id)).map((t) => t.id));
    const first = !this.feedKey;
    this.feedKey = key;
    const feed = $("#feed");
    feed.innerHTML = list.length ? list.map((t) => threatCard(t, false)).join("") :
      `<div class="empty" style="margin:auto"><b style="color:var(--ok)">All quiet</b>No open threats. MCC is watching ${connected() ? "your network" : "— once a router is connected"}.</div>`;
    if (!first) fresh.forEach((id) => { const c = $("#th-" + id, feed); if (c) c.classList.add("fresh"); });
    bindThreatCards(feed, (id) => go("threats", { id }));
  },
  onThreat() { this.drawFeed(); },
  onTypes() { const el = $("#types"); if (el && S.snap) Live.set(el, typesHtml(S.snap.traffic.types)); },
  mountLive(kind) {
    if (this.map) this.map.destroy();
    this.kind = kind;
    try { localStorage.setItem("mcc-live-view", kind); } catch (e) { /* */ }
    $$("#live-kind button").forEach((b) => b.classList.toggle("on", b.dataset.k === kind));
    const host = $("#live");
    host.className = kind === "globe" ? "globe-wrap" : "map-wrap";
    host.innerHTML = kind === "map" ? '<div class="map-legend type-legend"></div>' : "";
    this.map = kind === "globe" ? Globe.create(host) : TrafficMap.create(host);
    if (S.snap) this.map.update(S.snap);
    refreshTypeUI();
  },
  leave() { if (this.map) this.map.destroy(); },
};

function liveKind() {
  try { return localStorage.getItem("mcc-live-view") || "globe"; } catch (e) { return "globe"; }
}
function geoHint(s) {
  const g = s.geo || {};
  if (g.source === "none") return "no geolocation database";
  return `${g.located}/${g.peers} peers located${g.source === "demo" ? " · simulated" : ""}`;
}
function countriesTable(list) {
  if (!list || !list.length) return '<div class="empty">No located traffic yet.</div>';
  const max = Math.max(...list.map((c) => Math.max(c.down, c.up)), 1);
  return `<table class="t"><thead><tr><th>Country</th><th class="r">Peers</th><th class="r">↓</th><th class="r">↑</th><th></th></tr></thead><tbody>
    ${list.map((c) => `<tr><td><b class="mono" style="${c.threat ? "color:var(--crit)" : ""}">${esc(c.cc || "?")}</b> ${esc(c.country || "")}</td><td class="r num">${c.peers}</td>
      <td class="r num in">${fmt.bps(c.down)}</td><td class="r num out">${fmt.bps(c.up)}</td><td style="width:90px">${rateBars(c.down, c.up, max)}</td></tr>`).join("")}
  </tbody></table>`;
}

/* ================= Traffic ================= */
VIEWS.traffic = {
  render(m) {
    this.q = "";
    m.innerHTML = `${connectBanner()}${telemetryNudge()}
      <div class="grid">
        <section class="panel s12"><header><h2>Traffic map</h2><span class="grow"></span><span class="hint" id="t-src"></span><div class="seg color-by" title="Colour the traffic by type or by direction"><button data-by="type">Type</button><button data-by="direction">Direction</button></div></header>
          <div class="map-wrap tall" id="map"><div class="map-legend type-legend"></div></div></section>
        <section class="panel s8" data-pid="traffic:globe"><header><h2>Where it goes</h2><span class="grow"></span><span class="hint" id="g-src"></span></header>
          <div class="globe-wrap" id="globe"></div></section>
        <section class="panel s4" data-pid="traffic:types"><header><h2>Traffic types</h2><span class="grow"></span><span class="hint">click one to highlight it</span></header>
          <div class="body scroll" style="max-height:470px" id="types"></div></section>
        <section class="panel s12"><header><h2>Conversations</h2><span class="grow"></span><input type="text" id="t-q" placeholder="Filter by host, IP or service" style="max-width:280px"></header>
          <div class="body flush scroll" style="max-height:440px" id="pairs"></div></section>
        <section class="panel s3"><header><h2>LAN hosts</h2></header><div class="body flush scroll" style="max-height:420px" id="hosts"></div></section>
        <section class="panel s3"><header><h2>Internet peers</h2></header><div class="body flush scroll" style="max-height:420px" id="peers"></div></section>
        <section class="panel s3"><header><h2>Services</h2></header><div class="body flush services scroll" style="max-height:420px;padding:6px 0" id="svcs"></div></section>
        <section class="panel s3" data-pid="traffic:countries"><header><h2>Countries</h2></header><div class="body flush scroll" style="max-height:420px" id="countries"></div></section>
      </div>`;
    this.map = TrafficMap.create($("#map", m), { peers: 18, hosts: 16 });
    this.globe = Globe.create($("#globe", m));
    $("#t-q", m).oninput = (e) => { this.q = e.target.value.toLowerCase(); this.tick(); };
    this.tick();
  },
  tick() {
    const tr = S.snap.traffic;
    this.map.update(S.snap);
    this.globe.update(S.snap);
    $("#g-src").textContent = geoHint(S.snap);
    Live.set($("#countries"), countriesTable((S.snap.geo || {}).countries));
    $("#t-src").textContent = `${tr.conns.toLocaleString()} connections · source: ${tr.source}`;
    const names = {};
    tr.hosts.forEach((h) => (names[h.ip] = h.name));
    tr.peers.forEach((p) => (names[p.ip] = p.name));
    const q = this.q;
    const focus = Types.focus;
    const rows = tr.pairs.filter((p) => (!focus || p.cat === focus) &&
      (!q || [p.local, p.remote, names[p.local], names[p.remote], p.service, Types.label(p.cat)].some((v) => (v || "").toLowerCase().includes(q))));
    const max = Math.max(...rows.map((p) => Math.max(p.down, p.up)), 1);
    Live.set($("#types"), typesHtml(tr.types));
    refreshTypeUI();
    const note = focus ? `<div class="focus-note"><i class="tdot" style="background:${Types.color(focus)}"></i>Showing only <b>${esc(Types.label(focus))}</b>
      <button class="btn sm ghost" data-type-filter="${esc(focus)}">${ICON.x} Show all types</button></div>` : "";
    Live.set($("#pairs"), note + (rows.length ? `<table class="t"><thead><tr><th>LAN host</th><th></th><th>Remote</th><th>Type</th><th>Service</th><th class="r">Conns</th><th class="r">↓</th><th class="r">↑</th><th></th></tr></thead><tbody>
      ${rows.map((p) => `<tr class="click ${Pins.has(p.local) || Pins.has(p.remote) ? "pinned" : ""}" data-ip="${esc(p.dir === "lan" ? p.local : p.remote)}"><td><div class="who-row">${whoCell(names[p.local], p.local)}${pinMark(p.local)}</div></td><td class="faint">${p.dir === "in" ? "⇠" : p.dir === "lan" ? "⇄" : "⇢"}</td>
        <td><div class="who-row">${whoCell(names[p.remote], p.remote)}${pinMark(p.remote)}</div></td><td><span class="tchip" title="${esc(p.cat_why || "")}">${typeDot(p.cat)}${esc(Types.label(p.cat))}</span></td>
        <td>${esc(p.service)}${vpnChip(p.via)}</td><td class="r num">${p.conns}</td><td class="r num in">${fmt.bps(p.down)}</td><td class="r num out">${fmt.bps(p.up)}</td><td style="width:100px">${rateBars(p.down, p.up, max)}</td></tr>`).join("")}
      </tbody></table>` : '<div class="empty">No conversations match.</div>'), bindRows);
    Live.set($("#hosts"), hostsTable(tr.hosts, "host", 60), bindRows);
    Live.set($("#peers"), hostsTable(tr.peers, "peer", 80), bindRows);
    Live.set($("#svcs"), servicesHtml(tr.services));
  },
  onTypes() { if (S.snap && $("#pairs")) this.tick(); },
  leave() { if (this.map) this.map.destroy(); if (this.globe) this.globe.destroy(); },
};

/* ================= VPN ================= */
/* ================= Topology ================= */
// The network's shape (mcc/topology.py): Internet -> router -> switches and access points -> devices. Infrastructure
// is laid out as a tree, top down; each node's devices are stacked under it so a busy switch stays narrow.
// Links: thickness = live rate, red = down, dashed = MCC's best guess. Drag to pan, scroll to zoom.
const TOPO_ICON = {
  internet: '<path d="M7 18a4.5 4.5 0 0 1-.6-8.96A6 6 0 0 1 18 9a4 4 0 0 1-.5 9z"/>',
  router: '<rect x="3" y="13" width="18" height="6" rx="1.5"/><path d="M7 16h.01M10 16h.01"/><path d="M12 13V5M8.5 8.5L12 5l3.5 3.5"/>',
  switch: '<rect x="2.5" y="8" width="19" height="8" rx="1.5"/><path d="M6 12h1M9.5 12h1M13 12h1M16.5 12h1"/>',
  ap: '<circle cx="12" cy="15" r="1.6"/><path d="M8.5 11.5a5 5 0 0 1 7 0M6 9a8.5 8.5 0 0 1 12 0"/><path d="M12 16.6V21"/>',
  unknown: '<rect x="3" y="8" width="18" height="8" rx="1.5" stroke-dasharray="3 2"/><path d="M10.2 10.8a1.9 1.9 0 1 1 2.4 1.8v.7M12.6 14.6h.01"/>',
};
const TOPO = { BOX_W: 184, BOX_H: 58, GAP: 28, LEVEL: 118, DEV_H: 42, DEV_W: 230, STACK: 14 };
VIEWS.topology = {
  render(m, params) {
    this.sel = this.sel || "router";
    this.devs = this.devs || "show";
    this.mode = this.mode || "tree";  // "tree": what hangs off what; "cabling": which port is plugged into which
    this.tab = this.tab || "details";  // Cabling's right-hand panel: details | vlans | issues
    this.built = "";
    if (params && params.vlan) { this.mode = "cabling"; this.trace = +params.vlan; this.tab = "details"; }  // #/topology?vlan=1060
    this.more = this.more || new Set();
    this.key = "";
    this.vb = null;
    m.innerHTML = `${connectBanner()}<div class="grid">
      <section class="panel s8" data-pid="topo:map"><header><h2 id="topo-title">Network topology</h2><span class="grow"></span><span class="hint" id="topo-src"></span>
        <div class="seg" id="topo-mode" title="The map of what hangs off what, or the physical cabling: which port is plugged into which">
          <button data-m="tree" class="${this.mode === "tree" ? "on" : ""}">Map</button><button data-m="cabling" class="${this.mode === "cabling" ? "on" : ""}">Cabling</button></div>
        <div class="seg" id="topo-devs" title="Show the devices, or only the router, switches and access points">
          <button data-d="show" class="${this.devs === "show" ? "on" : ""}">Devices</button><button data-d="hide" class="${this.devs === "hide" ? "on" : ""}">Infrastructure only</button></div>
        <button class="icon-btn" id="topo-fit" title="Fit the map to the panel" aria-label="Fit to view">${ICON.target}</button></header>
        <div class="topo-wrap" id="topo"><svg id="topo-svg" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Network topology"></svg>
          <div class="topo-legend" id="topo-legend"><span><i class="lg-solid"></i>seen</span><span><i class="lg-dash"></i>best guess</span><span><i class="lg-down"></i>link down</span><span class="faint">line thickness = live rate</span><span id="topo-vlans" class="vl-chips"></span></div></div></section>
      <section class="panel s4" data-pid="topo:detail"><header><h2 id="topo-dt">Details</h2><span class="grow"></span>
        <div class="seg hidden" id="topo-tabs" role="tablist"><button data-t="details" role="tab">Details</button><button data-t="vlans" role="tab">VLANs <b class="count" id="tb-vlans"></b></button><button data-t="issues" role="tab">Issues <b class="count" id="tb-issues"></b></button></div></header>
        <div class="body scroll" style="max-height:640px" id="topo-detail"><div class="note">Click the router, a switch or an access point.</div></div></section>
      <section class="panel s8" data-pid="topo:links"><header><h2 id="topo-links-title">Links</h2><span class="grow"></span><span class="hint" id="topo-links-hint">router, switches and access points, and what plugs into them</span></header>
        <div class="body flush scroll" style="max-height:460px" id="topo-links"></div></section>
      <section class="panel s4" data-pid="topo:how"><header><h2>How MCC knows</h2></header><div class="body" id="topo-how"></div></section>
    </div>`;
    $("#topo-devs", m).onclick = (e) => {
      const b = e.target.closest("[data-d]");
      if (!b) return;
      this.devs = b.dataset.d;
      $$("#topo-devs button").forEach((x) => x.classList.toggle("on", x === b));
      this.key = "";
      this.vb = null;
      this.draw();
    };
    this.legendTree = $("#topo-legend", m).innerHTML;
    $("#topo-mode", m).onclick = (e) => {
      const b = e.target.closest("[data-m]");
      if (!b || b.dataset.m === this.mode) return;
      this.mode = b.dataset.m;
      this.key = "";
      this.built = "";
      this.vb = null;
      $$("#topo-mode button").forEach((x) => x.classList.toggle("on", x === b));
      this.load();
    };
    $("#topo-tabs", m).onclick = (e) => {
      const b = e.target.closest("[data-t]");
      if (!b) return;
      this.tab = b.dataset.t;
      this.built = "";
      this.draw();
    };
    $("#topo-fit", m).onclick = () => { this.vb = null; this.applyView(); };
    this.bindPanZoom($("#topo-svg", m));
    this.load();
    this.timer = setInterval(() => this.load(), 2000);
  },
  leave() { clearInterval(this.timer); },
  async load() {
    let d;
    try { d = await api.get("/api/topology"); } catch (e) { return; }
    if (!$("#topo-svg")) return;
    this.data = d;
    if (this.mode === "cabling") {  // the cables, and what each carries (the VLAN analysis uses the same cables)
      try { [this.cab, this.vl] = await Promise.all([api.get("/api/cabling"), api.get("/api/vlans")]); } catch (e) { return; }
      if (!$("#topo-svg") || this.mode !== "cabling") return;
    }
    this.draw();
  },
  shown() {
    const d = this.data;
    const nodes = d.nodes.filter((n) => this.devs === "show" || n.type !== "device");
    return { nodes, by: new Map(nodes.map((n) => [n.id, n])), links: new Map(d.links.map((l) => [l.to, l])) };
  },
  draw() {
    if (!this.data) return;
    $("#topo-devs").classList.toggle("hidden", this.mode === "cabling");
    const tv = this.mode === "cabling" ? this.vlan() : null, tn = tv && tv.name && tv.name.toLowerCase().replace(/[-_ ]/g, "") !== "vlan" + tv.id ? " · " + tv.name : "";
    $("#topo-title").textContent = this.mode === "cabling" ? (tv ? `Cabling · VLAN ${tv.id}${tn}` : "Cabling") : "Network topology";
    $("#topo-tabs").classList.toggle("hidden", this.mode !== "cabling");
    $("#topo-links-title").textContent = this.mode === "cabling" ? "Cables" : "Links";
    $("#topo-links-hint").textContent = this.mode === "cabling" ? "port to port, as the devices name each other" : "router, switches and access points, and what plugs into them";
    $("#topo-legend").innerHTML = this.mode === "cabling" ? this.cabLegend() : this.legendTree;
    if (this.mode === "cabling") return this.drawCabling();
    const { nodes, by, links } = this.shown();
    const key = nodes.map((n) => n.id + ">" + n.parent + "@" + n.port).join("|") + "#" + [...this.more].join(",");
    if (key !== this.key) {  // the shape changed: lay it out again
      this.key = key;
      this.layout(nodes, by);
      this.build(nodes, by, links);
      if (!this.vb) this.applyView();
    }
    this.update(nodes, links);
    const sw = this.data.nodes.filter((n) => n.type === "switch" && n.managed).length;
    const devs = this.data.nodes.filter((n) => n.type === "device").length;
    $("#topo-src").textContent = `${sw} switch${sw === 1 ? "" : "es"} · ${devs} device${devs === 1 ? "" : "s"}`;
    this.drawDetail();
    Live.set($("#topo-links"), this.linksHtml(), (el) => $$("tr[data-node]", el).forEach((tr) => (tr.onclick = () => this.pick(tr.dataset.node))));
    Live.set($("#topo-how"), this.howHtml());
  },
  /* positions: infrastructure as a tree, each node's devices stacked in a column beside its other children */
  layout(nodes, by) {
    const kids = new Map();
    nodes.forEach((n) => { if (n.parent && by.has(n.parent)) { if (!kids.has(n.parent)) kids.set(n.parent, []); kids.get(n.parent).push(n); } });
    const infra = (id) => (kids.get(id) || []).filter((n) => n.type !== "device");
    const devs = (id) => (kids.get(id) || []).filter((n) => n.type === "device");
    const widths = new Map();
    const width = (n) => {
      const cols = infra(n.id).map(width);
      if (devs(n.id).length) cols.push(TOPO.DEV_W);
      const w = Math.max(TOPO.BOX_W, cols.reduce((a, b) => a + b, 0) + TOPO.GAP * Math.max(0, cols.length - 1));
      widths.set(n.id, w);
      return w;
    };
    this.pos = new Map();
    this.stacks = [];
    const place = (n, x0, y) => {
      const w = widths.get(n.id);
      this.pos.set(n.id, { x: x0 + w / 2, y });
      const cols = infra(n.id).map((c) => ({ c, w: widths.get(c.id) }));
      const ds = devs(n.id);
      if (ds.length) cols.push({ stack: ds, w: TOPO.DEV_W });
      const tw = cols.reduce((a, c) => a + c.w, 0) + TOPO.GAP * Math.max(0, cols.length - 1);
      let cx = x0 + (w - tw) / 2;
      for (const col of cols) {
        if (col.c) place(col.c, cx, y + TOPO.LEVEL);
        else {
          const open = this.more.has(n.id);
          const list = open ? col.stack : col.stack.slice(0, TOPO.STACK);
          list.forEach((dv, i) => this.pos.set(dv.id, { x: cx, y: y + TOPO.LEVEL + i * TOPO.DEV_H, dev: true }));
          this.stacks.push({ parent: n.id, x: cx, y: y + TOPO.LEVEL, n: list.length, hidden: col.stack.length - list.length });
        }
        cx += col.w + TOPO.GAP;
      }
    };
    const root = by.get("internet");
    if (root) { width(root); place(root, 0, 0); }
    let maxX = 0, maxY = 0;
    for (const p of this.pos.values()) { maxX = Math.max(maxX, p.x + (p.dev ? TOPO.DEV_W : TOPO.BOX_W / 2)); maxY = Math.max(maxY, p.y + TOPO.BOX_H); }
    this.stacks.forEach((s) => (maxY = Math.max(maxY, s.y + (s.n + (s.hidden ? 1 : 0)) * TOPO.DEV_H + 10)));
    this.bounds = { w: maxX, h: maxY };
  },
  /* the SVG, built once per shape; rates and states are updated in place every refresh */
  build(nodes, by, links) {
    const svg = $("#topo-svg");
    const P = this.pos;
    const parts = [];
    // infrastructure links: a curve from the parent's bottom to the child's top
    for (const n of nodes) {
      const l = links.get(n.id), a = P.get(n.parent), b = P.get(n.id);
      if (!l || !a || !b || n.type === "device") continue;
      const x1 = a.x, y1 = a.y + TOPO.BOX_H, x2 = b.x, y2 = b.y;
      const d = `M${x1},${y1} C${x1},${y1 + 46} ${x2},${y2 - 46} ${x2},${y2}`;
      parts.push(`<g class="tlink" data-to="${esc(n.id)}"><path class="tl-base" d="${d}"/><path class="tl-flow" d="${d}"/>
        ${l.port || l.local_port ? `<text class="tl-port" x="${x2 - TOPO.BOX_W / 2 + 4}" y="${y2 - 7}">${esc([l.port, l.local_port].filter(Boolean).join(" → "))}</text>` : ""}
        <text class="tl-rate" x="${x2 - TOPO.BOX_W / 2 + 4}" y="${y2 - 20}"></text></g>`);
    }
    // device stacks: a bus down the left of the column, a tick to each device
    for (const s of this.stacks) {
      const a = P.get(s.parent);
      if (!a) continue;
      const bx = s.x + 10, top = s.y - 14, last = s.y + (s.n - 1) * TOPO.DEV_H + 13;
      parts.push(`<path class="tl-bus" d="M${a.x},${a.y + TOPO.BOX_H} C${a.x},${a.y + TOPO.BOX_H + 30} ${bx},${top - 24} ${bx},${top} L${bx},${last}"/>`);
      if (s.hidden) parts.push(`<text class="tl-more" data-more="${esc(s.parent)}" x="${s.x + 24}" y="${s.y + s.n * TOPO.DEV_H + 16}">+${s.hidden} more — show all</text>`);
    }
    for (const n of nodes) {
      const p = P.get(n.id);
      if (!p) continue;
      if (n.type === "device") {
        const y = p.y + 13;
        parts.push(`<g class="tdev" data-id="${esc(n.id)}" data-ip="${esc(n.ip || "")}"><path class="tl-tick" d="M${p.x + 10},${y} H${p.x + 22}"/>
          <circle cx="${p.x + 28}" cy="${y}" r="5"/><g transform="translate(${p.x + 38},${y - 8}) scale(0.68)" class="tdev-ic">${(Ident.ICONS[n.kind] || Ident.ICONS.unknown)}</g>
          <text class="td-label" x="${p.x + 58}" y="${y - 1}">${esc(n.label.length > 22 ? n.label.slice(0, 21) + "…" : n.label)}</text>
          <text class="td-addr" x="${p.x + 58}" y="${y + 11}"></text><text class="td-sub" x="${p.x + 58}" y="${y + 23}"></text>
          <title>${esc([n.label, n.ip, n.vlan, n.mac, n.guess].filter(Boolean).join(" · "))}</title></g>`);
        continue;
      }
      const x = p.x - TOPO.BOX_W / 2, y = p.y;
      parts.push(`<g class="tnode t-${esc(n.type)} ${n.managed ? "managed" : ""} ${n.inferred ? "inferred" : ""}" data-id="${esc(n.id)}" transform="translate(${x},${y})">
        <rect width="${TOPO.BOX_W}" height="${TOPO.BOX_H}" rx="10"/>
        <g class="tn-ic" transform="translate(12,${TOPO.BOX_H / 2 - 13}) scale(1.08)">${TOPO_ICON[n.type] || TOPO_ICON.unknown}</g>
        <text class="tn-label" x="46" y="24">${esc(n.label.length > 19 ? n.label.slice(0, 18) + "…" : n.label)}</text>
        <text class="tn-sub" x="46" y="41">${esc((n.sub || n.ip || "").slice(0, 26))}</text>
        ${n.managed ? `<circle class="tn-state" cx="${TOPO.BOX_W - 12}" cy="12" r="4.5"/>` : ""}
        <title>${esc([n.label, n.sub, n.ip, n.mac, n.how && "placed by: " + n.how, n.error].filter(Boolean).join("\n"))}</title></g>`);
    }
    svg.innerHTML = parts.join("");
    $$(".tnode", svg).forEach((g) => (g.onclick = (e) => { if (!this.dragged) this.pick(g.dataset.id); }));
    $$(".tdev", svg).forEach((g) => (g.onclick = () => { if (!this.dragged && g.dataset.ip) openHost(g.dataset.ip); }));
    $$("[data-more]", svg).forEach((t) => (t.onclick = () => { this.more.add(t.dataset.more); this.key = ""; this.draw(); }));
  },
  update(nodes, links) {
    const svg = $("#topo-svg");
    const motion = window.Theme ? Theme.motion() : "full";
    const cap = (sp) => ({ "10G": 1e10, "1G": 1e9, "2.5G": 2.5e9, "5G": 5e9, "100M": 1e8, "10M": 1e7, "25G": 2.5e10, "40G": 4e10 }[sp] || 0);
    $$(".tlink", svg).forEach((g) => {
      const l = links.get(g.dataset.to);
      if (!l) return;
      const bps = (l.down_bps || 0) + (l.up_bps || 0);
      const util = cap(l.speed) ? bps / cap(l.speed) : 0;
      g.classList.toggle("down", l.up === false);
      g.classList.toggle("guess", !!l.inferred);
      g.classList.toggle("hot", util >= 0.8);
      g.classList.toggle("warm", util >= 0.5 && util < 0.8);
      g.style.setProperty("--w", (1.6 + Math.min(5, Math.log10(1 + bps / 1e5))).toFixed(2));
      // the flow's speed follows the rate; nothing moves when motion is off or the link is idle
      g.style.setProperty("--dur", bps > 1e3 && motion !== "off" ? (3.2 - Math.min(2.6, Math.log10(1 + bps / 1e4) * 0.55)).toFixed(2) + "s" : "0s");
      g.classList.toggle("still", !(bps > 1e3 && motion !== "off"));
      const t = $(".tl-rate", g);
      t.textContent = l.up === false ? "link down" : [l.speed, l.down_bps != null ? `↓${fmt.bps(l.down_bps)} ↑${fmt.bps(l.up_bps || 0)}` : ""].filter(Boolean).join("  ");
    });
    const byId = new Map(nodes.map((n) => [n.id, n]));
    // one hue per VLAN, spread round the wheel in name order, so two neighbours never read alike
    const hues = new Map((this.data.vlans || []).map((v, i) => [v.name, Math.round((i * 137.5 + 25) % 360)]));
    $$(".tdev", svg).forEach((g) => {
      const n = byId.get(g.dataset.id), l = links.get(g.dataset.id);
      if (!n || !l) return;
      g.classList.toggle("down", l.up === false);
      g.classList.toggle("guess", !!l.inferred);
      const rate = l.down_bps != null ? `↓${fmt.bps(l.down_bps)} ↑${fmt.bps(l.up_bps || 0)}` : "";
      $(".td-sub", g).textContent = [l.port, l.up === false ? "link down" : rate].filter(Boolean).join(" · ");
      // the name is the top line; below it where the device lives: IP (or MAC, when MCC never saw one) and VLAN
      $(".td-addr", g).textContent = [n.ip || n.mac, n.vlan ? n.vlan.replace(/^vlan/i, "") : ""].filter(Boolean).join(" · ");
      if (n.vlan && hues.has(n.vlan)) g.style.setProperty("--vh", hues.get(n.vlan)); else g.style.removeProperty("--vh");
      g.classList.toggle("has-vlan", !!n.vlan && hues.has(n.vlan));
    });
    const chips = $("#topo-vlans");
    if (chips) Live.set(chips, (this.data.vlans || []).map((v) => `<span class="vl-chip" style="--vh:${hues.get(v.name)}"><i></i>${esc(v.name)} <b>${v.devices}</b></span>`).join(""));
    $$(".tnode", svg).forEach((g) => {
      const n = byId.get(g.dataset.id);
      if (!n) return;
      g.classList.toggle("sel", n.id === this.sel);
      g.classList.toggle("st-ok", n.state === "ok");
      g.classList.toggle("st-error", n.state === "error");
      g.classList.toggle("st-off", !!n.managed && n.state === "off");
    });
  },
  /* pan and zoom by the SVG's viewBox */
  applyView() {
    const svg = $("#topo-svg"), wrap = $("#topo");
    if (!svg || !this.bounds) return;
    if (!this.vb) {
      const pad = 30, W = wrap.clientWidth || 800, H = wrap.clientHeight || 600;
      const w = this.bounds.w + pad * 2, h = this.bounds.h + pad * 2;
      const s = Math.max(w / W, h / H, 0.6);  // fit, but don't blow a small network up past ~1.7x
      this.vb = { x: -pad - (W * s - w) / 2, y: -pad, w: W * s, h: H * s };
    }
    svg.setAttribute("viewBox", `${this.vb.x} ${this.vb.y} ${this.vb.w} ${this.vb.h}`);
  },
  bindPanZoom(svg) {
    let drag = null;
    svg.addEventListener("wheel", (e) => {
      if (!this.vb) return;
      e.preventDefault();
      const r = svg.getBoundingClientRect();
      const k = e.deltaY > 0 ? 1.12 : 1 / 1.12;
      const mx = this.vb.x + ((e.clientX - r.left) / r.width) * this.vb.w, my = this.vb.y + ((e.clientY - r.top) / r.height) * this.vb.h;
      this.vb = { x: mx - (mx - this.vb.x) * k, y: my - (my - this.vb.y) * k, w: this.vb.w * k, h: this.vb.h * k };
      this.applyView();
    }, { passive: false });
    svg.addEventListener("pointerdown", (e) => {
      this.dragged = false;
      if (!this.vb || e.button !== 0) return;
      drag = { x: e.clientX, y: e.clientY, vb: Object.assign({}, this.vb), id: e.pointerId };
    });
    svg.addEventListener("pointermove", (e) => {
      if (!drag) return;
      if (!this.dragged && Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 4) svg.setPointerCapture(drag.id);
      const r = svg.getBoundingClientRect();
      const dx = (e.clientX - drag.x) * (drag.vb.w / r.width), dy = (e.clientY - drag.y) * (drag.vb.h / r.height);
      if (Math.abs(e.clientX - drag.x) + Math.abs(e.clientY - drag.y) > 4) this.dragged = true;
      this.vb = Object.assign({}, drag.vb, { x: drag.vb.x - dx, y: drag.vb.y - dy });
      this.applyView();
    });
    const end = () => { drag = null; setTimeout(() => (this.dragged = false), 0); };
    svg.addEventListener("pointerup", end);
    svg.addEventListener("pointercancel", end);
    svg.addEventListener("dblclick", () => { this.vb = null; this.applyView(); });
  },
  pick(id) {
    const n = this.data && this.data.nodes.find((x) => x.id === id);
    if (!n) return;
    if (n.type === "device") { if (n.ip) openHost(n.ip); return; }
    this.sel = id;
    this.update(this.shown().nodes, this.shown().links);
    this.drawDetail();
  },
  drawDetail() {
    const d = this.data, el = $("#topo-detail");
    if (!d || !el) return;
    const n = d.nodes.find((x) => x.id === this.sel) || d.nodes.find((x) => x.id === "router");
    if (!n) return;
    const by = new Map(d.nodes.map((x) => [x.id, x]));
    const up = d.links.find((l) => l.to === n.id);
    const kids = d.links.filter((l) => l.from === n.id).map((l) => ({ l, n: by.get(l.to) })).filter((x) => x.n);
    $("#topo-dt").textContent = n.label;
    const sw = n.switch_id ? (S.snap.switches || []).find((s) => s.id === n.switch_id) : null;
    const where = up && by.get(up.from) ? `${esc(by.get(up.from).label)}${up.port ? ` <span class="mono">${esc(up.port)}</span>` : ""}${up.local_port ? ` → its <span class="mono">${esc(up.local_port)}</span>` : ""}` : "";
    const rows = kids.map(({ l, n: c }) => `<tr class="click" data-node="${esc(c.id)}"><td class="mono">${esc(l.port || "—")}</td><td>${c.type === "device" && c.kind ? Ident.icon(c.kind) : ""} ${esc(c.label)}</td>
      <td class="r num in">${l.down_bps != null ? fmt.bps(l.down_bps) : ""}</td><td class="r num out">${l.up_bps != null ? fmt.bps(l.up_bps) : ""}</td></tr>`).join("");
    el.innerHTML = `<div class="note" style="margin-bottom:8px">${esc(n.sub || "")}</div>
      <dl class="kv">
        ${n.type === "switch" ? `<dt>Managed</dt><dd>${n.managed ? (n.state === "ok" ? "read by MCC" : n.state === "error" ? "unreachable" : "not connected") : "no — seen by neighbor discovery"}</dd>` : ""}
        ${n.ip ? `<dt>Address</dt><dd>${esc(n.ip)}</dd>` : ""}${n.mac ? `<dt>MAC</dt><dd>${esc(n.mac)}</dd>` : ""}
        ${where ? `<dt>Plugs into</dt><dd style="font-family:var(--sans)">${where}</dd>` : ""}
        ${up && up.speed ? `<dt>Link</dt><dd>${esc(up.speed)}</dd>` : ""}
        ${n.how ? `<dt>Placed by</dt><dd style="font-family:var(--sans)">${esc(n.how)}${n.inferred ? " (a guess)" : ""}</dd>` : ""}
      </dl>
      ${n.error ? `<div class="callout bad" style="margin-top:10px">${esc(n.error)}</div>` : ""}
      ${n.type === "switch" && n.managed ? `<div class="btnrow" style="margin-top:10px"><a class="btn sm" href="#/setup">Uplink and settings in Setup</a></div>` : ""}
      ${sw && sw.ports && sw.ports.length ? `<h4 class="mini" style="margin-top:14px">Ports</h4>${portsHtml(sw)}` : ""}
      ${kids.length ? `<h4 class="mini" style="margin-top:14px">Plugged into it · ${kids.length}</h4><table class="t"><tbody>${rows}</tbody></table>` : ""}`;
    $$("tr[data-node]", el).forEach((tr) => (tr.onclick = () => this.pick(tr.dataset.node)));
    $$("[data-port]", el).forEach((p) => (p.onclick = () => go("interfaces", { port: p.dataset.port })));
  },
  /* ---- Cabling: which port is plugged into which, from the devices' own neighbor tables (mcc/cabling.py) ---- */
  cabLegend() {
    if (this.vlan()) return `<span><i class="cb-lg tr-tagged"></i>T tagged</span><span><i class="cb-lg tr-untagged"></i>U untagged</span><span><i class="cb-lg tr-broken"></i>✕ stops here</span><span><i class="cb-lg tr-dangling"></i>sent, not used</span><span><i class="cb-lg tr-edge"></i>? a device MCC can't read</span><span class="faint">dimmed: doesn't carry it</span>`;
    const dots = this.cab ? this.cab.devices.map((d, i) => `<span><i class="cb-dot" style="--ch:${this.cabHue(i)}"></i>${esc(d.name)}</span>`).join("") : "";
    return `${dots}<span><i class="cb-lg slow"></i>100M (often a management cable)</span><span><i class="cb-lg down"></i>link down</span><span class="faint">click a cable for what it carries</span>`;
  },
  // one hue per router or switch, from a short list that stays clear of red (a link that is down) and amber (a warning)
  cabHue(i) { return [215, 150, 295, 185, 255, 330, 120, 235, 275][i % 9]; },
  /* A tree from the router. Each device's own cards (hosts, access points, ports with devices behind them) sit in a block
     directly under it, joined by a bus in the device's colour, so no cable ever runs behind another device's card.
     Switches it feeds hang beside that block, joined by a curve in the same colour. */
  cabLayout() {
    const c = this.cab, ports = c.ports || [];
    const root = (c.devices.find((d) => d.key === "router") || c.devices[0] || {}).key;
    const dev = new Map(c.devices.map((d, i) => [d.key, { key: d.key, d, hue: this.cabHue(i), kids: [], leaves: [], parent: null, depth: 0 }]));
    const seen = new Set(root ? [root] : []), order = root ? [root] : [];
    for (let i = 0; i < order.length; i++) for (const l of c.links) for (const [s, o] of [["a", "b"], ["b", "a"]]) {
      if (l[s].dev === order[i] && dev.has(l[o].dev) && !seen.has(l[o].dev)) {
        const k = dev.get(l[o].dev);
        seen.add(k.key); order.push(k.key); k.parent = order[i]; k.depth = dev.get(order[i]).depth + 1; dev.get(order[i]).kids.push(k.key);
      }
    }
    const tops = c.devices.map((d) => d.key).filter((k) => k === root || !seen.has(k));  // a device nothing links to gets its own tree
    // cards: an end device sits under the first switch it was heard on; a live port with no cable MCC knows gets a card of its own
    c.endpoints.forEach((e) => {
      const at = e.attached.filter((a) => dev.has(a.dev));
      if (!at.length) return;
      const host = at[0].dev, here = at.filter((a) => a.dev === host);
      const behind = ports.filter((p) => p.endpoint === e.key).reduce((a, p) => a + p.count, 0);
      dev.get(host).leaves.push({ key: e.key, ep: true, host, d: e, behind, ports: here.map((a) => a.port).filter(Boolean),
        also: at.filter((a) => a.dev !== host).map((a) => `${(dev.get(a.dev).d || {}).name} ${a.port || ""}`) });
    });
    ports.filter((p) => !p.endpoint && dev.has(p.dev)).forEach((p) => {
      dev.get(p.dev).leaves.push({ key: `pt:${p.dev}:${p.port}`, ep: true, host: p.dev, port: true, quiet: !p.count, d: { name: p.comment || p.port, port: p }, ports: [p.port], also: [] });
    });
    dev.forEach((n) => n.leaves.sort((a, b) => (a.port ? 1 : 0) - (b.port ? 1 : 0) || a.d.name.localeCompare(b.d.name, undefined, { numeric: true })));

    // the cables between devices: the nearer-the-router end is the upper one
    const cables = [];
    for (const l of c.links) {
      const a = dev.get(l.a.dev), b = dev.get(l.b.dev);
      if (!a || !b) continue;
      const [p, ch] = a.depth <= b.depth ? [l.a, l.b] : [l.b, l.a];
      cables.push({ id: l.id, link: l, up: p, down: ch });
    }
    const nat = (x, y) => String(x || "").localeCompare(String(y || ""), undefined, { numeric: true });
    const H = 58, CW = 176, CH = 48, GX = 16, GROW = 36, GKID = 130, GBLOCK = 46, GBEFORE = 40, PIN = 86, MAXCOL = 4;
    for (const n of dev.values()) {
      const nb = cables.filter((cb) => cb.up.dev === n.key).length + (n.leaves.length ? 1 : 0), nt = cables.filter((cb) => cb.down.dev === n.key).length;
      n.w = Math.max(200, PIN * (Math.max(nb, nt) + 1));
      n.cols = Math.min(MAXCOL, n.leaves.length);
      n.rows = Math.ceil(n.leaves.length / Math.max(1, n.cols));
      n.blockW = n.leaves.length ? n.cols * CW + (n.cols - 1) * GX : 0;
    }
    const subW = (k) => {
      const n = dev.get(k), kids = n.kids.map(subW);
      n.kidsW = kids.reduce((a, w) => a + w, 0) + GBEFORE * Math.max(0, kids.length - 1);
      n.subW = Math.max(n.w, n.blockW + (n.blockW && n.kidsW ? GBEFORE : 0) + n.kidsW);
      return n.subW;
    };
    let maxX = 0, maxY = 0, x0 = 0;
    const place = (k, left, y) => {
      const n = dev.get(k);
      n.x = left + (n.subW - n.w) / 2; n.y = y;
      let kx = left + n.blockW + (n.blockW ? GBEFORE : 0);
      n.blockX = left; n.blockY = y + H + GBLOCK;
      n.leaves.forEach((lf, i) => { lf.x = n.blockX + (i % n.cols) * (CW + GX); lf.y = n.blockY + Math.floor(i / n.cols) * (CH + GROW); lf.w = CW; lf.h = CH; lf.row = Math.floor(i / n.cols); });
      maxX = Math.max(maxX, left + n.subW);
      maxY = Math.max(maxY, y + H, n.leaves.length ? n.blockY + n.rows * (CH + GROW) - GROW : 0);
      n.kids.forEach((kk) => { place(kk, kx, y + H + GKID); kx += dev.get(kk).subW + GBEFORE; });
    };
    tops.forEach((k) => { subW(k); place(k, x0, 0); x0 += dev.get(k).subW + GBEFORE * 2; });

    // pins: the cables toward the switches below go in the order those switches stand, so none cross; slot 0 (the left) is the cards' trunk
    const down = new Map(), up = new Map();
    for (const n of dev.values()) {
      const mine = cables.filter((cb) => cb.up.dev === n.key).sort((a, b) => (dev.get(a.down.dev).x - dev.get(b.down.dev).x) || nat(a.up.port, b.up.port));
      const slots = mine.length + (n.leaves.length ? 1 : 0), off = n.leaves.length ? 1 : 0;
      mine.forEach((cb, i) => down.set(cb.id, { x: n.x + ((i + off + 1) * n.w) / (slots + 1), y: n.y + H }));
      n.trunk = n.leaves.length ? { x: n.x + n.w / (slots + 1), y: n.y + H } : null;
    }
    for (const n of dev.values()) {
      const mine = cables.filter((cb) => cb.down.dev === n.key).sort((a, b) => (down.get(a.id).x - down.get(b.id).x) || nat(a.down.port, b.down.port));
      mine.forEach((cb, i) => up.set(cb.id, { x: n.x + ((i + 1) * n.w) / (mine.length + 1), y: n.y }));
    }
    return { dev, cables, down, up, H, CW, CH, GROW, w: maxX, h: maxY };
  },
  cabVlans(link) {  // what the VLAN analysis says this cable carries, matched by its ends (not by id)
    const vl = this.vl;
    if (!vl || !link) return null;
    const m = vl.links.find((x) => (x.a.dev === link.a.dev && x.a.port === link.a.port && x.b.dev === link.b.dev && x.b.port === link.b.port));
    if (!m) return null;
    return vl.vlans.map((v) => ({ id: v.id, name: v.name, st: v.links[m.id] || "absent" })).filter((v) => v.st !== "absent");
  },
  drawCabling() {
    const svg = $("#topo-svg"), c = this.cab, v = this.vlan(), vl = this.vl;
    const nd = c.devices.length, ne = c.endpoints.length, np = (c.ports || []).filter((p) => !p.endpoint && !p.count).length;
    $("#topo-src").textContent = `${c.links.length} cable${c.links.length === 1 ? "" : "s"} · ${nd} device${nd === 1 ? "" : "s"} · ${ne} announcing${np ? ` · ${np} quiet port${np === 1 ? "" : "s"}` : ""}`;
    if (!c.devices.length) { svg.innerHTML = ""; this.key = ""; } else {
      const L = this.cabLayout(), parts = [], trunc = (t, w) => (String(t).length > w ? String(t).slice(0, w - 1) + "…" : String(t));
      const issues = {};  // problems per device, as the old tracer showed them: a red count on the device
      if (vl) vl.issues.filter((i) => !i.expected).forEach((i) => i.devices.forEach((k) => (issues[k] = (issues[k] || 0) + 1)));
      const sideOf = (dev, port) => (v ? this.vside(dev, port, v.id) : null);
      for (const cb of L.cables) {  // cables between devices: a curve in the colour of the device above, or in the VLAN's state when tracing
        const pa = L.down.get(cb.id), pb = L.up.get(cb.id);
        if (!pa || !pb) continue;
        const l = cb.link, my = (pa.y + pb.y) / 2, d = `M${pa.x},${pa.y} C${pa.x},${my} ${pb.x},${my} ${pb.x},${pb.y}`;
        const st = v ? this.vstate(l) || "absent" : null, lab = st ? VLAN_LINK[st] || ["", st] : null;
        const slow = /^(10|100)M$/.test(l.speed || ""), down = l.a.running === false || l.b.running === false;
        const pill = lab ? lab[0] : l.speed;
        const sa = sideOf(l.a.dev, l.a.port), sb = sideOf(l.b.dev, l.b.port);
        const tip = `${l.a.name} ${l.a.port || "?"}${l.a.comment ? " (" + l.a.comment + ")" : ""} ↔ ${l.b.name} ${l.b.port || "?"}${l.b.comment ? " (" + l.b.comment + ")" : ""} · ${l.speed || "speed unknown"} · ${l.evidence}${lab ? " · VLAN " + v.id + ": " + (lab[1] || st) : ""}`;
        const upEnd = cb.up === l.a ? [sa, sb] : [sb, sa];
        parts.push(`<g class="cb ${slow ? "slow" : ""} ${down ? "down" : ""} ${st ? "tr-" + esc(st) : ""} ${this.cabSel === cb.id || (this.cabSel === l.id) ? "sel" : ""}" style="--ch:${L.dev.get(cb.up.dev).hue}" data-cable="${esc(l.id)}">
          <path class="cb-hit" d="${d}"/><path class="cb-line" d="${d}"/>
          <text class="cb-port" x="${pa.x + 5}" y="${pa.y + 14}">${esc((cb.up.port || "?") + (upEnd[0] ? " · " + upEnd[0] : ""))}</text><text class="cb-port" x="${pb.x + 5}" y="${pb.y - 7}">${esc((cb.down.port || "") + (upEnd[1] ? " · " + upEnd[1] : ""))}</text>
          ${pill ? `<g transform="translate(${(pa.x + pb.x) / 2},${my})"><rect x="-${6 + pill.length * 3.6}" y="-9" width="${12 + pill.length * 7.2}" height="18" rx="9"/><text y="4" text-anchor="middle">${esc(pill)}</text></g>` : ""}
          <title>${esc(tip)}</title></g>`);
      }
      for (const n of L.dev.values()) {  // a device's own cards: a trunk down the left of its block, a bus above each row, a tick to each card
        if (!n.leaves.length) continue;
        const tx = n.blockX - 10, rowY = (r) => n.blockY + r * (L.CH + L.GROW) - 16, lastBus = rowY(n.rows - 1);
        let d = `M${n.trunk.x},${n.trunk.y} V${n.trunk.y + 14} H${tx} V${lastBus}`, labels = "";
        for (let r = 0; r < n.rows; r++) {
          const row = n.leaves.filter((lf) => lf.row === r), cx = (lf) => lf.x + lf.w / 2;
          d += ` M${tx},${rowY(r)} H${cx(row[row.length - 1])}` + row.map((lf) => ` M${cx(lf)},${rowY(r)} V${lf.y}`).join("");
          labels += row.map((lf) => lf.ports.length ? `<text class="cb-port" x="${cx(lf) + 5}" y="${lf.y - 5}">${esc(trunc(lf.ports.join(", "), 22))}</text>` : "").join("");
        }
        parts.push(`<g class="cb-bus" style="--ch:${n.hue}"><path d="${d}"/>${labels}</g>`);
      }
      for (const n of L.dev.values()) {
        const d = n.d, state = v ? v.devices[n.key] || "unknown" : null, cut = !!v && v.isolated.includes(n.key), cnt = issues[n.key] || 0;
        let bx = n.w - 8, badges = "";  // badges along the top edge, right to left: issue count, gateway, cut off
        if (cnt) { badges += `<g class="cb-count" transform="translate(${bx - 9},0)"><circle r="9"/><text y="3.5" text-anchor="middle">${cnt}</text></g>`; bx -= 24; }
        if (state === "gateway") { badges += `<g class="cb-gw" transform="translate(${bx - 30},-8)"><rect width="30" height="16" rx="8"/><text x="15" y="11.5" text-anchor="middle">GW</text></g>`; bx -= 36; }
        if (cut) badges += `<g class="cb-cut" transform="translate(${bx - 62},-8)"><rect width="62" height="16" rx="8"/><text x="31" y="11.5" text-anchor="middle">CUT OFF</text></g>`;
        parts.push(`<g class="cb-node t-${esc(d.role)} ${state ? "tr-" + esc(state) : ""} ${cut ? "tr-cut" : ""} ${this.cabSel === n.key ? "sel" : ""}" style="--ch:${n.hue}" data-dev="${esc(n.key)}" transform="translate(${n.x},${n.y})">
          <rect width="${n.w}" height="${L.H}" rx="10"/><text class="vn-name" x="12" y="24">${esc(trunc(d.name, Math.floor(n.w / 8.2)))}</text>
          <text class="vn-sub" x="12" y="43">${esc(trunc([d.board, d.host].filter(Boolean).join(" · "), Math.floor(n.w / 6.6)))}</text>${badges}
          <title>${esc([d.name, d.board, d.host, cnt ? cnt + " issue" + (cnt === 1 ? "" : "s") : ""].filter(Boolean).join("\n"))}</title></g>`);
        for (const lf of n.leaves) {
          const e = lf.d, pt = e.port;
          const sub = lf.port ? [pt.speed, pt.count ? `${pt.count} device${pt.count === 1 ? "" : "s"}` : "nothing heard"].filter(Boolean).join(" · ")
            : [e.ip || e.description || e.vendor || e.platform, lf.behind ? `${lf.behind} behind` : "", lf.also.length ? "also " + lf.also.join(", ") : ""].filter(Boolean).join(" · ");
          const sides = v ? lf.ports.map((p) => sideOf(lf.host, p)).filter(Boolean) : [], side = sides.includes("T") ? "T" : sides.includes("U") ? "U" : sides[0] || "";
          parts.push(`<g class="cb-node ${lf.port ? "port" : "ep"} ${lf.quiet ? "quiet" : ""} ${v ? "lf-" + (side || "none") : ""} ${this.cabSel === lf.key ? "sel" : ""}" data-dev="${esc(lf.key)}" data-ip="${esc(lf.port ? "" : e.ip || "")}" transform="translate(${lf.x},${lf.y})">
            <rect width="${lf.w}" height="${lf.h}" rx="9"/><text class="vn-name" x="10" y="20">${esc(trunc(e.name, 21))}</text><text class="vn-sub" x="10" y="37">${esc(trunc(sub, 27))}</text>
            ${side ? `<g class="cb-side" transform="translate(${lf.w - 6 - (side.length * 7 + 10)},-7)"><rect width="${side.length * 7 + 10}" height="14" rx="7"/><text x="${(side.length * 7 + 10) / 2}" y="10.5" text-anchor="middle">${esc(side)}</text></g>` : ""}
            <title>${esc([e.name, e.board || e.platform, e.ip, e.mac, e.vendor, e.description, v ? "VLAN " + v.id + ": " + (side === "T" ? "tagged" : side === "U" ? "untagged" : side === "any" ? "passes (VLAN filtering off)" : "not carried") : ""].filter(Boolean).join("\n"))}</title></g>`);
        }
      }
      const key = parts.join("");
      if (key !== this.key) {
        this.key = key;
        this.bounds = { w: L.w, h: L.h + 40 };
        svg.innerHTML = key;
        if (!this.vb) this.applyView();
        $$("[data-cable]", svg).forEach((g) => (g.onclick = () => { if (!this.dragged) { this.cabSel = g.dataset.cable; this.issue = null; this.tab = "details"; this.key = ""; this.draw(); } }));
        $$("[data-dev]", svg).forEach((g) => (g.onclick = () => { if (this.dragged) return; this.cabSel = g.dataset.dev; this.issue = null; this.tab = "details"; this.key = ""; this.draw(); }));
      }
    }
    this.drawCabDetail();
    Live.set($("#topo-links"), this.cabLinksHtml(), (el) => $$("tr[data-cable]", el).forEach((tr) => (tr.onclick = () => { this.cabSel = tr.dataset.cable; this.issue = null; this.tab = "details"; this.key = ""; this.draw(); })));
    Live.set($("#topo-how"), this.cabHowHtml());
  },
  /* ---- the VLAN trace: pick a VLAN and the cabling map shows where it goes (mcc/vlans.py, via /api/vlans) ---- */
  vlan() { return this.vl && this.trace != null ? this.vl.vlans.find((v) => v.id === this.trace) || null : null; },
  ranges(ids) {  // [10, 11, 12, 20] -> "10-12, 20"
    const a = [...new Set(ids)].sort((x, y) => x - y), out = [];
    for (let i = 0; i < a.length; i++) { let j = i; while (j + 1 < a.length && a[j + 1] === a[j] + 1) j++; out.push(i === j ? `${a[i]}` : `${a[i]}-${a[j]}`); i = j; }
    return out.join(", ");
  },
  vport(dev, port) { const d = this.vl && this.vl.devices.find((x) => x.key === dev); return d && d.ports ? d.ports.find((p) => p.name === port) || null : null; },
  vside(dev, port, vid) {  // how a VLAN crosses a port: "T", "U", "any" (VLAN filtering off) or null
    const p = this.vport(dev, port);
    if (!p || !p.bridge) return null;
    if (p.filtering === false) return "any";
    return (p.tagged || []).includes(vid) ? "T" : (p.untagged || []).includes(vid) ? "U" : null;
  },
  vstate(link) {  // the traced VLAN's state on a cable: the analysis lists cables by their ends, so match on those
    const v = this.vlan();
    if (!v || !link) return null;
    const m = this.vl.links.find((x) => x.a.dev === link.a.dev && x.a.port === link.a.port && x.b.dev === link.b.dev && x.b.port === link.b.port);
    return m ? v.links[m.id] || "absent" : null;
  },
  traceVlan(id) { this.trace = id; this.issue = null; this.cabSel = null; this.tab = "details"; this.key = ""; this.draw(); },
  drawCabDetail() {
    const el = $("#topo-detail"), d = this.vl, tabs = $("#topo-tabs");
    tabs.classList.remove("hidden");
    const live = d ? d.issues.filter((i) => !i.expected).length : 0;
    $("#tb-vlans").textContent = d && d.vlans.length ? d.vlans.length : "";
    $("#tb-issues").textContent = live || "";
    $$("#topo-tabs button").forEach((b) => b.classList.toggle("on", b.dataset.t === this.tab));
    if (this.tab === "vlans") {
      $("#topo-dt").textContent = "VLANs";
      if (this.built !== "vlans") {
        this.built = "vlans";
        el.innerHTML = `<div style="padding:10px 12px 6px"><input id="vl-filter" type="search" placeholder="Filter VLANs" spellcheck="false" aria-label="Filter VLANs" value="${esc(this.vf || "")}"></div><div id="vl-rows" class="flush"></div>`;
        $("#vl-filter", el).oninput = (e) => { this.vf = e.target.value; this.paintVlanRows(); };
      }
      return this.paintVlanRows();
    }
    this.built = "";
    if (this.tab === "issues") {
      $("#topo-dt").textContent = "Issues";
      return Live.set(el, this.issuesHtml(), (e) => $$("[data-iid]", e).forEach((b) => (b.onclick = () => {
        const i = d.issues.find((x) => x.id === b.dataset.iid);
        this.issue = i.id; this.tab = "details";
        if (i.vlan) this.trace = i.vlan;
        this.key = ""; this.draw();
      })));
    }
    const html = this.detailHtml();
    Live.set(el, html, (e) => {
      $$("tr[data-cable]", e).forEach((tr) => (tr.onclick = () => { this.cabSel = tr.dataset.cable; this.issue = null; this.key = ""; this.draw(); }));
      $$("tr[data-dev]", e).forEach((tr) => (tr.onclick = () => { this.cabSel = tr.dataset.dev; this.issue = null; this.key = ""; this.draw(); }));
      $$("tr[data-ip]", e).forEach((tr) => (tr.onclick = () => openHost(tr.dataset.ip)));
      $$("[data-trace]", e).forEach((a) => (a.onclick = () => this.traceVlan(+a.dataset.trace)));
      const clr = $("#vl-clear", e); if (clr) clr.onclick = () => { this.trace = null; this.key = ""; this.draw(); };
      const o = $("#cb-open", e); if (o) o.onclick = () => openHost(o.dataset.ip);
      const x = $("#vl-expect", e);
      if (x) x.onclick = async () => {
        x.disabled = true;
        try { await api.post("/api/vlans/expect", { key: x.dataset.key, expected: x.dataset.on === "1" }); await this.load(); } catch (err) { toast("Couldn't change that", err.message, { sev: "high" }); x.disabled = false; }
      };
    });
  },
  paintVlanRows() {
    const box = $("#vl-rows"), d = this.vl;
    if (!box) return;
    if (!d || !d.devices.length || (d.devices.length === 1 && d.devices[0].status !== "ok")) { box.innerHTML = '<div class="note" style="padding:14px">The router hasn\'t been read yet. Connect it in Setup.</div>'; return; }
    const q = (this.vf || "").trim().toLowerCase();
    const list = d.vlans.filter((v) => !q || `${v.id} ${v.name} ${v.subnets.join(" ")}`.toLowerCase().includes(q));
    const row = (v) => `<button class="vl-row ${v.id === this.trace ? "on" : ""}" data-vid="${v.id}"><i class="vl-dot st-${esc(v.status)}"></i><span class="vl-id">${v.id}</span>
      <span class="vl-nm">${esc(v.name || "")}<small>${esc(v.subnets.join(", ") || (v.gateways.length ? "" : "L2 only, no gateway"))}</small></span></button>`;
    box.innerHTML = (this.trace != null ? `<button class="vl-row vl-none" id="vl-clear2">Show all cabling (stop tracing VLAN ${this.trace})</button>` : "") +
      (list.map(row).join("") || '<div class="note" style="padding:14px">No VLAN matches.</div>');
    $$("[data-vid]", box).forEach((b) => (b.onclick = () => this.traceVlan(+b.dataset.vid)));
    const c = $("#vl-clear2", box); if (c) c.onclick = () => { this.trace = null; this.key = ""; this.draw(); };
  },
  issuesHtml() {
    const d = this.vl;
    if (!d || !d.issues.length) return `<div class="note" style="padding:14px">${d && d.devices.length ? "Nothing wrong with the VLAN configuration MCC can read." : "Nothing read yet."}</div>`;
    const ordered = d.issues.filter((i) => !i.expected).concat(d.issues.filter((i) => i.expected));  // expected ones last
    return `<div class="flush">${ordered.map((i) => `<button class="vl-issue sv-${esc(i.sev)} ${i.id === this.issue ? "on" : ""} ${i.expected ? "expected" : ""}" data-iid="${esc(i.id)}">
      <span class="pill ${i.sev === "error" && !i.expected ? "red" : ""}">${i.expected ? "expected" : esc(i.sev)}</span><span>${esc(i.title)}</span></button>`).join("")}</div>`;
  },
  detailHtml() {
    const c = this.cab, sel = this.cabSel, v = this.vlan(), d = this.vl;
    const link = c.links.find((l) => l.id === sel), dev = c.devices.find((x) => x.key === sel), ep = c.endpoints.find((e) => e.key === sel);
    const pt = String(sel || "").startsWith("pt:") ? (c.ports || []).find((p) => `pt:${p.dev}:${p.port}` === sel) : null;
    const nm = (k) => (c.devices.find((x) => x.key === k) || {}).name || k;
    const people = (list) => list.length ? `<table class="t"><thead><tr><th>Device</th><th>Address</th><th>Made by</th></tr></thead><tbody>${list.map((x) =>
      `<tr${x.ip ? ` class="click" data-ip="${esc(x.ip)}"` : ""}><td>${esc(x.name || "—")}</td><td class="mono">${esc(x.ip || x.mac)}</td><td>${esc(x.random ? "private address" : x.vendor || "")}</td></tr>`).join("")}</tbody></table>` : "";
    const issue = this.issue && d && d.issues.find((i) => i.id === this.issue);
    let h = "";
    if (issue) {
      $("#topo-dt").textContent = "Issue";
      return `<div class="callout ${issue.sev === "error" && !issue.expected ? "bad" : ""}"><b>${esc(issue.title)}</b><p>${esc(issue.detail)}</p></div>
        <div class="btnrow" style="margin:8px 0 12px"><button class="btn sm" id="vl-expect" data-key="${esc(issue.key)}" data-on="${issue.expected ? "0" : "1"}"
          title="${issue.expected ? "Count this against its VLANs again" : "This is set up on purpose (for example an isolated VLAN). It stays listed but stops counting as a problem."}">${issue.expected ? "No longer expected" : "Mark as expected"}</button></div>
        ${v ? this.whereHtml(v) : ""}`;
    }
    const side = (e) => { const p = this.vport(e.dev, e.port); return p; };
    if (link) {
      $("#topo-dt").textContent = "Cable";
      const pa = side(link.a), pb = side(link.b), ta = new Set(pa ? pa.tagged : []), tb = new Set(pb ? pb.tagged : []);
      const onlyA = [...ta].filter((x) => !tb.has(x)), onlyB = [...tb].filter((x) => !ta.has(x));
      const end = (e, p) => `<td><b>${esc(e.name)}</b><br><span class="mono">${esc(e.port || "?")}</span> <span class="faint">${esc(e.comment || "")}</span><br><span class="faint">${esc([e.speed, e.mtu ? "MTU " + e.mtu : ""].filter(Boolean).join(" · "))}</span></td>
        <td class="mono" style="font-size:11.5px">${p ? `tagged ${esc(this.ranges(p.tagged) || "none")}<br>untagged ${esc(this.ranges(p.untagged) || "none")}${p.filtering === false ? "<br><span class=\"faint\">VLAN filtering off</span>" : ""}` : '<span class="faint">no VLAN data</span>'}</td>`;
      const st = this.vstate(link);
      h = `<table class="t"><thead><tr><th>Cable end</th><th>VLANs on this port</th></tr></thead><tbody><tr>${end(link.a, pa)}</tr><tr>${end(link.b, pb)}</tr></tbody></table>
        ${onlyA.length || onlyB.length ? `<div class="callout bad" style="margin-top:8px">Tagged on one end only: ${onlyA.length ? `${esc(this.ranges(onlyA))} on ${esc(link.a.name)}` : ""}${onlyA.length && onlyB.length ? "; " : ""}${onlyB.length ? `${esc(this.ranges(onlyB))} on ${esc(link.b.name)}` : ""}</div>` : ""}
        <dl class="kv" style="margin-top:8px"><dt>How MCC knows</dt><dd style="font-family:var(--sans)">${esc(link.evidence)}</dd>${v ? `<dt>VLAN ${v.id}</dt><dd style="font-family:var(--sans)">${esc((VLAN_LINK[st] || ["", st])[1] || st)}</dd>` : ""}</dl>`;
      const vs = this.cabVlans(link);
      h += `<h4 class="mini" style="margin-top:12px">VLANs on this cable${vs ? " · " + vs.length : ""}</h4>${vs === null ? '<div class="note">No VLAN information: one end is a device MCC can\'t read VLANs from (SwOS).</div>'
        : vs.length ? `<div class="vl-chips">${vs.map((x) => `<a class="pill ${["broken", "mismatch", "native-mismatch"].includes(x.st) ? "red" : ""}" data-trace="${x.id}" title="${esc((VLAN_LINK[x.st] || ["", x.st])[1])} — trace it">${x.id} ${esc((VLAN_LINK[x.st] || [x.st])[0])}</a>`).join(" ")}</div>` : '<div class="note">No VLAN crosses this cable.</div>'}`;
    } else if (dev) {
      $("#topo-dt").textContent = dev.name;
      const mine = c.links.filter((l) => l.a.dev === dev.key || l.b.dev === dev.key);
      const rows = mine.map((l) => { const me = l.a.dev === dev.key ? l.a : l.b, other = l.a.dev === dev.key ? l.b : l.a;
        return `<tr class="click" data-cable="${esc(l.id)}"><td class="mono">${esc(me.port || "?")}</td><td>${esc(me.comment || "")}</td><td>${esc(l.speed || "")}</td><td>→ ${esc(other.name)} <span class="mono faint">${esc(other.port || "")}</span></td></tr>`; }).join("");
      const eps = c.endpoints.flatMap((e) => e.attached.filter((a) => a.dev === dev.key).map((a) => ({ e, a })));
      const prow = (name) => (dev.ports.find((p) => p.name === name) || {});
      const erows = eps.map(({ e, a }) => `<tr><td class="mono">${esc(a.port || "?")}</td><td>${esc(prow(a.port).comment || "")}</td><td>${esc(prow(a.port).speed || "")}</td><td>→ ${esc(e.name)} <span class="mono faint">${esc(a.remote_port || "")}</span></td></tr>`).join("");
      const vd = d && d.devices.find((x) => x.key === dev.key), ports = vd && vd.ports ? vd.ports.filter((p) => p.bridge) : [];
      const prt = ports.map((p) => { const s = v ? this.vside(dev.key, p.name, v.id) : null;
        return `<tr class="${s ? "on" : ""}"><td class="mono">${esc(p.name)}${s ? ` <b>${s}</b>` : ""}</td><td>${esc(p.comment || "")}</td><td class="mono">${p.pvid == null ? "" : p.pvid}</td><td class="mono" style="font-size:11.5px">${esc(this.ranges(p.tagged) || "—")}</td><td class="mono" style="font-size:11.5px">${esc(this.ranges(p.untagged) || "—")}</td></tr>`; }).join("");
      h = `<div class="note">${esc([dev.board, dev.host, dev.kind === "swos" ? "SwOS: no neighbor protocol or VLAN tables, so it is read from its neighbors' side" : ""].filter(Boolean).join(" · "))}</div>
        <h4 class="mini" style="margin-top:10px">Cabled ports · ${mine.length + eps.length}</h4>
        <table class="t"><thead><tr><th>Port</th><th>Label</th><th>Speed</th><th>Plugged into</th></tr></thead><tbody>${rows}${erows}</tbody></table>
        ${ports.length ? `<h4 class="mini" style="margin-top:12px">Bridge ports and their VLANs</h4><table class="t"><thead><tr><th>Port</th><th>Label</th><th>PVID</th><th>Tagged</th><th>Untagged</th></tr></thead><tbody>${prt}</tbody></table>` : ""}`;
    } else if (pt) {
      $("#topo-dt").textContent = pt.comment || pt.port;
      const s = v ? this.vside(pt.dev, pt.port, v.id) : null;
      const p = this.vport(pt.dev, pt.port);
      h = `<dl class="kv"><dt>Port</dt><dd>${esc(nm(pt.dev))} ${esc(pt.port)}</dd>${pt.speed ? `<dt>Link</dt><dd>${esc(pt.speed)}</dd>` : ""}${p && p.bridge ? `<dt>PVID</dt><dd>${p.pvid}</dd><dt>Tagged</dt><dd>${esc(this.ranges(p.tagged) || "—")}</dd><dt>Untagged</dt><dd>${esc(this.ranges(p.untagged) || "—")}</dd>` : ""}${v ? `<dt>VLAN ${v.id}</dt><dd style="font-family:var(--sans)">${s === "T" ? "tagged" : s === "U" ? "untagged" : s === "any" ? "passes (VLAN filtering is off)" : "not carried"}</dd>` : ""}</dl>
        <h4 class="mini" style="margin-top:12px">Learnt on this port · ${pt.count}</h4>
        ${pt.count ? people(pt.devices) + (pt.count > pt.devices.length ? `<div class="note">…and ${pt.count - pt.devices.length} more</div>` : "")
          : `<div class="note">The port has link, but the switch has learnt no device on it and nothing announced itself. A device that is asleep or idle drops out of a switch's table after a few minutes, so it may simply be quiet. On the switch: <span class="mono">/interface bridge host print where on-interface=${esc(pt.port)}</span></div>`}`;
    } else if (ep) {
      $("#topo-dt").textContent = ep.name;
      const behind = (c.ports || []).filter((p) => p.endpoint === ep.key).flatMap((p) => p.devices);
      h = `<dl class="kv">${ep.ip ? `<dt>Address</dt><dd>${esc(ep.ip)}</dd>` : ""}${ep.mac ? `<dt>MAC</dt><dd>${esc(ep.mac)}</dd>` : ""}${ep.vendor ? `<dt>Made by</dt><dd style="font-family:var(--sans)">${esc(ep.vendor)}</dd>` : ""}
        ${ep.platform ? `<dt>Platform</dt><dd style="font-family:var(--sans)">${esc(ep.platform)}</dd>` : ""}${ep.description ? `<dt>Says</dt><dd style="font-family:var(--sans)">${esc(ep.description)}</dd>` : ""}
        <dt>Plugged into</dt><dd style="font-family:var(--sans)">${ep.attached.map((a) => `${esc(nm(a.dev))} <span class="mono">${esc(a.port || "?")}</span>${a.remote_port ? " ← its " + esc(a.remote_port) : ""}`).join("<br>")}</dd></dl>
        ${behind.length ? `<h4 class="mini" style="margin-top:12px">Behind it · ${behind.length}</h4>${people(behind)}` : ""}
        ${ep.ip ? `<div class="btnrow" style="margin-top:10px"><button class="btn sm" id="cb-open" data-ip="${esc(ep.ip)}">Open in MCC</button></div>` : ""}`;
    } else if (v) {
      $("#topo-dt").textContent = `VLAN ${v.id}`;
      return this.whereHtml(v);
    } else {
      $("#topo-dt").textContent = "Details";
      h = '<div class="note">Click a cable, a switch or a device, or open the <b>VLANs</b> tab and pick a VLAN to trace it across the cabling.</div>';
    }
    return h;
  },
  /* "where it goes" for the traced VLAN: each device's part in it, and each cable's state */
  whereHtml(v) {
    const d = this.vl, c = this.cab;
    const role = (x) => v.isolated.includes(x.key) ? '<span class="pill red">CUT OFF</span>' : ({ gateway: "gateway", l3: "has an address", member: "carries it", none: "not used", unknown: "not read", edge: "end of the known path" }[v.devices[x.key]] || "");
    const rows = d.devices.map((x) => `<tr class="click" data-dev="${esc(x.key)}"><td><b>${esc(x.name)}</b></td><td>${role(x)}</td><td class="mono" style="font-size:11.5px">${esc((v.trunk[x.key] || []).join(", ") || "—")}</td><td class="mono" style="font-size:11.5px">${esc((v.access[x.key] || []).join(", ") || "—")}</td></tr>`).join("");
    const nm = (k) => (d.devices.find((x) => x.key === k) || {}).name || k;
    const cab = d.links.map((l) => { const st = v.links[l.id] || "absent", lab = VLAN_LINK[st] || ["", st];
      const cl = c.links.find((x) => x.a.dev === l.a.dev && x.a.port === l.a.port && x.b.dev === l.b.dev && x.b.port === l.b.port);
      return `<tr class="${cl ? "click" : ""}" ${cl ? `data-cable="${esc(cl.id)}"` : ""}><td>${esc(nm(l.a.dev))} <span class="mono faint">${esc(l.a.port || "")}</span> ↔ ${esc(nm(l.b.dev))} <span class="mono faint">${esc(l.b.port || "")}</span></td>
        <td><span class="pill ${["broken", "mismatch", "native-mismatch"].includes(st) ? "red" : ""}" title="${esc(lab[1])}">${esc(lab[0] || "—")}</span></td></tr>`; }).join("");
    const kv = [];
    v.gateways.forEach((g) => kv.push(["Gateway", `${esc(nm(g.dev))} ${esc(g.iface)} ${esc(g.addresses.join(", "))}${g.disabled ? ' <span class="pill red">disabled</span>' : ""}`]));
    if (v.dhcp.length) kv.push(["DHCP", v.dhcp.map((s) => `${esc(nm(s.dev))}: ${esc(s.ranges || s.pool || s.name)}${s.disabled ? " (disabled)" : ""}`).join("<br>")]);
    return `<div class="btnrow" style="margin-bottom:8px"><button class="btn sm" id="vl-clear">Show all cabling</button></div>
      ${kv.length ? `<table class="kv">${kv.map(([k, x]) => `<tr><th>${k}</th><td>${x}</td></tr>`).join("")}</table>` : '<div class="note">No gateway: an isolated or layer-2-only VLAN.</div>'}
      <h4 class="mini" style="margin-top:12px">Where it goes</h4>
      <table class="t"><thead><tr><th>Device</th><th>Role</th><th>Tagged ports</th><th>Access ports</th></tr></thead><tbody>${rows}</tbody></table>
      <h4 class="mini" style="margin-top:12px">Cables</h4><table class="t"><tbody>${cab}</tbody></table>`;
  },
  cabLinksHtml() {
    const c = this.cab;
    if (!c.links.length) return '<div class="note" style="padding:14px">No cables found between the devices MCC reads. It needs each device\'s neighbor table (LLDP or MNDP): check that neighbor discovery is on and that the account may read it.</div>';
    const row = (l) => `<tr class="click ${this.cabSel === l.id ? "on" : ""}" data-cable="${esc(l.id)}"><td><b>${esc(l.a.name)}</b> <span class="mono faint">${esc(l.a.port || "?")}</span> <span class="faint">${esc(l.a.comment || "")}</span></td>
      <td><b>${esc(l.b.name)}</b> <span class="mono faint">${esc(l.b.port || "?")}</span> <span class="faint">${esc(l.b.comment || "")}</span></td><td>${esc(l.speed || "")}</td>
      <td>${l.a.running === false || l.b.running === false ? '<span class="pill red">down</span>' : '<span class="pill green">up</span>'}</td><td class="faint" style="font-size:12px">${esc(l.evidence)}</td></tr>`;
    return `<table class="t"><thead><tr><th>From</th><th>To</th><th>Speed</th><th>State</th><th>How MCC knows</th></tr></thead><tbody>${c.links.map(row).join("")}</tbody></table>`;
  },
  cabHowHtml() {
    const notes = (this.cab.notes || []).map((t) => `<div class="callout warn" style="margin-bottom:8px">${esc(t)}</div>`).join("");
    return `${notes}<ul class="clues">
      <li><span class="src">Neighbors</span><span>Each device lists what it hears on every port (LLDP, MNDP), with the sender's own port name. When two devices name each other's ports, that is the cable.</span></li>
      <li><span class="src">Echoes</span><span>MNDP is forwarded by switches, so a device hears others several hops away. Those sightings are dropped when a switch in between proves they aren't next door.</span></li>
      <li><span class="src">Two cables</span><span>Two devices can be cabled twice, for example a 10G data uplink and a 100M management cable. Both are shown.</span></li>
      <li><span class="src">Devices</span><span>Hosts and access points that announce themselves are drawn on the port they were heard on. Ports use the labels set on the devices.</span></li></ul>`;
  },
  linksHtml() {
    const d = this.data;
    const by = new Map(d.nodes.map((x) => [x.id, x]));
    const infra = d.links.filter((l) => by.get(l.to) && by.get(l.to).type !== "device" && l.to !== "router");
    const devs = d.links.filter((l) => by.get(l.to) && by.get(l.to).type === "device");
    const row = (l) => { const a = by.get(l.from), b = by.get(l.to);
      return `<tr class="click" data-node="${esc(b.type === "device" ? b.parent : b.id)}"><td><b>${esc(a.label)}</b> <span class="mono faint">${esc(l.port || "")}</span></td>
        <td>${b.type === "device" && b.kind ? Ident.icon(b.kind) : ""} <b>${esc(b.label)}</b> <span class="mono faint">${esc(l.local_port || "")}</span></td>
        <td>${esc(l.speed || "")}</td><td>${l.up === false ? '<span class="pill red">down</span>' : l.up ? '<span class="pill green">up</span>' : '<span class="faint">—</span>'}</td>
        <td class="r num in">${l.down_bps != null ? fmt.bps(l.down_bps) : ""}</td><td class="r num out">${l.up_bps != null ? fmt.bps(l.up_bps) : ""}</td>
        <td>${l.inferred ? '<span class="pill" title="MCC\'s best guess">guess</span> ' : ""}<span class="faint" style="font-size:12px">${esc(l.how || "")}</span></td></tr>`; };
    return `<table class="t"><thead><tr><th>From</th><th>To</th><th>Speed</th><th>State</th><th class="r">↓</th><th class="r">↑</th><th>How MCC knows</th></tr></thead>
      <tbody>${infra.map(row).join("")}${devs.map(row).join("")}</tbody></table>`;
  },
  howHtml() {
    const notes = (this.data.notes || []).map((t) => `<div class="callout warn" style="margin-bottom:8px">${esc(t)}</div>`).join("");
    return `${notes}<ul class="clues">
      <li><span class="src">Neighbors</span><span>The router's LLDP / CDP / MNDP table says which router port a switch or access point is on, and the switch's own port facing it.</span></li>
      <li><span class="src">MAC tables</span><span>Each switch MCC reads says which of its ports every device (and every other switch) is behind. A switch seen on another's port hangs off it.</span></li>
      <li><span class="src">Bridge</span><span>The router's bridge host table: which router port each device is behind.</span></li>
      <li><span class="src">Guesses</span><span>Several devices on one router port with nothing known between them hang off a <b>switch or access point</b> placeholder.</span></li>
      <li><span class="src">Setup</span><span>Where MCC gets it wrong, set a switch's uplink in <a href="#/setup">Setup › Switches</a>; that always wins.</span></li></ul>`;
  },
};

/* ================= LAN: device to device ================= */
// Traffic between devices inside your network: who serves what to whom (mcc/traffic.py _lan_view). What the
// router can see of it depends on where it is switched (mcc/hub.py), and the page says so rather than look empty.
const LAN_ROLE = { server: ["blue", "server"], client: ["", "client"], both: ["green", "both"] };
VIEWS.lan = {
  render(m) {
    this.q = "";
    m.innerHTML = `${connectBanner()}<div id="lan-vis"></div>
      <div class="kpis" id="lan-kpis"></div>
      <div class="grid">
        <section class="panel s8" data-pid="lan:map"><header><h2>Device to device</h2><span class="grow"></span><span class="hint" id="lan-src"></span>
          <div class="seg color-by" title="Colour the traffic by type or by direction"><button data-by="type">Type</button><button data-by="direction">Direction</button></div></header>
          <div class="map-wrap" id="lan-map"><div class="map-legend type-legend"></div></div></section>
        <section class="panel s4" data-pid="lan:services"><header><h2>Services on the LAN</h2><span class="grow"></span><span class="hint">what devices serve each other</span></header>
          <div class="body flush scroll" style="max-height:470px" id="lan-services"></div></section>
        <section class="panel s8" data-pid="lan:chart"><header><h2>LAN throughput</h2><span class="grow"></span><span class="legend"><span><i style="background:var(--in)"></i>to clients</span><span><i style="background:var(--out)"></i>to servers</span></span></header>
          <div class="body"><div class="chart"><canvas id="lan-chart"></canvas></div></div></section>
        <section class="panel s4" data-pid="lan:split"><header><h2>Where it flows</h2></header><div class="body" id="lan-split"></div></section>
        <section class="panel s12" data-pid="lan:devices"><header><h2>Devices talking on the LAN</h2><span class="grow"></span><span class="hint">a server answers connections; a client opens them</span></header>
          <div class="body flush scroll" style="max-height:440px" id="lan-devices"></div></section>
        <section class="panel s12" data-pid="lan:pairs"><header><h2>Conversations</h2><span class="grow"></span><input type="text" id="lan-q" placeholder="Filter by device, IP or service" style="max-width:260px"></header>
          <div class="body flush scroll" style="max-height:460px" id="lan-pairs"></div></section>
        <section class="panel s12" data-pid="lan:ports"><header><h2>LAN ports: what MCC can see</h2><span class="grow"></span><span class="hint">traffic switched where the router can't see it still shows in a port's rate</span></header>
          <div class="body flush scroll" style="max-height:520px" id="lan-ports"></div></section>
      </div>`;
    // servers on the left, clients on the right, the LAN between them
    this.map = TrafficMap.create($("#lan-map", m), { peers: 14, hosts: 14, captions: ["SERVERS", "CLIENTS"], singleOut: false,
      centerTip: (r, s) => `<b>LAN</b><span class="in">↓ to clients ${fmt.bps(r.down || 0)}</span> · <span class="out">↑ to servers ${fmt.bps(r.up || 0)}</span><br>
        <span class="muted">${s ? s.traffic.conns : 0} connections between devices</span>`,
      tipExtra: (n) => n.kind === "peer"
        ? `serves ${(n.hosts || []).length} device${(n.hosts || []).length === 1 ? "" : "s"}${n.ports && n.ports.length ? " · ports " + n.ports.join(", ") : ""}`
        : `uses ${n.peers || 0} server${n.peers === 1 ? "" : "s"} · ${n.conns || 0} conns` });
    $("#lan-q", m).oninput = (e) => { this.q = e.target.value.toLowerCase(); this.tick(); };
    $("#lan-vis", m).onclick = (e) => { if (e.target.closest("[data-go-setup]")) go("setup"); };
    this.tick();
  },
  tick() {
    const s = S.snap, l = s.lan;
    if (!l) return;
    const v = l.visibility || {};
    $("#lan-vis").innerHTML = this.visHtml(v);
    const total = l.to_clients_bps + l.to_servers_bps;
    const [tv, tu] = fmt.bpsParts(total), [dv, du] = fmt.bpsParts(l.to_clients_bps), [uv, uu] = fmt.bpsParts(l.to_servers_bps);
    const servers = l.devices.filter((d) => d.role !== "client").length, clients = l.devices.filter((d) => d.role !== "server").length;
    const unseen = l.ports.reduce((a, p) => a + (p.seen_pct == null ? 0 : Math.max(0, p.rx_bps + p.tx_bps - p.seen_bps)), 0);
    const [nv, nu] = fmt.bpsParts(unseen);
    $("#lan-kpis").innerHTML = `
      <div class="panel kpi"><div class="k">LAN traffic</div><div class="v">${tv}<small>${tu}</small></div><div class="sub">device to device</div></div>
      <div class="panel kpi"><div class="k in">↓ To clients</div><div class="v">${dv}<small>${du}</small></div><div class="sub">served to devices</div></div>
      <div class="panel kpi"><div class="k out">↑ To servers</div><div class="v">${uv}<small>${uu}</small></div><div class="sub">sent to servers</div></div>
      <div class="panel kpi"><div class="k">Conversations</div><div class="v">${l.pair_count}</div><div class="sub">${l.conns} connections</div></div>
      <div class="panel kpi"><div class="k">Devices</div><div class="v">${l.devices.length}</div><div class="sub">${servers} serving · ${clients} using</div></div>
      <div class="panel kpi" title="LAN port traffic MCC can't put a conversation to: switched in hardware, or inside another switch or access point"><div class="k">Not attributed</div><div class="v">${nv}<small>${nu}</small></div><div class="sub">on LAN ports, unseen</div></div>`;
    // the map: everything, or only the conversations of the device whose drawer is open
    const sel = Select.ip;
    const pairs = sel ? l.pairs.filter((p) => p.client === sel || p.server === sel) : null;
    const side = pairs ? this.sides(pairs) : { servers: l.servers, clients: l.clients };
    const down = pairs ? pairs.reduce((a, p) => a + p.down, 0) : l.to_clients_bps, up = pairs ? pairs.reduce((a, p) => a + p.up, 0) : l.to_servers_bps;
    this.map.update({ router: { identity: "LAN" }, traffic: { hosts: side.clients, peers: side.servers, in_bps: down, out_bps: up,
      conns: (pairs || l.pairs).reduce((a, p) => a + p.conns, 0), source: s.traffic.source } });
    $("#lan-src").innerHTML = sel ? `only <b>${esc(nameOf(sel) || sel)}</b> · <a href="javascript:void 0" data-unselect>show all</a>`
      : esc(l.pair_count ? `${l.pair_count} conversation${l.pair_count === 1 ? "" : "s"} between devices` : "no device-to-device traffic seen right now");
    refreshTypeUI();
    Live.set($("#lan-services"), this.servicesHtml(l.services));
    Charts.line($("#lan-chart"), [{ data: (S.hist.lan || []).map((r) => [r[0], r[1]]), color: cssVar("--in"), fill: true, label: "↓" },
      { data: (S.hist.lan || []).map((r) => [r[0], r[2]]), color: cssVar("--out"), fill: true, label: "↑" }], { window: 1800, yfmt: fmt.bps, mirror: true });
    Live.set($("#lan-split"), this.splitHtml(l, v));
    Live.set($("#lan-devices"), this.devicesHtml(l.devices), bindRows);
    const q = this.q;
    const rows = l.pairs.filter((p) => !q || [p.client, p.server, p.service, nameOf(p.client), nameOf(p.server), Types.label(p.cat)]
      .some((x) => (x || "").toLowerCase().includes(q)));
    Live.set($("#lan-pairs"), this.pairsHtml(rows, v), bindRows);
    Live.set($("#lan-ports"), this.portsHtml(l.ports, l.switches || []),
      (el) => $$(".lan-dev[data-ip]", el).forEach((d) => (d.onclick = () => openHost(d.dataset.ip))));
  },
  /* servers (left) and clients (right) of just these conversations */
  sides(pairs) {
    const servers = new Map(), clients = new Map();
    const add = (map, ip, extra) => {
      let x = map.get(ip);
      if (!x) map.set(ip, x = Object.assign({ ip, name: nameOf(ip), up: 0, down: 0, conns: 0, cats: {}, hosts: [], ports: [], peers: 0 }, extra));
      return x;
    };
    for (const p of pairs) {
      for (const [x, other] of [[add(servers, p.server), p.client], [add(clients, p.client), p.server]]) {
        x.up += p.up; x.down += p.down; x.conns += p.conns;
        x.cats[p.cat] = (x.cats[p.cat] || 0) + p.up + p.down;
        if (!x.hosts.includes(other)) x.hosts.push(other);
      }
      const sv = servers.get(p.server);
      if (!sv.ports.includes(p.port)) sv.ports.push(p.port);
    }
    const done = (map) => [...map.values()].map((x) => Object.assign(x, { peers: x.hosts.length,
      cat: Object.entries(x.cats).sort((a, b) => b[1] - a[1]).map((e) => e[0])[0] || "other" })).sort((a, b) => b.up + b.down - (a.up + a.down));
    return { servers: done(servers), clients: done(clients) };
  },
  visHtml(v) {
    if (!connected() || v.bridge_firewall == null) return "";
    const nets = v.segments || [];
    const netList = nets.map((n) => `<span class="mono">${esc(n.iface)}</span> ${esc(n.net)}`).join(", ");
    const routed = nets.length > 1 ? `Traffic routed between your ${nets.length} networks (${netList}) is always visible.`
      : nets.length ? `You have one network (${netList}): everything between devices stays inside it.` : "";
    const ports = (v.offloaded || []).map((p) => `<span class="mono">${esc(p)}</span>`).join(", ");
    if (!v.bridge_firewall) {
      return `<div class="callout warn lan-vis"><b>Traffic between devices on the same network isn't visible yet.</b> ${routed}
        Within a network, devices reach each other through the bridge without passing the router's firewall, so the router keeps no record of who talks to whom.
        <div class="btnrow" style="margin-top:8px"><button class="btn sm" data-go-setup>Review in Setup</button><span class="note">approve <b>See traffic between devices on the same network</b>${v.offloaded && v.offloaded.length ? " (and, to see what the switch chip forwards, the hardware-offload item)" : ""}</span></div></div>`;
    }
    if ((v.offloaded || []).length) {
      return `<div class="callout lan-vis"><b>Same-network traffic now goes through the firewall, except what the switch chip forwards itself between ${ports}.</b> ${routed}
        That traffic only shows in the ports' rates below. Turning hardware offload off for those ports (Setup) makes it visible, at a CPU cost.
        <div class="btnrow" style="margin-top:8px"><button class="btn sm" data-go-setup>Review in Setup</button></div></div>`;
    }
    return `<div class="callout good lan-vis"><b>Device-to-device traffic through the router is visible.</b> ${routed}
      Traffic inside another switch or Wi-Fi access point never reaches the router: <b>LAN ports</b> below shows how much that is.</div>`;
  },
  servicesHtml(list) {
    if (!list.length) return '<div class="empty">No service between devices seen right now.</div>';
    const max = Math.max(1, ...list.map((v) => v.bps));
    return `<table class="t"><tbody>${list.map((v) => `<tr><td><span class="tchip">${typeDot(v.cat)}<b>${esc(v.label)}</b></span>
        <div class="faint" style="font-size:11.5px">${v.servers} server${v.servers === 1 ? "" : "s"} · ${v.clients} client${v.clients === 1 ? "" : "s"} · ${v.conns} conn${v.conns === 1 ? "" : "s"}</div></td>
      <td class="r num">${fmt.bps(v.bps)}</td><td style="width:70px"><div class="share" style="width:64px"><i style="width:${((v.bps / max) * 100).toFixed(1)}%"></i></div></td></tr>`).join("")}</tbody></table>`;
  },
  splitHtml(l, v) {
    const total = l.routed_bps + l.same_bps;
    const pct = (x) => (total ? Math.round((x / total) * 100) : 0);
    const nets = v.segments || [];
    return `<div class="tbar big"><i style="width:${pct(l.same_bps)}%;background:var(--accent)"></i><i style="width:${pct(l.routed_bps)}%;background:var(--out)"></i></div>
      <dl class="kv">
        <dt><i class="tdot" style="background:var(--accent)"></i>Same network</dt><dd>${fmt.bps(l.same_bps)} · ${pct(l.same_bps)}%</dd>
        <dt><i class="tdot" style="background:var(--out)"></i>Routed between</dt><dd>${fmt.bps(l.routed_bps)} · ${pct(l.routed_bps)}%</dd>
      </dl>
      <h4 class="mini" style="margin-top:14px">Your networks</h4>
      ${nets.length ? `<ul class="clues">${nets.map((n) => `<li><span class="src">${esc(n.iface)}</span><span class="mono">${esc(n.net)}</span></li>`).join("")}</ul>` : '<div class="note">Waiting for the router\'s addresses.</div>'}
      <div class="note" style="margin-top:10px">Same-network traffic is ${v.bridge_firewall ? "sent through the router's firewall" : "<b>not</b> sent through the router's firewall"} (bridge <span class="mono">use-ip-firewall=${v.bridge_firewall ? "yes" : "no"}</span>).</div>`;
  },
  devicesHtml(devs) {
    if (!devs.length) return '<div class="empty"><b>No device-to-device traffic seen</b>Devices appear here when MCC sees them talk to each other.</div>';
    const max = Math.max(1, ...devs.map((d) => Math.max(d.sent, d.received)));
    return `<table class="t"><thead><tr><th>Device</th><th>Role</th><th>Serves</th><th>Uses</th><th class="r">Partners</th><th class="r">Received</th><th class="r">Sent</th><th></th></tr></thead><tbody>
      ${devs.map((d) => { const [cls, label] = LAN_ROLE[d.role] || ["", d.role];
        return `<tr class="click ${d.pinned ? "pinned" : ""}" data-ip="${esc(d.ip)}"><td><div class="who-row">${d.kind ? Ident.icon(d.kind) : typeDot(d.cat)}<span style="width:8px"></span>${whoCell(d.name || d.guess, d.ip + (d.name && d.guess ? " · " + d.guess : ""))}${Pins.button(d.ip)}</div>${d.threat ? ` <span class="sev sv-${esc(d.threat)}"></span>` : ""}</td>
          <td><span class="pill ${cls}">${esc(label)}</span></td><td class="muted">${esc(d.serves.join(", ") || "—")}</td><td class="muted">${esc(d.uses.join(", ") || "—")}</td>
          <td class="r num">${d.partners}</td><td class="r num in">${fmt.bps(d.received)}</td><td class="r num out">${fmt.bps(d.sent)}</td><td style="width:90px">${rateBars(d.received, d.sent, max)}</td></tr>`; }).join("")}
      </tbody></table>`;
  },
  pairsHtml(rows, v) {
    if (!rows.length) return `<div class="empty">${v.bridge_firewall === false ? "Only traffic routed between your networks is visible until the bridge sends same-network traffic through the firewall (Setup)." : "No conversations between devices right now."}</div>`;
    const max = Math.max(...rows.map((p) => Math.max(p.down, p.up)), 1);
    return `<table class="t"><thead><tr><th>Client</th><th>Server</th><th>Service</th><th>Type</th><th>Path</th><th class="r">↓ to client</th><th class="r">↑ to server</th><th></th></tr></thead><tbody>
      ${rows.map((p) => `<tr class="click" data-ip="${esc(p.client)}"><td>${whoCell(nameOf(p.client), p.client)}</td><td>${whoCell(nameOf(p.server), p.server)}</td>
        <td style="white-space:nowrap">${esc(p.service)}</td><td><span class="tchip" title="${esc(p.cat_why || "")}">${typeDot(p.cat)}${esc(Types.label(p.cat))}</span></td>
        <td>${p.routed ? `<span class="pill" title="routed by the router between two of your networks">routed</span> <span class="mono faint" style="font-size:11.5px">${esc(p.segments.join(" → "))}</span>` : '<span class="faint">same network</span>'}</td>
        <td class="r num in">${fmt.bps(p.down)}</td><td class="r num out">${fmt.bps(p.up)}</td><td style="width:90px">${rateBars(p.down, p.up, max)}</td></tr>`).join("")}
      </tbody></table>`;
  },
  portsHtml(ports, switches) {
    if (!ports.length && !switches.some((x) => x.ports.length)) return '<div class="empty">No LAN ports found on the router yet.</div>';
    const devs = (p) => p.devices.slice(0, 4).map((d) => `<span class="lan-dev" data-ip="${esc(d.ip)}" title="${esc([d.ip, d.mac, d.label].filter(Boolean).join(" · "))}">${d.kind ? Ident.icon(d.kind) : ""}${esc(d.name || d.label || d.ip)}</span>`).join("") +
      (p.device_count > 4 ? `<span class="faint">+${p.device_count - 4}</span>` : "");
    const seen = (p) => p.seen_pct == null ? '<span class="faint">quiet</span>'
      : `<div class="share" title="${fmt.bps(p.seen_bps)} of ${fmt.bps(p.rx_bps + p.tx_bps)} is Internet traffic or a conversation MCC saw"><i style="width:${p.seen_pct}%"></i></div><span class="num ${p.seen_pct < 60 ? "" : "faint"}" style="font-size:12px">${p.seen_pct}%</span>`;
    return `<table class="t"><thead><tr><th>Router port</th><th>Devices behind it</th><th>Forwarding</th><th class="r">↓ to devices</th><th class="r">↑ from devices</th><th>Seen as conversations</th></tr></thead><tbody>
      ${ports.map((p) => `<tr><td><b>${esc(p.name)}</b>${p.comment ? `<div class="faint" style="font-size:11.5px">${esc(p.comment)}</div>` : ""}</td>
        <td><div class="lan-devs">${devs(p) || '<span class="faint">—</span>'}</div></td>
        <td>${p.hw == null ? '<span class="faint">—</span>' : p.hw ? '<span class="pill" title="the switch chip forwards between these ports itself: only counted, never seen">switch chip</span>' : '<span class="pill green" title="through the router\'s CPU and firewall">through CPU</span>'}</td>
        <td class="r num in">${fmt.bps(p.tx_bps)}</td><td class="r num out">${fmt.bps(p.rx_bps)}</td><td style="white-space:nowrap">${seen(p)}</td></tr>`).join("")}
      </tbody></table>
      ${switches.filter((x) => x.ports.length).map((x) => `<div class="note" style="padding:12px 14px 4px"><b>${esc(x.label)}</b>: the router never sees who talks to whom inside a switch, only these rates.</div>
      <table class="t"><thead><tr><th>Switch port</th><th class="r">↓ rx</th><th class="r">↑ tx</th></tr></thead><tbody>
        ${x.ports.map((p) => `<tr><td><b>${esc(p.name)}</b></td><td class="r num in">${p.rx_bps == null ? "—" : fmt.bps(p.rx_bps)}</td><td class="r num out">${p.tx_bps == null ? "—" : fmt.bps(p.tx_bps)}</td></tr>`).join("")}
      </tbody></table>`).join("")}`;
  },
};

const VPN_STATUS = { up: ["green", "up"], stale: ["amber", "no handshake"], down: ["red", "down"], disabled: ["", "disabled"], missing: ["", "not found"] };
VIEWS.vpn = {
  render(m) {
    this.q = "";
    m.innerHTML = `${connectBanner()}<div id="vpn-none"></div>
      <div class="kpis" id="vpn-kpis"></div>
      <div class="grid">
        <section class="panel s8" data-pid="vpn:map"><header><h2>Through the tunnel</h2><span class="grow"></span><span class="hint" id="vpn-src"></span>
          <div class="seg color-by" title="Colour the traffic by type or by direction"><button data-by="type">Type</button><button data-by="direction">Direction</button></div></header>
          <div class="map-wrap" id="vpn-map"><div class="map-legend type-legend"></div></div></section>
        <section class="panel s4" data-pid="vpn:tunnels"><header><h2>Tunnels</h2></header><div class="body scroll" style="max-height:470px" id="vpn-tunnels"></div></section>
        <section class="panel s8" data-pid="vpn:chart"><header><h2>VPN throughput</h2><span class="grow"></span><span class="legend"><span><i style="background:var(--in)"></i>into the LAN</span><span><i style="background:var(--out)"></i>out through the tunnel</span></span></header>
          <div class="body"><div class="chart"><canvas id="vpn-chart"></canvas></div></div></section>
        <section class="panel s4" data-pid="vpn:alerts"><header><h2>VPN alerts</h2><span class="grow"></span><a class="hint" href="#/threats">all threats →</a></header><div class="feed" id="vpn-alerts" style="height:300px"></div></section>
        <section class="panel s12" data-pid="vpn:hosts"><header><h2>Devices on the VPN</h2><span class="grow"></span><span class="hint">tick <b>Must use VPN</b> to be alerted the moment one goes out directly</span></header>
          <div class="body flush scroll" style="max-height:420px" id="vpn-hosts"></div></section>
        <section class="panel s6" data-pid="vpn:pairs"><header><h2>Conversations through the VPN</h2><span class="grow"></span><input type="text" id="vpn-q" placeholder="Filter by host, IP or service" style="max-width:240px"></header>
          <div class="body flush scroll" style="max-height:440px" id="vpn-pairs"></div></section>
        <section class="panel s6" data-pid="vpn:outside"><header><h2>Outside the tunnel</h2><span class="grow"></span><span class="hint">direct traffic from VPN devices</span></header>
          <div class="body flush scroll" style="max-height:440px" id="vpn-outside"></div></section>
        <section class="panel s12" data-pid="vpn:torrents"><header><h2>Torrent downloads</h2><span class="grow"></span>
          <span class="pill" id="qbt-chip">—</span>
          <label class="check" style="margin:0 10px 0 14px"><input type="checkbox" id="qbt-all"> seeding &amp; completed too</label>
          <div class="btnrow"><button class="btn sm ghost" type="button" id="qbt-pause-all" title="Pause every torrent shown below">${ICON.pause} Pause shown</button>
          <button class="btn sm ghost" type="button" id="qbt-resume-all" title="Resume every torrent shown below">${ICON.play} Resume shown</button>
          <a class="btn sm ghost" href="#/setup">qBittorrent connection…</a></div></header>
          <div class="body flush scroll" style="max-height:420px" id="vpn-torrents"></div></section>
        <section class="panel s12" data-pid="vpn:settings"><header><h2>VPN settings</h2></header><div class="body" id="vpn-settings"></div></section>
      </div>`;
    this.map = TrafficMap.create($("#vpn-map", m), { peers: 16, hosts: 12 });
    $("#vpn-q", m).oninput = (e) => { this.q = e.target.value.toLowerCase(); this.tick(); };
    $("#qbt-all", m).onchange = (e) => { this.qbtAll = e.target.checked; this.tick(); };
    $("#qbt-pause-all", m).onclick = () => this.bulkTorrents(true);
    $("#qbt-resume-all", m).onclick = () => this.bulkTorrents(false);
    this.drawSettings();
    this.tick();
  },
  tick() {
    const s = S.snap, v = s.vpn || { tunnels: [], required: [] }, tv = s.traffic.vpn || { hosts: [], peers: [], pairs: [], outside: [] };
    const tunnels = v.tunnels || [];
    const required = new Set(v.required || []);
    $("#vpn-none").innerHTML = tunnels.length ? "" : `<div class="callout" style="margin-bottom:14px"><b>No VPN tunnel found on the router.</b>
      MCC looks for WireGuard, OpenVPN, L2TP, SSTP, PPTP, GRE, IPIP, EoIP, VXLAN and ZeroTier interfaces. If yours is something else, name it in <b>VPN settings</b> below.</div>`;
    const worst = tunnels.find((t) => t.status === "down") || tunnels.find((t) => t.status === "stale") || tunnels[0];
    const users = tv.hosts.filter((h) => h.conns > 0);
    const wanIn = s.wan.rx_bps || 0, wanOut = s.wan.tx_bps || 0;
    const share = wanIn + wanOut ? Math.min(100, Math.round(((tv.in_bps + tv.out_bps) / (wanIn + wanOut)) * 100)) : 0;
    const alerts = sortedThreats((t) => t.rule === "vpn_leak" || t.rule === "vpn_down");
    const live = alerts.filter((t) => t.status === "open" || t.status === "acknowledged");
    const [dv, du] = fmt.bpsParts(tv.in_bps), [uv, uu] = fmt.bpsParts(tv.out_bps);
    const st = worst ? VPN_STATUS[worst.status] || ["", worst.status] : ["", "none"];
    $("#vpn-kpis").innerHTML = `
      <div class="panel kpi"><div class="k">Tunnel</div><div class="v" style="font-size:22px">${worst ? esc(worst.name) : "—"}</div>
        <div class="sub"><span class="pill ${st[0]}">${esc(st[1])}</span>${tunnels.length > 1 ? ` · ${tunnels.length} tunnels` : ""}</div></div>
      <div class="panel kpi"><div class="k in">↓ Through VPN</div><div class="v">${dv}<small>${du}</small></div><div class="sub">into the LAN</div></div>
      <div class="panel kpi"><div class="k out">↑ Through VPN</div><div class="v">${uv}<small>${uu}</small></div><div class="sub">out through the tunnel</div></div>
      <div class="panel kpi"><div class="k">Share of Internet</div><div class="v">${share}<small>%</small></div><div class="sub">of all WAN traffic</div></div>
      <div class="panel kpi"><div class="k">Devices</div><div class="v">${users.length}</div><div class="sub">${required.size} must use the VPN</div></div>
      <div class="panel kpi clickable" data-go="threats"><div class="k">VPN alerts</div><div class="v" style="color:${live.length ? "var(--crit)" : "var(--ok)"}">${live.length}</div>
        <div class="sub">leaks and tunnel drops</div></div>`;
    $$("[data-go]", $("#vpn-kpis")).forEach((k) => (k.onclick = () => go(k.dataset.go)));
    // the flow map, fed only what went through the tunnel: devices -> tunnel -> destinations
    this.map.update({ router: { identity: tunnels.map((t) => t.name).join(" + ") || "VPN" },
      traffic: { hosts: users, peers: tv.peers, in_bps: tv.in_bps, out_bps: tv.out_bps, conns: tv.pairs.reduce((a, p) => a + p.conns, 0),
        source: s.traffic.source } });
    $("#vpn-src").textContent = tv.known ? `${tv.conns} connections through the tunnel` : s.traffic.source === "conntrack"
      ? "path not known yet: waiting for the router's addresses" : "the tunnel path needs the live connection table";
    refreshTypeUI();
    Live.set($("#vpn-tunnels"), this.tunnelsHtml(tunnels));
    const [rx, tx] = sumSeries(tunnels.map((t) => t.name));
    Charts.line($("#vpn-chart"), [{ data: rx, color: cssVar("--in"), fill: true, label: "↓" }, { data: tx, color: cssVar("--out"), fill: true, label: "↑" }],
      { window: 1800, yfmt: fmt.bps, mirror: true });
    Live.set($("#vpn-alerts"), alerts.length ? alerts.slice(0, 20).map((t) => threatCard(t, false)).join("") :
      `<div class="empty" style="margin:auto"><b style="color:var(--ok)">No VPN alerts</b>Tunnel drops and leaks show up here.</div>`,
      (el) => bindThreatCards(el, (id) => go("threats", { id })));
    Live.set($("#vpn-hosts"), this.hostsHtml(tv.hosts, required), (el) => {
      bindRows(el);
      $$("[data-req]", el).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); this.toggleRequired(b.dataset.req); }));
    });
    const q = this.q;
    const rows = tv.pairs.filter((p) => !q || [p.local, p.remote, p.service, nameOf(p.local), nameOf(p.remote), Types.label(p.cat)]
      .some((x) => (x || "").toLowerCase().includes(q)));
    Live.set($("#vpn-pairs"), this.pairsHtml(rows, false, required, "No conversations through the tunnel right now."), bindRows);
    Live.set($("#vpn-outside"), this.pairsHtml(tv.outside, true, required,
      "Nothing from these devices is going around the tunnel."), bindRows);
    const qst = s.status.qbt || { state: "off", count: 0 };
    const chip = $("#qbt-chip");
    if (chip) {
      chip.className = "pill " + (qst.state === "ok" ? (qst.stale ? "amber" : "green") : qst.state === "error" ? "red" : "");
      chip.textContent = qst.state === "ok" ? `${qst.count} torrent${qst.count === 1 ? "" : "s"}`
        : qst.state === "error" ? "qBittorrent error" : "qBittorrent: not connected";
    }
    Live.set($("#vpn-torrents"), this.torrentsHtml(s.torrents || [], !!this.qbtAll), (el) => this.bindTorrentRows(el));
  },
  torrentsHtml(all, showAll) {
    const rows = showAll ? all : all.filter((t) => t.progress < 1);
    this._qbtShown = rows.map((t) => t.hash);
    if (!all.length) return '<div class="empty"><b>No torrents yet.</b>Connect qBittorrent in <a href="#/setup">Setup</a> to see active downloads here.</div>';
    if (!rows.length) return '<div class="empty">Nothing downloading right now.<br><span class="faint">Tick "seeding &amp; completed too" to see the rest.</span></div>';
    return `<table class="t"><thead><tr><th>Name</th><th>Status</th><th style="width:160px">Progress</th><th class="r">↓</th><th class="r">↑</th><th class="r">ETA</th><th class="r">Ratio</th><th></th></tr></thead><tbody>
      ${rows.map((t) => {
        const [cls, label] = qbtState(t.state), paused = qbtPaused(t.state), pct = Math.min(100, Math.round(t.progress * 100));
        return `<tr><td><div class="who"><b>${esc(t.name)}</b>${t.category ? `<span>${esc(t.category)}</span>` : ""}</div></td>
          <td><span class="pill ${cls}">${esc(label)}</span></td>
          <td><div class="share"><i style="width:${pct}%"></i></div><span class="faint num" style="font-size:11.5px">${pct}%</span></td>
          <td class="r num in">${t.dlspeed ? fmt.bytes(t.dlspeed) + "/s" : ""}</td>
          <td class="r num out">${t.upspeed ? fmt.bytes(t.upspeed) + "/s" : ""}</td>
          <td class="r num">${t.eta == null ? "∞" : fmt.dur(t.eta)}</td>
          <td class="r num">${t.ratio.toFixed(2)}</td>
          <td class="r"><button class="btn sm" data-qbt="${esc(t.hash)}" data-pause="${paused ? 0 : 1}" title="${paused ? "Resume" : "Pause"}">${paused ? ICON.play : ICON.pause}</button></td></tr>`;
      }).join("")}</tbody></table>`;
  },
  bindTorrentRows(el) {
    $$("[data-qbt]", el).forEach((b) => (b.onclick = async () => {
      const hash = b.dataset.qbt, pause = b.dataset.pause === "1";
      b.disabled = true;
      try { await api.post(pause ? "/api/torrents/pause" : "/api/torrents/resume", { hashes: [hash] }); }
      catch (err) { toast(pause ? "Not paused" : "Not resumed", err.message, { bad: true }); b.disabled = false; }
    }));
  },
  async bulkTorrents(pause) {
    const hashes = this._qbtShown || [];
    if (!hashes.length) return toast("Nothing to " + (pause ? "pause" : "resume"), "", {});
    try {
      await api.post(pause ? "/api/torrents/pause" : "/api/torrents/resume", { hashes });
      toast(pause ? "Paused" : "Resumed", `${hashes.length} torrent${hashes.length === 1 ? "" : "s"}`, { good: true });
    } catch (err) { toast(pause ? "Not paused" : "Not resumed", err.message, { bad: true }); }
  },
  tunnelsHtml(tunnels) {
    if (!tunnels.length) return '<div class="empty">No tunnel interfaces.</div>';
    return tunnels.map((t) => {
      const [cls, label] = VPN_STATUS[t.status] || ["", t.status];
      const g = t.endpoint_geo;
      const where = g ? [g.city, g.country].filter(Boolean).join(", ") : "";
      const hs = t.handshake_s;
      return `<div class="tunnel ${esc(t.status)}"><div class="row1"><b>${esc(t.name)}</b><span class="faint">${esc(t.kind)}</span><span class="grow"></span><span class="pill ${cls}">${esc(label)}</span></div>
        ${t.comment ? `<div class="muted" style="font-size:12.5px">${esc(t.comment)}</div>` : ""}
        <dl class="kv">
          ${t.endpoint ? `<dt>Server</dt><dd class="mono">${esc(t.endpoint)}${where ? `<div class="faint" style="font-family:var(--sans)">${esc(where)}</div>` : ""}</dd>` : ""}
          ${t.addresses.length ? `<dt>Tunnel address</dt><dd class="mono">${esc(t.addresses.join(", "))}</dd>` : ""}
          ${hs != null ? `<dt>Last handshake</dt><dd style="${t.status === "stale" ? "color:var(--high)" : ""}">${fmt.dur(hs)} ago</dd>` : ""}
          <dt>Now</dt><dd><span class="in">↓ ${fmt.bps(t.rx_bps)}</span> · <span class="out">↑ ${fmt.bps(t.tx_bps)}</span></dd>
        </dl></div>`;
    }).join("");
  },
  hostsHtml(hosts, required) {
    if (!hosts.length) return '<div class="empty"><b>No device is using the VPN right now</b>Devices appear here once their traffic goes through a tunnel.</div>';
    const max = Math.max(1, ...hosts.map((h) => Math.max(h.down, h.up, h.direct_down, h.direct_up)));
    return `<table class="t"><thead><tr><th>Device</th><th class="r">VPN ↓</th><th class="r">VPN ↑</th><th class="r">Direct ↓</th><th class="r">Direct ↑</th><th>Through the VPN</th><th>Status</th><th class="r">Must use VPN</th></tr></thead><tbody>
      ${hosts.map((h) => {
        const tot = h.up + h.down + h.direct_up + h.direct_down;
        const pct = tot ? Math.round(((h.up + h.down) / tot) * 100) : h.conns ? 100 : 0;
        const leak = h.required && h.direct_conns > 0;
        const status = leak ? '<span class="pill red">leaking</span>' : h.conns === 0 && h.direct_conns === 0 ? '<span class="pill">quiet</span>'
          : h.direct_conns > 0 ? '<span class="pill amber" title="some of its traffic goes around the tunnel">split tunnel</span>'
          : `<span class="pill green">${h.required ? "VPN only" : "all through VPN"}</span>`;
        return `<tr class="click ${h.pinned ? "pinned" : ""}" data-ip="${esc(h.ip)}"><td><div class="who-row">${typeDot(h.cat)}${whoCell(h.name, h.ip)}${Pins.button(h.ip)}</div></td>
          <td class="r num in">${fmt.bps(h.down)}</td><td class="r num out">${fmt.bps(h.up)}</td>
          <td class="r num ${leak ? "bad" : "in"}">${h.direct_conns ? fmt.bps(h.direct_down) : ""}</td><td class="r num ${leak ? "bad" : "out"}">${h.direct_conns ? fmt.bps(h.direct_up) : ""}</td>
          <td style="width:160px"><div class="share"><i style="width:${pct}%"></i></div><span class="faint num" style="font-size:11.5px">${pct}%</span></td>
          <td>${status}</td>
          <td class="r"><button class="btn sm ${h.required ? "on" : ""}" data-req="${esc(h.ip)}" aria-pressed="${!!h.required}" title="${h.required ? "Stop requiring the VPN" : "Alert whenever this device goes out without the VPN"}">${h.required ? ICON.check + " Required" : "Require"}</button></td></tr>`;
      }).join("")}</tbody></table>`;
  },
  pairsHtml(rows, outside, required, empty) {
    if (!rows.length) return `<div class="empty">${empty}</div>`;
    const max = Math.max(...rows.map((p) => Math.max(p.down, p.up)), 1);
    return `<table class="t"><thead><tr><th>LAN host</th><th>Remote</th><th>Type</th><th>Service</th>${outside ? "<th>Out</th>" : ""}<th class="r">↓</th><th class="r">↑</th><th></th></tr></thead><tbody>
      ${rows.map((p) => `<tr class="click ${outside && required.has(p.local) ? "leakrow" : ""}" data-ip="${esc(p.remote)}"><td>${whoCell(nameOf(p.local), p.local)}</td><td>${whoCell(nameOf(p.remote), p.remote)}</td>
        <td><span class="tchip" title="${esc(p.cat_why || "")}">${typeDot(p.cat)}${esc(Types.label(p.cat))}</span></td><td style="white-space:nowrap">${esc(p.service)}</td>
        ${outside ? `<td class="mono">${esc(p.via)}${required.has(p.local) ? ' <span class="pill red">leak</span>' : ""}</td>` : ""}
        <td class="r num in">${fmt.bps(p.down)}</td><td class="r num out">${fmt.bps(p.up)}</td><td style="width:90px">${rateBars(p.down, p.up, max)}</td></tr>`).join("")}
      </tbody></table>`;
  },
  async saveVpn(patch) {
    try {
      S.config = await api.post("/api/settings", patch);
      this.drawSettings();
      return true;
    } catch (err) { toast("Not saved", err.message, { bad: true, ms: 10000 }); return false; }
  },
  async toggleRequired(ip) {
    const cur = new Set((S.config.vpn || {}).required || []);
    const on = !cur.has(ip);
    if (on) cur.add(ip); else cur.delete(ip);
    if (await this.saveVpn({ vpn: { required: [...cur] } })) {
      if (S.snap.vpn) S.snap.vpn.required = [...cur];
      toast(on ? `${ip} must use the VPN` : `${ip} may use either path`, on ? "MCC alerts the moment it goes out without the VPN." : "", { good: true });
      this.tick();
    }
  },
  drawSettings() {
    const el = $("#vpn-settings");
    if (!el) return;
    const c = S.config.vpn || {}, d = S.config.detect || {};
    const found = ((S.snap && S.snap.vpn) || {}).tunnels || [];
    el.innerHTML = `<form class="form" id="f-vpn">
      <label for="v-if">Tunnel interfaces</label><input type="text" id="v-if" value="${esc((c.interfaces || []).join(", "))}" placeholder="auto${found.length && !(c.interfaces || []).length ? ": " + esc(found.map((t) => t.name).join(", ")) : ""}">
      <label for="v-req">Must use the VPN</label><textarea id="v-req" rows="3" placeholder="one IP per line: MCC raises a critical VPN leak alert when one of these goes out without the VPN">${esc((c.required || []).join("\n"))}</textarea>
      <label for="v-hs">No handshake for (s)</label><input type="number" id="v-hs" value="${esc(d.vpn_handshake_s || 300)}" style="max-width:140px">
      <span></span><div class="note">How MCC tells: a connection that leaves the router through a tunnel is translated to the tunnel's own address, and the router's connection table says so. Blank interfaces = every WireGuard, OpenVPN, L2TP, SSTP, PPTP, GRE, IPIP, EoIP, VXLAN or ZeroTier interface. Your kill-switch rule's <span class="mono">VPN-LEAK</span> log hits are alerts too (Setup › Settings › VPN leak log prefixes).</div>
      <span></span><div class="btnrow"><button class="btn primary" type="submit">Save VPN settings</button></div></form>`;
    $("#f-vpn", el).onsubmit = async (e) => {
      e.preventDefault();
      const lines = (id) => $(id).value.split(/[\n,]/).map((x) => x.trim()).filter(Boolean);
      const patch = { vpn: { interfaces: lines("#v-if"), required: lines("#v-req") } };
      const hs = +$("#v-hs").value;
      if (hs > 0) patch.detect = { vpn_handshake_s: hs };
      if (await this.saveVpn(patch)) toast("VPN settings saved", "", { good: true });
    };
  },
  onThreat() { if (S.snap) this.tick(); },
  onTypes() { if (S.snap && $("#vpn-map")) this.tick(); },
  leave() { if (this.map) this.map.destroy(); },
};
/* ================= Plex ================= */
VIEWS.plex = {
  render(m) {
    m.innerHTML = `${connectBanner()}
      <div class="kpis" id="plex-kpis"></div>
      <div class="grid">
        <section class="panel s12" data-pid="plex:sessions"><header><h2>Active streams</h2><span class="grow"></span>
          <a class="btn sm ghost" href="#/setup">Plex connection…</a></header>
          <div class="body flush scroll" style="max-height:420px" id="plex-sessions"></div></section>
        <section class="panel s8" data-pid="plex:conns"><header><h2>Connections to Plex</h2><span class="grow"></span><span class="hint">who is reaching port 32400 right now</span></header>
          <div class="body flush scroll" style="max-height:420px" id="plex-conns"></div></section>
        <section class="panel s4" data-pid="plex:net"><header><h2>Router checks</h2><span class="grow"></span><span class="hint">port forward, DDNS, Back to Home</span></header><div class="body" id="plex-net"></div></section>
        <section class="panel s12" data-pid="plex:events"><header><h2>What changed</h2><span class="grow"></span><span class="hint">kept across restarts -- the router's own log overwrites itself within minutes</span></header>
          <div class="body flush scroll" style="max-height:260px" id="plex-events"></div></section>
      </div>`;
    this.tick();
  },
  tick() {
    const s = S.snap, plex = s.plex || { sessions: [], connections: [], net: {} };
    const pst = s.status.plex || { state: "off" };
    const net = plex.net || {};
    const sessions = plex.sessions || [];
    const conns = plex.connections || [];
    const playing = sessions.filter((x) => x.state === "playing").length;
    const transcoding = sessions.filter((x) => x.transcoding).length;
    const remote = conns.filter((c) => !c.lan);
    const [dv, du] = fmt.bpsParts(conns.reduce((a, c) => a + c.down, 0));
    const [uv, uu] = fmt.bpsParts(conns.reduce((a, c) => a + c.up, 0));
    const srvCls = !pst.host ? "" : pst.state === "ok" ? (pst.stale ? "amber" : "green") : pst.state === "error" ? "red" : "";
    const srvLabel = !pst.host ? "not connected" : pst.state === "ok" ? (pst.stale ? "stale" : "reachable")
      : pst.state === "error" ? "unreachable" : "connecting";
    const issues = [];
    if (net.nat && net.nat !== "ok") issues.push("NAT rule " + net.nat);
    if (net.ddns_mismatch) issues.push("DDNS mismatch");
    if (net.bth_enabled && net.bth_status && net.bth_status !== "running") issues.push("Back to Home " + net.bth_status);
    $("#plex-kpis").innerHTML = `
      <div class="panel kpi"><div class="k">Server</div><div class="v" style="font-size:22px">${pst.host ? esc(pst.host) : "—"}</div>
        <div class="sub"><span class="pill ${srvCls}">${esc(srvLabel)}</span></div></div>
      <div class="panel kpi"><div class="k">Streams</div><div class="v">${sessions.length}</div><div class="sub">${playing} playing${transcoding ? ` · ${transcoding} transcoding` : ""}</div></div>
      <div class="panel kpi"><div class="k in">↓ Through Plex</div><div class="v">${dv}<small>${du}</small></div><div class="sub">into clients</div></div>
      <div class="panel kpi"><div class="k out">↑ Through Plex</div><div class="v">${uv}<small>${uu}</small></div><div class="sub">from clients</div></div>
      <div class="panel kpi"><div class="k">Connections</div><div class="v">${conns.length}</div><div class="sub">${remote.length} from outside your LAN</div></div>
      <div class="panel kpi clickable" data-go="setup"><div class="k">Router checks</div><div class="v" style="color:${issues.length ? "var(--crit)" : "var(--ok)"}">${issues.length || "OK"}</div>
        <div class="sub">${issues.length ? esc(issues.join(", ")) : "port forward, DDNS and Back to Home all look fine"}</div></div>`;
    $$("[data-go]", $("#plex-kpis")).forEach((k) => (k.onclick = () => go(k.dataset.go)));
    Live.set($("#plex-sessions"), this.sessionsHtml(sessions, pst));
    Live.set($("#plex-conns"), this.connsHtml(conns), bindRows);
    Live.set($("#plex-net"), this.netHtml(net, pst));
    Live.set($("#plex-events"), this.eventsHtml(plex.events || []));
  },
  sessionsHtml(sessions, pst) {
    if (!sessions.length) {
      return `<div class="empty"><b>No active streams.</b>${!pst.host ? ' Connect Plex in <a href="#/setup">Setup</a> to see them here.'
        : pst.state === "ok" && !pst.has_token ? ' Streams need a token -- add one in <a href="#/setup">Setup</a> (it isn\'t kept across restarts).'
        : pst.state === "ok" ? "Nothing is playing right now." : "Plex isn't answering right now — check Setup."}</div>`;
    }
    return `<table class="t"><thead><tr><th>Title</th><th>User</th><th>Player</th><th>Where</th><th>State</th><th style="width:160px">Progress</th><th class="r">Bitrate</th><th></th></tr></thead><tbody>
      ${sessions.map((x) => {
        const pct = Math.round((x.pct || 0) * 100);
        const where = x.local ? '<span class="pill">LAN</span>' : '<span class="pill amber">remote</span>';
        const decision = x.transcoding
          ? `<span class="pill amber" title="${esc(x.video_decision)}${x.audio_decision ? " / " + esc(x.audio_decision) : ""}">transcode</span>`
          : '<span class="pill green">direct play</span>';
        return `<tr><td><div class="who"><b>${esc(x.show ? x.show + " — " + x.title : x.title)}</b><span>${esc(x.type)}</span></div></td>
          <td>${esc(x.user)}</td>
          <td><div class="who"><b>${esc(x.player)}</b>${x.device ? `<span>${esc(x.device)}</span>` : ""}</div></td>
          <td>${where}${x.address ? ` <span class="faint mono" style="font-size:11px">${esc(x.address)}</span>` : ""}</td>
          <td><span class="pill ${x.state === "playing" ? "green" : x.state === "paused" ? "amber" : ""}">${esc(x.state || "unknown")}</span></td>
          <td><div class="share"><i style="width:${pct}%"></i></div><span class="faint num" style="font-size:11.5px">${pct}%</span></td>
          <td class="r num">${x.bitrate ? (x.bitrate / 1000).toFixed(1) + " Mbps" : ""}</td>
          <td class="r">${decision}</td></tr>`;
      }).join("")}</tbody></table>`;
  },
  connsHtml(conns) {
    if (!conns.length) return '<div class="empty">No connections to the Plex port right now.</div>';
    const max = Math.max(...conns.map((c) => Math.max(c.down, c.up)), 1);
    return `<table class="t"><thead><tr><th>Remote</th><th>Where</th><th class="r">↓</th><th class="r">↑</th><th class="r">Conns</th><th></th></tr></thead><tbody>
      ${conns.map((c) => `<tr class="click" data-ip="${esc(c.remote)}"><td>${whoCell(c.name, c.remote + (c.geo ? " · " + [c.geo.city, c.geo.cc].filter(Boolean).join(", ") : ""))}</td>
        <td>${c.lan ? '<span class="pill">LAN</span>' : '<span class="pill amber">Internet</span>'}${c.via ? vpnChip(c.via) : ""}</td>
        <td class="r num in">${fmt.bps(c.down)}</td><td class="r num out">${fmt.bps(c.up)}</td><td class="r num">${c.conns}</td>
        <td style="width:90px">${rateBars(c.down, c.up, max)}</td></tr>`).join("")}</tbody></table>`;
  },
  netHtml(net, pst) {
    if (net.checked_at === undefined) return '<div class="empty">Waiting for the router…</div>';
    const row = (label, ok, text) => `<dt>${esc(label)}</dt><dd><span class="pill ${ok === null ? "" : ok ? "green" : "red"}">${esc(text)}</span></dd>`;
    const natText = { ok: "forwarding to " + ((net.nat_rule || {}).to_addresses || "?"), missing: "no rule found",
      disabled: "rule disabled", "wrong-target": "points at the wrong address" }[net.nat] || net.nat || "unknown";
    const srvCls = !pst.host ? "" : pst.state === "ok" ? (pst.stale ? "amber" : "green") : pst.state === "error" ? "red" : "";
    const srvText = !pst.host ? "not connected" : pst.state === "ok" ? (pst.stale ? "stale" : "reachable")
      : pst.state === "error" ? (pst.error || "unreachable") : "connecting";
    return `<dl class="kv">
      <dt>Plex server</dt><dd><span class="pill ${srvCls}">${esc(srvText)}</span></dd>
      ${net.nat !== undefined ? row("Port forward (32400)", net.nat === "ok", natText) : ""}
      ${net.ddns_status !== undefined ? row("DDNS (IP Cloud)", !net.ddns_mismatch && net.ddns_status === "updated",
        net.ddns_mismatch ? `mismatch: router has ${net.dhcp_address || "?"}, cloud has ${net.public_address || "?"}` : (net.ddns_status || "unknown")) : ""}
      ${net.bth_enabled ? row("Back to Home VPN", net.bth_status === "running", net.bth_status || "unknown") : ""}
    </dl>${net.cloud_error ? `<div class="callout bad" style="margin-top:10px">${esc(net.cloud_error)}</div>` : ""}
    <div class="note" style="margin-top:10px">These come straight from the router (IP Cloud, the dst-nat rule, DHCP on the WAN) — they work even when Plex itself can't be reached, which is what matters most when triaging a "can't connect remotely" report.</div>`;
  },
  eventsHtml(events) {
    if (!events.length) return '<div class="empty">Nothing has changed yet. Connectivity events (the server, the port forward, DDNS, Back to Home) are recorded here as they happen, and kept across restarts.</div>';
    return `<table class="t"><thead><tr><th style="width:170px">When</th><th>What changed</th></tr></thead><tbody>
      ${events.map((e) => `<tr><td class="faint">${esc(new Date(e.ts * 1000).toLocaleString())}</td><td>${esc(e.text)}</td></tr>`).join("")}
      </tbody></table>`;
  },
  onThreat() {},
};
function nameOf(ip) {
  const tr = S.snap.traffic;
  const h = tr.hosts.find((x) => x.ip === ip) || tr.peers.find((x) => x.ip === ip) ||
    (tr.vpn || { hosts: [], peers: [] }).hosts.find((x) => x.ip === ip) || (tr.vpn || { peers: [] }).peers.find((x) => x.ip === ip) ||
    ((S.snap.lan || {}).devices || []).find((x) => x.ip === ip);
  return h ? h.name : "";
}

/* ================= Threats ================= */
VIEWS.threats = {
  render(m, params) {
    this.filter = this.filter || "active";
    this.q = "";
    this.focus = params.id || "";
    if (this.bundle === undefined) this.bundle = localStorage.getItem("mcc.threats.bundle") === "1";
    this.collapsed = this.collapsed || new Set(["low", "info"]);
    m.innerHTML = `<div class="toolbar"><div class="seg" id="tf">${[["active", "Active"], ["mitigated", "Mitigated"], ["quiet", "Quiet / resolved"], ["ignored", "Ignored"], ["all", "All"], ["rules", "Ignore list"]]
      .map(([k, l]) => `<button data-f="${k}" class="${this.filter === k ? "on" : ""}">${l}${k === "rules" ? ' <b class="badge info" id="nb-ign"></b>' : ""}</button>`).join("")}</div>
      <input type="text" id="tq" placeholder="Search threats, IPs…">
      <label class="check" style="font-size:12.5px;white-space:nowrap"><input type="checkbox" id="tbundle" ${this.bundle ? "checked" : ""}>Group by level</label>
      <span class="grow"></span>
      <span class="note">MCC suggests responses; nothing changes on the router until you confirm one.</span></div>
      <div class="panel"><div class="feed" id="tlist"></div></div>`;
    $("#tf", m).onclick = (e) => { const b = e.target.closest("[data-f]"); if (!b) return; this.filter = b.dataset.f; $$("#tf button").forEach((x) => x.classList.toggle("on", x === b)); this.draw(); };
    $("#tq", m).oninput = (e) => { this.q = e.target.value.toLowerCase(); this.draw(); };
    $("#tbundle", m).onchange = (e) => { this.bundle = e.target.checked; localStorage.setItem("mcc.threats.bundle", this.bundle ? "1" : "0"); this.draw(); };
    this.draw();
    if (this.focus) {
      const t = S.threats.get(this.focus);
      if (t && !this.match(t)) { this.filter = "all"; $$("#tf button").forEach((x) => x.classList.toggle("on", x.dataset.f === "all")); this.draw(); }
      if (t && this.bundle) { this.collapsed.delete(SEV_ORDER[t.severity] !== undefined ? t.severity : "info"); this.draw(); }
      const el = $("#th-" + this.focus);
      if (el) { el.scrollIntoView({ block: "center" }); el.classList.add("fresh"); }
    }
  },
  match(t) {
    const f = this.filter;
    if (f === "active" && !(t.status === "open" || t.status === "acknowledged")) return false;
    if (f === "mitigated" && t.status !== "mitigated") return false;
    if (f === "quiet" && !(t.status === "quiet" || t.status === "resolved")) return false;
    if (f === "ignored" && t.status !== "ignored") return false;
    if (this.q && ![t.title, t.summary, t.subject, t.target, t.rule_name].some((v) => (v || "").toLowerCase().includes(this.q))) return false;
    return true;
  },
  draw() {
    const el = $("#tlist");
    if (!el) return;
    $("#nb-ign").textContent = S.ignore.length || "";
    if (this.filter === "rules") return this.drawRules(el);
    const list = sortedThreats((t) => this.match(t));
    const top = el.scrollTop;
    const nIgn = [...S.threats.values()].filter((t) => t.status === "ignored").length;
    el.innerHTML = list.length ? (this.bundle ? this.drawGroups(list) : list.map((t) => threatCard(t, true)).join("")) :
      `<div class="empty"><b>${this.filter === "active" ? "Nothing active" : "Nothing here"}</b>${this.filter === "active" ? "No open threats right now." + (nIgn ? ` ${nIgn} ignored as false positives.` : "") : ""}</div>`;
    el.scrollTop = top;
    bindThreatCards(el);
    if (this.bundle && list.length) this.bindGroups(el);
  },
  drawGroups(list) {
    const order = ["critical", "high", "medium", "low", "info"];
    const groups = new Map();
    for (const t of list) {
      const sev = SEV_ORDER[t.severity] !== undefined ? t.severity : "info";
      if (!groups.has(sev)) groups.set(sev, []);
      groups.get(sev).push(t);
    }
    return order.filter((sev) => groups.has(sev)).map((sev) => {
      const items = groups.get(sev);
      const collapsed = this.collapsed.has(sev);
      // bulk actions only ever apply to low (and info) severity — never to anything the server
      // would consider escalated, since raise_threat() can bump a threat's severity at any time.
      const eligible = items.filter((t) => t.status !== "ignored" && SEV_ORDER[t.severity] <= SEV_ORDER.low);
      const ackable = eligible.filter((t) => t.status === "open");
      const resolvable = eligible.filter((t) => t.status === "open" || t.status === "acknowledged" || t.status === "quiet");
      const bulk = eligible.length ? `${ackable.length ? `<button class="btn sm" data-bulk="acknowledged" data-sev="${sev}">${ICON.check} Acknowledge ${ackable.length}</button>` : ""}
        ${resolvable.length ? `<button class="btn sm ghost" data-bulk="resolved" data-sev="${sev}">Resolve ${resolvable.length}</button>` : ""}
        <button class="btn sm ghost" data-bulk="ignore" data-sev="${sev}">${ICON.x} Ignore ${eligible.length}…</button>` : "";
      return `<div class="tgroup">
        <div class="tgroup-head" data-togrp="${sev}"><span class="sev sv-${sev}">${sev}</span><b>${items.length}</b><span class="faint" style="font-size:12px">threat${items.length === 1 ? "" : "s"}</span>
          <span class="grow"></span>${bulk}<span class="chev faint">${collapsed ? "▸" : "▾"}</span></div>
        ${collapsed ? "" : `<div class="tgroup-body">${items.map((t) => threatCard(t, true)).join("")}</div>`}
      </div>`;
    }).join("");
  },
  bindGroups(el) {
    $$("[data-togrp]", el).forEach((h) => (h.onclick = (e) => {
      if (e.target.closest("[data-bulk]")) return;
      const sev = h.dataset.togrp;
      if (this.collapsed.has(sev)) this.collapsed.delete(sev); else this.collapsed.add(sev);
      this.draw();
    }));
    $$("[data-bulk]", el).forEach((b) => (b.onclick = (e) => {
      e.stopPropagation();
      const sev = b.dataset.sev, action = b.dataset.bulk;
      const base = [...S.threats.values()].filter((t) => this.match(t) &&
        (SEV_ORDER[t.severity] !== undefined ? t.severity : "info") === sev &&
        SEV_ORDER[t.severity] <= SEV_ORDER.low && t.status !== "ignored");
      const ids = base.filter((t) => action === "acknowledged" ? t.status === "open" :
        action === "resolved" ? (t.status === "open" || t.status === "acknowledged" || t.status === "quiet") : true)
        .map((t) => t.id);
      if (action === "ignore") bulkIgnoreGroup(ids, sev); else bulkSetStatus(ids, action);
    }));
  },
  drawRules(el) {
    const now = Date.now() / 1000;
    const ruleOpts = Object.entries(S.rules).map(([k, r]) => `<option value="${esc(k)}">${esc(r.name)}</option>`).join("");
    el.innerHTML = `<div class="body">
      <div class="note" style="margin-bottom:12px">Confirmed false positives. Events that match are counted here but never raise a threat. Removing a rule makes MCC alert again the next time it happens.</div>
      ${S.ignore.length ? `<table class="t"><thead><tr><th>ID</th><th>Ignoring</th><th>Why</th><th class="r">Silenced</th><th>Until</th><th></th></tr></thead><tbody>
        ${S.ignore.map((x) => `<tr><td class="mono">${esc(x.id)}</td>
          <td><b>${esc(ignoreScopeText(x))}</b>${x.title ? `<div class="muted" style="font-size:12px">from: ${esc(x.title)}${x.threat_id ? " (" + esc(x.threat_id) + ")" : ""}</div>` : ""}
            ${x.scope === "subject_any" ? '<div style="font-size:12px;color:var(--high)">covers every rule</div>' : ""}</td>
          <td class="muted">${esc(x.note || "—")}</td>
          <td class="r num">${x.hits}<div class="faint" style="font-size:12px">${x.last_hit ? "last " + fmt.ago(x.last_hit) : "none yet"}</div></td>
          <td class="num">${x.expires ? fmt.dur(x.expires - now) + " left" : "forever"}<div class="faint" style="font-size:12px">added ${fmt.ago(x.created_ts)}</div></td>
          <td class="r"><button class="btn sm" data-unignore="${esc(x.id)}">${ICON.undo} Remove</button></td></tr>`).join("")}</tbody></table>`
        : '<div class="empty"><b>No ignore rules</b>Use <b>Ignore…</b> on a threat you have confirmed is a false positive.</div>'}
      <h4 style="margin:22px 0 10px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">Add one by hand</h4>
      <form class="form" id="f-ign">
        <label for="ig-sub">Address or network</label><input type="text" id="ig-sub" placeholder="e.g. 192.168.88.10 or 203.0.113.0/24" required>
        <label for="ig-rule">Rule</label><select id="ig-rule"><option value="*">All rules (trust this address completely)</option>${ruleOpts}</select>
        <label for="ig-dur">For</label><select id="ig-dur">${Object.entries(IGNORE_FOR).map(([k, l]) => `<option value="${k}" ${k === "0" ? "selected" : ""}>${l}</option>`).join("")}</select>
        <label for="ig-note">Why</label><input type="text" id="ig-note" placeholder="e.g. vulnerability scanner we run on purpose">
        <span></span><div><button class="btn primary" type="submit">Add ignore rule</button></div>
      </form></div>`;
    $$("[data-unignore]", el).forEach((b) => (b.onclick = () => stopIgnoring(b.dataset.unignore)));
    $("#f-ign", el).onsubmit = async (e) => {
      e.preventDefault();
      const rule = $("#ig-rule").value;
      try {
        const x = await api.post("/api/ignore", { subject: $("#ig-sub").value.trim(), rule, scope: rule === "*" ? "subject_any" : "subject",
          duration: $("#ig-dur").value, note: $("#ig-note").value });
        toast(`Ignoring: ${ignoreScopeText(x)}`, "", { good: true });
      } catch (err) { toast("Not added", err.message, { bad: true, ms: 9000 }); }
    };
  },
  onThreat() { if (this.filter !== "rules") { clearTimeout(this.t); this.t = setTimeout(() => this.draw(), 250); } },
  onIgnore() {
    // don't wipe a half-typed form on the hit-counter refreshes
    const f = $("#f-ign");
    if (f && f.contains(document.activeElement)) return;
    this.draw();
  },
};

/* ================= Actions ================= */
VIEWS.actions = {
  render(m) {
    m.innerHTML = `<div class="grid">
      <section class="panel s12" id="pend-panel"><header><h2>Waiting for your confirmation</h2></header><div class="body" id="pending"></div></section>
      <section class="panel s12"><header><h2>In force on the router</h2><span class="grow"></span><button class="btn sm" id="refresh-entries">Refresh</button></header><div class="body flush" id="entries"></div></section>
      <section class="panel s12"><header><h2>History</h2><span class="grow"></span><span class="hint">every proposal, confirmation and undo is logged to data/actions.jsonl</span></header><div class="body flush scroll" style="max-height:560px" id="history"></div></section>
    </div>`;
    $("#refresh-entries", m).onclick = () => this.loadEntries();
    this.draw();
    this.loadEntries();
  },
  async loadEntries() {
    try { const r = await api.get("/api/entries"); S.entries = r.entries; } catch (e) { /* not connected */ }
    this.drawEntries();
  },
  drawEntries() {
    const el = $("#entries");
    if (!el) return;
    el.innerHTML = S.entries.length ? `<table class="t"><thead><tr><th>Address</th><th>List</th><th>Time left</th><th>Comment</th><th></th></tr></thead><tbody>
      ${S.entries.map((e) => `<tr><td class="mono"><span class="ipl" data-host="${esc(e.ip)}">${esc(e.ip)}</span></td><td><span class="pill ${e.list === "mcc-blocked" ? "red" : "amber"}">${esc(e.list)}</span></td>
        <td class="num">${e.timeout ? esc(e.timeout) : "permanent"}</td><td class="muted">${esc(e.comment)}</td>
        <td class="r"><button class="btn sm" data-rm="${esc(e.ip)}" data-list="${esc(e.list)}">${ICON.undo} ${e.list === "mcc-blocked" ? "Unblock" : "Release"}</button></td></tr>`).join("")}</tbody></table>`
      : `<div class="empty">${connected() ? "Nothing blocked or quarantined by MCC." : "Connect the router to see what's in force."}</div>`;
    $$("[data-rm]", el).forEach((b) => (b.onclick = () => respond("remove_entry", { ip: b.dataset.rm, list: b.dataset.list }, "from the console")));
    $$("[data-host]", el).forEach((b) => (b.onclick = () => openHost(b.dataset.host)));
  },
  draw() {
    const all = [...S.actions.values()].sort((a, b) => (b.created || "").localeCompare(a.created || ""));
    const pend = all.filter((a) => a.status === "pending");
    $("#pending").innerHTML = pend.length ? pend.map((a) => `<div class="plan-item"><div class="head"><span class="pill blue">${esc(a.id)}</span><h3>${esc(a.title)}</h3>
        <button class="btn sm" data-dis="${esc(a.id)}">Dismiss</button><button class="btn sm danger" data-rev="${esc(a.id)}">Review &amp; confirm…</button></div><p>${esc(a.summary)}</p></div>`).join("")
      : '<div class="note">Nothing pending. Responses you start from a threat, a host or the command palette wait here until you confirm or dismiss them.</div>';
    $$("[data-rev]").forEach((b) => (b.onclick = () => showProposal(S.actions.get(b.dataset.rev))));
    $$("[data-dis]").forEach((b) => (b.onclick = () => dismiss(b.dataset.dis)));
    const hist = all.filter((a) => a.status !== "pending");
    const pill = { done: "green", failed: "red", undone: "", dismissed: "", expired: "" };
    $("#history").innerHTML = hist.length ? `<table class="t"><thead><tr><th>ID</th><th>When</th><th>Action</th><th>Status</th><th></th></tr></thead><tbody>
      ${hist.map((a) => `<tr class="click" data-detail="${esc(a.id)}"><td class="mono">${esc(a.id)}</td><td class="num muted">${esc(fmt.ago(a.executed_at || a.created))}</td>
        <td><b>${esc(a.title)}</b><div class="muted" style="font-size:12px">${esc(a.reason || "")}</div></td><td><span class="pill ${pill[a.status] || ""}">${esc(a.status)}</span></td>
        <td class="r">${(a.status === "done" || a.status === "failed") && a.undo && a.undo.possible ? `<button class="btn sm" data-undo="${esc(a.id)}">${ICON.undo} Undo</button>` : ""}</td></tr>`).join("")}</tbody></table>`
      : '<div class="empty">No actions yet.</div>';
    $$("[data-undo]").forEach((b) => (b.onclick = (e) => { e.stopPropagation(); askUndo(S.actions.get(b.dataset.undo)); }));
    $$("[data-detail]").forEach((tr) => (tr.onclick = () => this.detail(S.actions.get(tr.dataset.detail))));
  },
  detail(a) {
    openModal(`<header><div class="grow"><div class="faint" style="font-size:12px">${esc(a.id)} · ${esc(a.status)}</div><h2>${esc(a.title)}</h2></div><button class="icon-btn" data-x>${ICON.x}</button></header>
      <div class="mbody"><div>${esc(a.summary)}</div>${a.error ? `<div class="callout bad">${esc(a.error)}</div>` : ""}
        <h4 style="margin:0;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">Planned changes</h4>${changesHtml(a.changes)}
        ${(a.steps || []).length ? `<h4 style="margin:0;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">What ran</h4>${stepsHtml(a.steps)}` : ""}
        ${(a.undo_steps || []).length ? `<h4 style="margin:0;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">Undo</h4>${stepsHtml(a.undo_steps)}` : ""}
        <div class="steps faint">${(a.history || []).map((h) => `<div>${esc(h.at)} ${esc(h.event)}</div>`).join("")}</div></div>
      <footer><span class="grow"></span><button class="btn primary" data-x>Close</button></footer>`,
    (mm) => $$("[data-x]", mm).forEach((b) => (b.onclick = closeModal)));
  },
  onAction() { this.draw(); clearTimeout(this.t); this.t = setTimeout(() => this.loadEntries(), 600); },
};

/* ================= Advisor: what to improve, with fixes you can review and undo (mcc/advisor.py) ================= */
VIEWS.advisor = {
  render(m, params) {
    this.cat = this.cat || "all";
    this.focus = (params || {}).focus || "";
    m.innerHTML = `<div class="grid">
      <section class="panel s12"><header><h2>Is my Internet healthy?</h2><span class="grow"></span>
        <button class="btn sm primary" id="diag-run">Run a check</button></header>
        <div class="body" id="diag"><div class="note">Pings from the router itself: your gateway, the Internet by address, and a name lookup. Takes a few seconds and changes nothing.</div></div></section>
      <section class="panel s12"><header><h2>Improvements</h2>
        <div class="seg" id="adv-cat">${[["all", "All"], ["security", "Security"], ["performance", "Traffic"]].map(([k, l]) => `<button data-c="${k}" class="${this.cat === k ? "on" : ""}">${l}</button>`).join("")}</div>
        <span class="grow"></span><span class="hint" id="adv-when"></span><button class="btn sm" id="adv-refresh">Re-check now</button></header>
        <div class="body" id="adv-list"></div></section>
      <section class="panel s12" id="adv-dis-panel" hidden><header><h2>Set aside</h2></header><div class="body flush" id="adv-dis"></div></section>
    </div>`;
    $("#adv-cat", m).onclick = (e) => { const b = e.target.closest("[data-c]"); if (!b) return; this.cat = b.dataset.c; $$("#adv-cat button").forEach((x) => x.classList.toggle("on", x === b)); this.draw(); };
    $("#adv-refresh", m).onclick = async (e) => { e.target.disabled = true; try { S.advisor = await api.post("/api/advisor/refresh", {}); } catch (err) { toast("Couldn't re-check", err.message, { bad: true }); } e.target.disabled = false; this.draw(); };
    $("#diag-run", m).onclick = (e) => this.diagnose(e.target);
    if (this.last) this.drawDiag();
    this.load();
  },
  async load() {
    try { S.advisor = await api.get("/api/advisor"); } catch (e) { S.advisor = S.advisor || null; }
    this.draw();
  },
  onAdvisor() { this.draw(); },
  onAction() { clearTimeout(this.t); this.t = setTimeout(() => this.load(), 800); },
  draw() {
    const el = $("#adv-list");
    if (!el) return;
    const a = S.advisor;
    if (!a) { el.innerHTML = '<div class="empty"><b>Reading the router…</b></div>'; return; }
    $("#adv-when").textContent = a.analyzed_at ? `checked ${fmt.ago(a.analyzed_at)}` : "";
    const rows = a.findings.filter((f) => this.cat === "all" || f.category === this.cat);
    const note = a.unreadable && a.unreadable.length ? `<div class="note">Couldn't read: ${esc(a.unreadable.join("; "))}. Checks that need it were skipped.</div>` : "";
    el.innerHTML = note + (rows.length ? rows.map((f) => this.card(f)).join("")
      : `<div class="empty"><b>${!a.connected ? "Connect the router in Setup" : a.analyzed_at ? "Nothing to improve here" : "Checking…"}</b>${a.connected && a.analyzed_at ? "Nothing in this list applies right now. MCC re-checks every few minutes." : ""}</div>`);
    $$("[data-fix]", el).forEach((b) => (b.onclick = () => this.fix(a.findings.find((f) => f.key === b.dataset.fix))));
    $$("[data-set]", el).forEach((b) => (b.onclick = () => this.setAside(b.dataset.set, +b.dataset.days)));
    $$("[data-host]", el).forEach((b) => (b.onclick = () => openHost(b.dataset.host)));
    if (this.focus) {
      const t = $("#adv-" + this.focus.replace(/\./g, "-"));
      if (t) { t.scrollIntoView({ block: "center" }); t.classList.add("fresh"); this.focus = ""; }
    }
    const dis = a.dismissed || [];
    $("#adv-dis-panel").hidden = !dis.length;
    $("#adv-dis").innerHTML = dis.length ? `<table class="t"><tbody>${dis.map((f) => `<tr><td><b>${esc(f.title)}</b><div class="muted" style="font-size:12px">${esc((f.dismissed || {}).note || "")}${f.dismissed && f.dismissed.until ? ` · back ${esc(new Date(f.dismissed.until * 1000).toLocaleDateString())}` : ""}</div></td>
      <td class="r"><button class="btn sm" data-back="${esc(f.key)}">Show again</button></td></tr>`).join("")}</tbody></table>` : "";
    $$("[data-back]").forEach((b) => (b.onclick = async () => { S.advisor = await api.post(`/api/advisor/${encodeURIComponent(b.dataset.back)}/restore`, {}); this.draw(); }));
  },
  card(f) {
    const sev = { high: "red", medium: "amber", low: "yellow", info: "blue" }[f.severity] || "";
    const fix = f.fix;
    return `<div class="plan-item" id="adv-${esc(f.key.replace(/\./g, "-"))}"><div class="head"><span class="pill ${sev}">${esc(f.severity)}</span>
        <span class="pill">${f.category === "security" ? "security" : "traffic"}</span><h3>${esc(f.title)}</h3>
        <button class="btn sm ghost" data-set="${esc(f.key)}" data-days="30" title="Hide this for 30 days">Snooze</button>
        <button class="btn sm ghost" data-set="${esc(f.key)}" data-days="0" title="Hide this until you show it again">Not for me</button>
        ${(f.hosts || []).map((ip) => `<button class="btn sm ghost" data-host="${esc(ip)}">${ICON.eye} ${esc(ip)}</button>`).join("")}
        ${fix ? `<button class="btn sm primary" data-fix="${esc(f.key)}">${esc(fix.label)}</button>` : ""}</div>
      <p>${esc(f.why)}</p>
      ${(f.evidence || []).length ? `<ul class="plain muted" style="margin:4px 0 6px 18px">${f.evidence.map((x) => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
      ${fix && f.needs && f.needs.length ? `<div class="faint" style="font-size:12px">Needs the RouterOS ${f.needs.map((n) => `<code>${esc(n)}</code>`).join(", ")} policy. You review the exact commands before anything runs, and Undo puts it back.</div>` : ""}
      ${(f.manual || []).length ? `<details${fix ? "" : " open"}><summary class="muted" style="cursor:pointer">${fix ? "Prefer to do it by hand?" : "What to do"}</summary><ol style="margin:6px 0 0 18px">${f.manual.map((x) => `<li>${esc(x)}</li>`).join("")}</ol></details>` : ""}
    </div>`;
  },
  async setAside(key, days) {
    try { S.advisor = await api.post(`/api/advisor/${encodeURIComponent(key)}/dismiss`, { days, note: days ? "snoozed from the console" : "not for me" }); this.draw(); }
    catch (e) { toast("Couldn't set that aside", e.message, { bad: true }); }
  },
  fix(f) {
    if (!f || !f.fix) return;
    const inputs = f.fix.inputs || [];
    if (!inputs.length) { respond("advice_fix", { fix_id: f.fix.id, inputs: {} }, "Advisor: " + f.key); return; }
    openModal(`<header><div class="grow"><div class="faint" style="font-size:12px;letter-spacing:.1em;text-transform:uppercase">Before MCC prepares this</div><h2>${esc(f.title)}</h2></div><button class="icon-btn" data-x aria-label="Close">${ICON.x}</button></header>
      <div class="mbody"><div>${esc(f.why)}</div>
        <form id="adv-form" class="stack" style="display:grid;gap:10px">${inputs.map((i) => `<label style="display:grid;gap:3px"><span>${esc(i.label)}${i.estimate ? ' <span class="pill yellow" title="MCC guessed this from recent traffic; enter your real speed if you know it">estimate</span>' : ""}</span>
          <input type="number" name="${esc(i.name)}" value="${esc(i.default)}" min="${esc(i.min)}" max="${esc(i.max)}" step="any" required>${i.hint ? `<span class="faint" style="font-size:12px">${esc(i.hint)}</span>` : ""}</label>`).join("")}</form>
        <div class="note">Nothing changes yet: next you'll see the exact commands and confirm them.</div></div>
      <footer><span class="grow"></span><button class="btn" data-x>Cancel</button><button class="btn primary" id="adv-go" autofocus>Prepare…</button></footer>`,
    (m) => {
      $$("[data-x]", m).forEach((b) => (b.onclick = closeModal));
      const go = () => {
        const form = $("#adv-form", m);
        if (!form.reportValidity()) return;
        const vals = {};
        new FormData(form).forEach((v, k) => (vals[k] = Number(v)));
        closeModal();
        respond("advice_fix", { fix_id: f.fix.id, inputs: vals }, "Advisor: " + f.key);
      };
      $("#adv-go", m).onclick = go;
      $("#adv-form", m).onsubmit = (e) => { e.preventDefault(); go(); };
    });
  },
  async diagnose(btn) {
    btn.disabled = true;
    btn.textContent = "Checking…";
    $("#diag").innerHTML = '<div class="note">Pinging from the router…</div>';
    try { this.last = await api.post("/api/advisor/diagnose", {}); this.drawDiag(); }
    catch (e) { $("#diag").innerHTML = `<div class="callout bad">${esc(e.message)}</div>`; }
    btn.disabled = false;
    btn.textContent = "Run again";
  },
  drawDiag() {
    const r = this.last, el = $("#diag");
    if (!r || !el) return;
    const cls = { ok: "good", warn: "warn", bad: "bad" }[r.verdict.level] || "";
    el.innerHTML = `<div class="callout ${cls}"><b>${esc(r.verdict.title)}</b><div>${esc(r.verdict.text)}</div></div>
      <table class="t"><tbody>${r.results.map((x) => `<tr><td>${esc(x.label)}</td><td><span class="pill ${x.ok ? "green" : "red"}">${x.ok ? "answers" : "no answer"}</span></td><td class="muted">${esc(x.detail)}</td></tr>`).join("")}</tbody></table>
      <div class="faint" style="font-size:12px">${esc(fmt.ago(r.at))}</div>`;
  },
};

/* ================= Devices ================= */
VIEWS.devices = {
  render(m) {
    this.q = "";
    m.innerHTML = `${connectBanner()}<div class="toolbar"><input type="text" id="dq" placeholder="Filter by name, IP, MAC, vendor, kind (phone, camera…)"><span class="grow"></span>
      <span class="note">From DHCP leases, ARP and the bridge host table. <b>Identified as</b> is MCC's best guess (hover for why). New MACs raise a "New device" threat.</span></div>
      <div class="panel"><div class="body flush scroll" id="devs"><div class="empty">Loading…</div></div></div>`;
    $("#dq", m).oninput = (e) => { this.q = e.target.value.toLowerCase(); this.draw(); };
    this.load();
    this.timer = setInterval(() => this.load(), 5000);
  },
  async load() {
    try { this.devs = (await api.get("/api/devices")).devices; } catch (e) { this.devs = []; }
    this.draw();
  },
  draw() {
    const el = $("#devs");
    if (!el || !this.devs) return;
    const q = this.q;
    const idText = (d) => { const i = d.identity || {}; return [i.label, i.kind_label, i.brand, i.os, i.model, i.vendor, (d.vendor || {}).vendor]; };
    const list = this.devs.filter((d) => !q || [d.name, d.hostname, d.ip, d.mac, d.port, d.iface, ...idText(d)].some((v) => (v || "").toLowerCase().includes(q)));
    el.innerHTML = list.length ? `<table class="t"><thead><tr><th></th><th>Device</th><th>Identified as</th><th>MAC</th><th>Port</th><th>Lease</th><th class="r">↓</th><th class="r">↑</th><th></th></tr></thead><tbody>
      ${list.map((d) => `<tr class="click ${d.pinned ? "pinned" : ""}" data-ip="${esc(d.ip)}"><td style="width:28px">${!d.known ? '<span class="pill yellow">new</span>' : d.threat ? `<span class="sev sv-${esc(d.threat)}"></span>` : ""}</td>
        <td><div class="who-row">${whoCell(d.name || d.hostname || (d.identity && d.identity.confidence !== "none" ? d.identity.label : ""), d.ip)}${d.ip ? Pins.button(d.ip) : ""}</div></td>
        <td>${Ident.cell(d.identity)}</td><td class="mono muted">${esc(d.mac)}</td><td>${esc(d.port || d.iface || "—")}</td>
        <td class="muted">${d.dhcp ? esc(d.status || "") + (d.static ? " · static" : "") : "ARP only"}</td>
        <td class="r num in">${d.down ? fmt.bps(d.down) : ""}</td><td class="r num out">${d.up ? fmt.bps(d.up) : ""}</td>
        <td class="r" style="white-space:nowrap">${!d.known ? `<button class="btn sm" data-known="${esc(d.mac)}">Mark known</button> ` : ""}${d.quarantined
          ? `<button class="btn sm" data-rel="${esc(d.ip)}">Release</button>` : d.ip ? `<button class="btn sm" data-q="${esc(d.ip)}">${ICON.quarantine} Quarantine</button>` : ""}</td></tr>`).join("")}
      </tbody></table>` : `<div class="empty">${connected() ? "No devices match." : "Connect a router to list devices."}</div>`;
    bindRows(el);
    $$("[data-known]", el).forEach((b) => (b.onclick = async (e) => { e.stopPropagation(); try { await api.post("/api/devices/known", { mac: b.dataset.known }); this.load(); } catch (err) { toast("Couldn't update", err.message, { bad: true }); } }));
    $$("[data-q]", el).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); respond("quarantine_host", { ip: b.dataset.q }, "from Devices"); }));
    $$("[data-rel]", el).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); respond("remove_entry", { ip: b.dataset.rel, list: "mcc-quarantine" }, "from Devices"); }));
  },
  onPins() { this.load(); },
  leave() { clearInterval(this.timer); },
};

/* ================= Interfaces ================= */
VIEWS.interfaces = {
  render(m, params) {
    this.sel = params.port ? "sw:" + params.port : this.sel || "";
    m.innerHTML = `${connectBanner()}<div class="grid">
      <section class="panel s12"><header><h2 id="ch-title">Select an interface</h2><span class="grow"></span><span class="legend"><span><i style="background:var(--in)"></i>in</span><span><i style="background:var(--out)"></i>out</span></span></header>
        <div class="body"><div class="chart"><canvas id="if-chart"></canvas></div></div></section>
      <section class="panel s7"><header><h2>Router interfaces</h2></header><div class="body flush scroll" id="ifs"></div></section>
      <section class="panel s5"><header><h2>Switch ports</h2><span class="grow"></span><span class="hint">read-only</span></header><div class="body" id="ports"></div>
        <div class="body note" style="padding-top:0">MCC watches the switch but doesn't change it. To act on a switch port, disable the router port facing it, or quarantine the hosts behind it.</div></section>
    </div>`;
    this.tick();
  },
  tick() {
    const s = S.snap;
    const el = $("#ifs");
    const wan = new Set(s.wan.names);
    el.innerHTML = s.ifaces.length ? `<table class="t"><thead><tr><th>Interface</th><th>State</th><th class="r">In</th><th class="r">Out</th><th class="r">Errors</th><th>30 min</th><th></th></tr></thead><tbody>
      ${s.ifaces.map((i) => `<tr class="click ${this.sel === "if:" + i.name ? "sel" : ""}" data-if="${esc(i.name)}"><td><div class="who"><b>${esc(i.name)} ${wan.has(i.name) ? '<span class="pill blue">WAN</span>' : ""}</b><span>${esc(i.comment || i.type)}</span></div></td>
        <td>${i.disabled ? '<span class="pill">disabled</span>' : i.running ? '<span class="pill green">up</span>' : '<span class="pill red">down</span>'}</td>
        <td class="r num in">${fmt.bps(i.rx_bps)}</td><td class="r num out">${fmt.bps(i.tx_bps)}</td><td class="r num ${i.rx_err + i.tx_err ? "" : "faint"}">${(i.rx_err + i.tx_err).toLocaleString()}</td>
        <td style="width:120px"><canvas class="ifspark" data-sp="${esc(i.name)}" style="width:110px;height:26px;display:block"></canvas></td>
        <td class="r">${i.type === "bridge" ? "" : i.disabled ? `<button class="btn sm" data-en="${esc(i.name)}">${ICON.power} Enable</button>` : `<button class="btn sm" data-dis="${esc(i.name)}">${ICON.power} Disable</button>`}</td></tr>`).join("")}
      </tbody></table>` : '<div class="empty">No interfaces yet.</div>';
    $$("[data-sp]", el).forEach((cv) => {
      const h = S.hist.ifaces[cv.dataset.sp] || [];
      Charts.spark(cv, h.slice(-180).map((r) => r[1] + r[2]), cssVar("--accent"));
    });
    $$("tr[data-if]", el).forEach((tr) => (tr.onclick = () => { this.sel = "if:" + tr.dataset.if; this.chart(); }));
    $$("[data-dis]", el).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); respond("disable_interface", { name: b.dataset.dis }, "from Interfaces"); }));
    $$("[data-en]", el).forEach((b) => (b.onclick = (e) => { e.stopPropagation(); respond("enable_interface", { name: b.dataset.en }, "from Interfaces"); }));
    $("#ports").innerHTML = switchesHtml(s.switches);
    $$("[data-port]", $("#ports")).forEach((p) => (p.onclick = () => { this.sel = "sw:" + p.dataset.port; this.chart(); }));
    if (!this.sel && s.wan.names.length) this.sel = "if:" + s.wan.names[0];
    this.chart();
  },
  chart() {
    const [kind, name] = (this.sel || ":").split(/:(.*)/);
    let data = [], title = "Select an interface";
    if (kind === "if") { data = S.hist.ifaces[name] || []; title = "Router · " + name; }
    if (kind === "sw") {
      const [sid, n] = name.split(":");
      data = ((S.hist.switch[sid] || {})[n] || []).map((r) => [r[0], r[1], r[2]]);
      const sw = (S.snap.switches || []).find((x) => x.id === sid);
      const p = sw && (sw.ports || []).find((x) => String(x.n) === n);
      title = (sw ? sw.label : "Switch") + " · " + (p ? p.name : "port " + n);
    }
    $("#ch-title").textContent = title;
    Charts.line($("#if-chart"), [{ data: data.map((r) => [r[0], r[1]]), color: cssVar("--in"), fill: true, label: "in" },
      { data: data.map((r) => [r[0], r[2]]), color: cssVar("--out"), fill: true, label: "out" }], { window: 1800, yfmt: fmt.bps, mirror: true });
  },
};

/* ================= Logs ================= */
VIEWS.logs = {
  render(m) {
    this.q = ""; this.lvl = "all"; this.paused = false;
    m.innerHTML = `<div class="toolbar"><input type="text" id="lq" placeholder="Filter text or IP"><div class="seg" id="lv">
      ${[["all", "All"], ["fw", "Firewall"], ["login", "Logins"], ["warn", "Warnings+"]].map(([k, l]) => `<button data-l="${k}" class="${k === "all" ? "on" : ""}">${l}</button>`).join("")}</div>
      <span class="grow"></span><span class="note" id="lsrc"></span><button class="btn sm" id="lp">Pause</button></div>
      <div class="panel"><div class="loglist" id="ll"></div></div>`;
    $("#lq", m).oninput = (e) => { this.q = e.target.value.toLowerCase(); this.draw(); };
    $("#lv", m).onclick = (e) => { const b = e.target.closest("[data-l]"); if (!b) return; this.lvl = b.dataset.l; $$("#lv button").forEach((x) => x.classList.toggle("on", x === b)); this.draw(); };
    $("#lp", m).onclick = (e) => { this.paused = !this.paused; e.target.textContent = this.paused ? "Resume" : "Pause"; if (!this.paused) this.draw(); };
    this.draw();
  },
  match(l) {
    if (this.lvl === "fw" && l.kind !== "fw") return false;
    if (this.lvl === "login" && !/^login/.test(l.kind)) return false;
    if (this.lvl === "warn" && !["warn", "error", "crit"].includes(l.level)) return false;
    if (this.q && !(l.msg.toLowerCase().includes(this.q) || (l.topics || "").includes(this.q))) return false;
    return true;
  },
  draw() {
    const el = $("#ll");
    if (!el) return;
    const rows = S.logs.filter((l) => this.match(l)).slice(-600).reverse();
    const ipre = /\b(\d{1,3}(?:\.\d{1,3}){3})\b/g;
    el.innerHTML = rows.length ? rows.map((l) => `<div class="logline l-${esc(l.level)}"><span class="lt">${esc(l.time || fmt.time(l.ts))}</span><span class="ls">${esc(l.source)}</span>
      <span class="lp">${esc(l.topics)}</span><span class="lm">${esc(l.msg).replace(ipre, '<span class="ipl" data-host="$1">$1</span>')}</span></div>`).join("")
      : '<div class="empty">No log lines match.</div>';
    $$("[data-host]", el).forEach((s) => (s.onclick = () => openHost(s.dataset.host)));
    const st = S.snap && S.snap.status;
    if (st) $("#lsrc").textContent = st.syslog.live ? "live via syslog + router log" : "router memory log (polled)";
  },
  onLogs() { if (!this.paused) { clearTimeout(this.t); this.t = setTimeout(() => this.draw(), 400); } },
};

/* ================= Setup ================= */
VIEWS.setup = {
  render(m) {
    const c = S.config || {}, r = c.router || {};
    const st = S.snap.status;
    m.innerHTML = `<div class="grid">
      <section class="panel s6"><header><h2>Router</h2><span class="grow"></span>${this.stateChip(st.router.state)}</header><div class="body">
        <form class="form" id="f-router" autocomplete="off">
          <label for="r-host">Address</label><input type="text" id="r-host" value="${esc(r.host || "")}" placeholder="192.168.88.1" required>
          <label for="r-scheme">Protocol</label><div class="btnrow"><select id="r-scheme" style="width:auto"><option value="https" ${r.scheme !== "http" ? "selected" : ""}>HTTPS (www-ssl)</option><option value="http" ${r.scheme === "http" ? "selected" : ""}>HTTP (www)</option></select>
            <input type="number" id="r-port" value="${r.port || ""}" placeholder="port" style="width:90px"></div>
          <label for="r-user">User</label><input type="text" id="r-user" value="${esc(r.user || "")}" placeholder="mcc" required>
          <label for="r-pass">Password</label><input type="password" id="r-pass" placeholder="kept in memory only">
          <span></span><label class="check"><input type="checkbox" id="r-pin" checked> Pin the router's certificate (refuse if it changes)</label>
          ${r.pinned_sha256 ? `<span class="faint" style="font-size:12px">Pinned</span><span class="mono faint" style="font-size:11px;word-break:break-all">${esc(r.pinned_sha256)} <label class="check" style="font-size:12px"><input type="checkbox" id="r-repin"> re-pin</label></span>` : ""}
          <span></span><div class="btnrow"><button class="btn primary" type="submit">Connect</button>${st.router.state === "ok" ? '<button class="btn" type="button" id="r-off">Disconnect</button>' : ""}</div>
        </form>
        ${st.router.error ? `<div class="callout bad" style="margin-top:12px">${esc(st.router.error)}</div>` : ""}
        ${Object.keys(st.router.tasks || {}).length ? `<div class="callout warn" style="margin-top:12px">${Object.entries(st.router.tasks).map(([k, v]) => `<div><b>${esc(k)}</b>: ${esc(v)}</div>`).join("")}</div>` : ""}
        <details class="note" style="margin-top:12px"><summary>Recommended: a dedicated RouterOS user for MCC</summary><pre class="evidence">/user group add name=mcc policy=read,write,api,rest-api,!local,!telnet,!ssh,!ftp,!reboot,!policy,!password,!sniff,!sensitive,!romon
/user add name=mcc group=mcc password="&lt;long random&gt;" address=&lt;this PC's IP&gt;/32
/ip service set www-ssl disabled=no          # needs a certificate; or use www (HTTP) on a trusted LAN only</pre>
          It can read everything and change firewall/interface settings — what MCC needs to act — but can't log in interactively, reboot or manage users. Restricting it to this PC's address limits damage if the password leaks.</details>
      </div></section>
      <section class="panel s6" data-pid="setup:switches"><header><h2>Switches</h2><span class="grow"></span><span class="hint">read-only · as many as you have</span></header><div class="body" id="sw-panel">${this.switchesPanel()}</div></section>
      <section class="panel s6" data-pid="setup:qbt"><header><h2>qBittorrent</h2><span class="grow"></span>${this.stateChip(st.qbt && st.qbt.state === "off" ? "disconnected" : (st.qbt || {}).state || "disconnected")}</header><div class="body" id="qbt-panel"></div></section>
      <section class="panel s6" data-pid="setup:plex"><header><h2>Plex</h2><span class="grow"></span>${this.stateChip(st.plex && st.plex.state === "off" ? "disconnected" : (st.plex || {}).state || "disconnected")}</header><div class="body" id="plex-panel"></div></section>

      <section class="panel s12"><header><h2>Telemetry from the router</h2><span class="grow"></span><span class="hint">nothing changes until you approve</span></header><div class="body" id="plan">
        ${connected() ? '<div class="btnrow"><button class="btn primary" id="plan-load">Review the router changes MCC needs</button><button class="btn ghost" id="plan-remove">Plan removal of everything MCC added…</button></div>' : '<div class="note">Connect the router first.</div>'}
      </div></section>

      <section class="panel s6"><header><h2>Collectors</h2></header><div class="body" id="collectors"></div></section>
      <section class="panel s6"><header><h2>Settings</h2></header><div class="body">${this.settingsForm(c)}</div></section>
      <section class="panel s12" data-pid="setup:geo"><header><h2>Geolocation</h2><span class="grow"></span><span class="hint">for the globe · lookups stay on this machine</span></header>
        <div class="body" id="geo-panel"><div class="note">Loading…</div></div></section>
      <section class="panel s12" data-pid="setup:ident"><header><h2>Device identification</h2><span class="grow"></span><span class="hint">what each device is · lookups stay on this machine</span></header>
        <div class="body" id="ident-panel"><div class="note">Loading…</div></div></section>
    </div>`;
    this.bind(m);
    this.drawCollectors();
    this.drawGeo();
    this.drawIdent();
    this.drawQbtPanel();
    this.drawPlexPanel();
  },
  /* your switches, and a form to add one or to connect / edit one of them */
  switchesPanel() {
    const cfg = (S.config.switches || []), live = new Map((S.snap.switches || []).map((x) => [x.id, x]));
    const f = this.swForm || null;  // {mode: "add" | "connect" | "edit", id}
    const list = cfg.length ? `<div class="sw-list">${cfg.map((c) => {
      const x = live.get(c.id) || {}, st = x.state || "off";
      return `<div class="sw-item ${f && f.id === c.id ? "on" : ""}"><div class="sw-row"><b>${esc(x.label || c.name || c.host)}</b><span class="mono faint">${esc(c.id)}</span>
          ${this.stateChip(st === "off" ? "disconnected" : st)}<span class="grow"></span>
          ${st === "off" ? `<button class="btn sm primary" data-sw-connect="${esc(c.id)}">Connect…</button>` : `<button class="btn sm" data-sw-off="${esc(c.id)}">Disconnect</button>`}
          <button class="btn sm ghost" data-sw-edit="${esc(c.id)}">Edit</button>${st !== "off" ? `<button class="btn sm ghost" data-sw-probe="${esc(c.id)}">Probe</button>` : ""}</div>
        <div class="note">${esc(c.host)} · ${esc(swKind(x) === "switch" ? (c.kind === "auto" ? "auto-detect" : c.kind) : swKind(x))}${swSub(x) ? " · " + esc(swSub(x)) : ""}${(c.uplink || {}).parent ? ` · uplink set: ${esc(c.uplink.parent === "router" ? "router" : c.uplink.parent)} ${esc(c.uplink.port || "")}` : ""}</div>
        ${x.error ? `<div class="callout bad" style="margin-top:6px">${esc(x.error)}</div>` : ""}</div>`; }).join("")}</div>` : '<div class="note">No switch yet. Add each switch MCC should read.</div>';
    return `${list}
      <div class="btnrow" style="margin-top:12px">${f ? "" : '<button class="btn" id="sw-add">Add a switch…</button>'}</div>
      ${f ? this.switchForm(f, cfg.find((c) => c.id === f.id) || {}) : ""}
      <pre class="evidence hidden" id="probe"></pre>
      <div class="note" style="margin-top:12px">CRS switches can run RouterOS or SwOS; Auto-detect works out which. On RouterOS MCC uses the REST API (enable the <span class="mono">www</span> or <span class="mono">www-ssl</span> service; a read-only user is enough). SwOS has no API, so MCC reads the status files its web page uses. Either way MCC only reads. If a column shows "—", open <b>Probe</b> to see the raw data.</div>`;
  },
  switchForm(f, c) {
    const others = (S.config.switches || []).filter((x) => x.id !== c.id);
    const up = c.uplink || {};
    const conn = f.mode !== "edit";
    return `<form class="form sw-form" id="f-switch" autocomplete="off"><div class="full"><h4 class="mini" style="margin:0">${f.mode === "add" ? "Add a switch" : f.mode === "connect" ? "Connect " + esc(c.name || c.host) : "Edit " + esc(c.name || c.host)}</h4></div>
      ${conn ? `<label for="s-host">Address</label><input type="text" id="s-host" value="${esc(c.host || "")}" placeholder="192.168.88.2" required>
      <label for="s-kind">Runs</label><select id="s-kind">${[["auto", "Auto-detect"], ["routeros", "RouterOS (REST API)"], ["swos", "SwOS"]]
        .map(([k, l]) => `<option value="${k}" ${(c.kind || "auto") === k ? "selected" : ""}>${l}</option>`).join("")}</select>
      <label for="s-scheme">Protocol</label><select id="s-scheme"><option value="http" ${c.scheme !== "https" ? "selected" : ""}>HTTP</option><option value="https" ${c.scheme === "https" ? "selected" : ""}>HTTPS (RouterOS www-ssl)</option></select>
      <label for="s-user">User</label><input type="text" id="s-user" value="${esc(c.user || "admin")}">
      <label for="s-pass">Password</label><input type="password" id="s-pass" placeholder="kept in memory only">` : ""}
      <label for="s-name">Name</label><input type="text" id="s-name" value="${esc(c.name || "")}" placeholder="blank = the switch's own identity">
      ${f.mode === "edit" ? `<label for="s-parent">Plugs into</label><div class="btnrow"><select id="s-parent" style="width:auto"><option value="">work it out</option><option value="router" ${up.parent === "router" ? "selected" : ""}>the router</option>
          ${others.map((o) => `<option value="${esc(o.id)}" ${up.parent === o.id ? "selected" : ""}>${esc(o.name || o.host)} (${esc(o.id)})</option>`).join("")}</select>
          <input type="text" id="s-pport" value="${esc(up.port || "")}" placeholder="its port, e.g. sfp5" style="width:150px"></div>
        <label for="s-lport">Through this switch's port</label><input type="text" id="s-lport" value="${esc(up.local_port || "")}" placeholder="e.g. SFP1 (blank = work it out)" style="max-width:220px">
        <span></span><div class="note">For the topology map. Leave "work it out" unless MCC places this switch wrongly: it finds it from neighbor discovery and the other switches' MAC tables.</div>` : ""}
      <span></span><div class="btnrow"><button class="btn primary" type="submit">${conn ? "Connect" : "Save"}</button><button class="btn ghost" type="button" id="sw-cancel">Cancel</button>
        ${f.mode === "edit" ? `<span class="grow"></span><button class="btn danger sm" type="button" id="sw-remove">Remove switch</button>` : ""}</div></form>`;
  },
  bindSwitches(el) {
    if (!el) return;
    const redraw = () => { el.innerHTML = this.switchesPanel(); this.bindSwitches(el); };
    const add = $("#sw-add", el);
    if (add) add.onclick = () => { this.swForm = { mode: "add" }; redraw(); };
    $$("[data-sw-connect]", el).forEach((b) => (b.onclick = () => { this.swForm = { mode: "connect", id: b.dataset.swConnect }; redraw(); }));
    $$("[data-sw-edit]", el).forEach((b) => (b.onclick = () => { this.swForm = { mode: "edit", id: b.dataset.swEdit }; redraw(); }));
    $$("[data-sw-off]", el).forEach((b) => (b.onclick = async () => {
      try { await api.post("/api/disconnect", { what: "switch", id: b.dataset.swOff }); } catch (err) { toast("Not disconnected", err.message, { bad: true }); }
      setTimeout(redraw, 300);
    }));
    $$("[data-sw-probe]", el).forEach((b) => (b.onclick = async () => {
      const pre = $("#probe", el);
      try { pre.textContent = JSON.stringify(await api.get("/api/switch/probe?id=" + encodeURIComponent(b.dataset.swProbe)), null, 1); } catch (err) { pre.textContent = err.message; }
      pre.classList.remove("hidden");
    }));
    const cancel = $("#sw-cancel", el);
    if (cancel) cancel.onclick = () => { this.swForm = null; redraw(); };
    const rm = $("#sw-remove", el);
    if (rm) rm.onclick = async () => {
      const id = this.swForm.id;
      if (!confirm(`Remove ${id}? MCC stops reading it and forgets its address. The switch itself isn't changed.`)) return;
      try { S.config = (await api.post(`/api/switches/${encodeURIComponent(id)}/remove`, { confirm: true })).config; this.swForm = null; toast("Switch removed", id, { good: true }); redraw(); }
      catch (err) { toast("Not removed", err.message, { bad: true }); }
    };
    const form = $("#f-switch", el);
    if (!form) return;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const f = this.swForm, btn = $("button[type=submit]", form);
      btn.disabled = true;
      try {
        if (f.mode === "edit") {
          const parent = $("#s-parent").value;
          S.config = (await api.post(`/api/switches/${encodeURIComponent(f.id)}`, { name: $("#s-name").value,
            uplink: { parent, port: parent ? $("#s-pport").value.trim() : "", local_port: parent ? $("#s-lport").value.trim() : "" } })).config;
          toast("Switch saved", "", { good: true });
        } else {
          const res = await api.post("/api/connect/switch", { switch: { id: f.mode === "connect" ? f.id : "", host: $("#s-host").value, user: $("#s-user").value,
            password: $("#s-pass").value, kind: $("#s-kind").value, scheme: $("#s-scheme").value, name: $("#s-name").value } });
          toast(`${res.label} connected`, `${res.kind === "routeros" ? "RouterOS" : "SwOS"} · ${res.sys.model || ""} · ${res.ports} ports`, { good: true });
          S.config = (await api.get("/api/state")).config;
        }
        this.swForm = null;
        setTimeout(redraw, 300);
      } catch (err) { btn.disabled = false; toast(f.mode === "edit" ? "Not saved" : "Couldn't reach the switch", err.message, { bad: true, ms: 12000 }); }
    };
  },
  /* qBittorrent: one connection, read from the VPN page's Torrent downloads panel */
  qbtPanelHtml() {
    const st = (S.snap && S.snap.status.qbt) || { state: "off" };
    const c = S.config.qbt || {};
    if (st.state === "ok" && !this.qbtEditing) {
      return `<div class="note" style="display:flex;align-items:center;gap:10px">
        Connected at <b class="mono">${esc(c.host)}:${esc(c.port || 8080)}</b> as <b>${esc(c.user || "")}</b> · ${st.count} torrent${st.count === 1 ? "" : "s"}<span class="grow"></span>
        <button class="btn sm ghost" type="button" id="qbt-change">Change</button>
        <button class="btn sm" type="button" id="qbt-off">Disconnect</button></div>`;
    }
    return `<form class="form" id="f-qbt" autocomplete="off">
      <label for="q-host">Address</label><input type="text" id="q-host" value="${esc(c.host || "")}" placeholder="192.168.88.10" required>
      <label for="q-port">Port</label><input type="number" id="q-port" value="${esc(c.port || 8080)}" style="max-width:120px">
      <label for="q-scheme">Protocol</label><select id="q-scheme"><option value="http" ${c.scheme !== "https" ? "selected" : ""}>HTTP</option><option value="https" ${c.scheme === "https" ? "selected" : ""}>HTTPS</option></select>
      <label for="q-user">User</label><input type="text" id="q-user" value="${esc(c.user || "")}">
      <label for="q-pass">Password</label><input type="password" id="q-pass" placeholder="kept in memory only">
      <span></span><div class="btnrow"><button class="btn primary" type="submit">Connect</button>${st.state === "ok" ? '<button class="btn ghost" type="button" id="qbt-cancel">Cancel</button>' : ""}</div>
      ${st.state === "error" ? `<span></span><div class="callout bad">${esc(st.error)}</div>` : ""}
      <span></span><div class="note">Its WebUI address, port and login (Tools → Options → Web UI in qBittorrent). The password is kept in memory only, same as the router.</div></form>`;
  },
  drawQbtPanel() {
    const el = $("#qbt-panel");
    if (!el) return;
    el.innerHTML = this.qbtPanelHtml();
    const change = $("#qbt-change", el);
    if (change) change.onclick = () => { this.qbtEditing = true; this.drawQbtPanel(); };
    const cancel = $("#qbt-cancel", el);
    if (cancel) cancel.onclick = () => { this.qbtEditing = false; this.drawQbtPanel(); };
    const off = $("#qbt-off", el);
    if (off) off.onclick = async () => {
      try { await api.post("/api/disconnect", { what: "qbt" }); toast("qBittorrent disconnected", "", {}); }
      catch (err) { toast("Not disconnected", err.message, { bad: true }); }
      this.qbtEditing = true;
      setTimeout(() => this.drawQbtPanel(), 300);
    };
    const form = $("#f-qbt", el);
    if (!form) return;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const btn = $("button[type=submit]", form);
      btn.disabled = true;
      try {
        const res = await api.post("/api/connect/qbt", { qbt: { host: $("#q-host").value, port: +$("#q-port").value || 0,
          scheme: $("#q-scheme").value, user: $("#q-user").value, password: $("#q-pass").value } });
        S.config = (await api.get("/api/state")).config;
        this.qbtEditing = false;
        toast("qBittorrent connected", `${res.count} torrent${res.count === 1 ? "" : "s"}`, { good: true });
        this.drawQbtPanel();
      } catch (err) { btn.disabled = false; toast("Couldn't connect", err.message, { bad: true, ms: 12000 }); }
    };
  },
  /* Plex: one connection, read from the Plex page. The token is only needed for active streams --
     reachability and the router-side connectivity checks work without it. */
  plexPanelHtml() {
    const st = (S.snap && S.snap.status.plex) || { state: "off" };
    const c = S.config.plex || {};
    if (st.state === "ok" && !this.plexEditing) {
      return `<div class="note" style="display:flex;align-items:center;gap:10px">
        Connected at <b class="mono">${esc(c.host)}:${esc(c.port || 32400)}</b>${st.version ? ` · Plex ${esc(st.version)}` : ""} · ${st.has_token ? `${st.streams} stream${st.streams === 1 ? "" : "s"}` : "no token -- streams aren't shown"}<span class="grow"></span>
        <button class="btn sm ghost" type="button" id="plex-change">Change</button>
        <button class="btn sm" type="button" id="plex-off">Disconnect</button></div>`;
    }
    return `<form class="form" id="f-plex" autocomplete="off">
      <label for="p-host">Address</label><input type="text" id="p-host" value="${esc(c.host || "")}" placeholder="192.168.88.31" required>
      <label for="p-port">Port</label><input type="number" id="p-port" value="${esc(c.port || 32400)}" style="max-width:120px">
      <label for="p-scheme">Protocol</label><select id="p-scheme"><option value="http" ${c.scheme !== "https" ? "selected" : ""}>HTTP</option><option value="https" ${c.scheme === "https" ? "selected" : ""}>HTTPS</option></select>
      <label for="p-token">Token</label><input type="password" id="p-token" placeholder="kept in memory only -- optional, but needed for active streams">
      <span></span><div class="btnrow"><button class="btn primary" type="submit">Connect</button>${st.state === "ok" ? '<button class="btn ghost" type="button" id="plex-cancel">Cancel</button>' : ""}</div>
      ${st.state === "error" ? `<span></span><div class="callout bad">${esc(st.error)}</div>` : ""}
      <span></span><div class="note">Reachability works with just the address, and resumes on its own after MCC restarts. Active streams need a token (Plex → a media item → "Get Info" → View XML, in its URL as <span class="mono">X-Plex-Token=</span>) — that part is kept in memory only, so it needs re-entering after a restart. Disconnect stops both.</div></form>`;
  },
  drawPlexPanel() {
    const el = $("#plex-panel");
    if (!el) return;
    el.innerHTML = this.plexPanelHtml();
    const change = $("#plex-change", el);
    if (change) change.onclick = () => { this.plexEditing = true; this.drawPlexPanel(); };
    const cancel = $("#plex-cancel", el);
    if (cancel) cancel.onclick = () => { this.plexEditing = false; this.drawPlexPanel(); };
    const off = $("#plex-off", el);
    if (off) off.onclick = async () => {
      try { await api.post("/api/disconnect", { what: "plex" }); toast("Plex disconnected", "", {}); }
      catch (err) { toast("Not disconnected", err.message, { bad: true }); }
      this.plexEditing = true;
      setTimeout(() => this.drawPlexPanel(), 300);
    };
    const form = $("#f-plex", el);
    if (!form) return;
    form.onsubmit = async (e) => {
      e.preventDefault();
      const btn = $("button[type=submit]", form);
      btn.disabled = true;
      try {
        const res = await api.post("/api/connect/plex", { plex: { host: $("#p-host").value, port: +$("#p-port").value || 0,
          scheme: $("#p-scheme").value, token: $("#p-token").value } });
        S.config = (await api.get("/api/state")).config;
        this.plexEditing = false;
        toast("Plex connected", res.streams ? `${res.streams} stream${res.streams === 1 ? "" : "s"}` : "", { good: true });
        this.drawPlexPanel();
      } catch (err) { btn.disabled = false; toast("Couldn't connect", err.message, { bad: true, ms: 12000 }); }
    };
  },
  stateChip(s) {
    const cls = s === "ok" ? "green" : s === "error" ? "red" : s === "connecting" ? "amber" : "";
    return `<span class="pill ${cls}">${esc(s === "ok" ? "connected" : s)}</span>`;
  },
  settingsForm(c) {
    const d = c.detect || {};
    const num = (k, label) => `<label for="d-${k}">${label}</label><input type="number" id="d-${k}" data-detect="${k}" value="${esc(d[k])}">`;
    return `<form class="form" id="f-settings">
      <label for="x-lan">LAN networks</label><textarea id="x-lan" rows="3">${esc((c.lan_networks || []).join("\n"))}</textarea>
      <label for="x-never">Never block</label><textarea id="x-never" rows="3" placeholder="one IP or network per line — e.g. your VPN provider, work VPN, DNS">${esc((c.never_block || []).join("\n"))}</textarea>
      <label for="x-wan">WAN interfaces</label><input type="text" id="x-wan" value="${esc(((c.wan || {}).interfaces || []).join(", "))}" placeholder="auto: WAN list / default route">
      <label for="x-down">Plan speed (Mb/s)</label><div class="btnrow"><input type="number" id="x-down" value="${esc((c.wan || {}).down_mbps || "")}" placeholder="down" style="width:110px"><input type="number" id="x-up" value="${esc((c.wan || {}).up_mbps || "")}" placeholder="up" style="width:110px"></div>
      <label for="x-block">Default block</label><select id="x-block">${["15m", "1h", "24h", "7d", "0"].map((v) => `<option value="${v}" ${(c.actions || {}).default_block === v ? "selected" : ""}>${TIMEOUT_LABEL[v]}</option>`).join("")}</select>
      <label for="x-adv">Send telemetry to</label><input type="text" id="x-adv" value="${esc((c.collectors || {}).advertise_ip || "")}" placeholder="auto: this PC's address toward the router">
      <div class="full"><details><summary class="muted">Detection thresholds</summary><div class="form" style="margin-top:10px">
        ${num("scan_ports", "Scan: ports / window")}${num("scan_hosts", "Sweep: hosts / window")}${num("scan_window_s", "Scan window (s)")}
        ${num("login_failures", "Login failures")}${num("login_window_s", "Login window (s)")}${num("service_conns", "Brute force: conns")}
        ${num("fanout_peers", "Fan-out: peers / min")}${num("worm_dsts", "Worm: dsts / min")}${num("exfil_mbps", "Upload alert (Mb/s)")}
        ${num("exfil_s", "Sustained for (s)")}${num("cpu_pct", "CPU alert (%)")}${num("temp_c", "Temperature alert (°C)")}${num("quiet_s", "Quiet after (s)")}
        <label for="d-leak">VPN leak log prefixes</label><input type="text" id="d-leak" value="${esc((d.leak_prefixes || []).join(", "))}" placeholder="VPN-LEAK" title="A firewall rule logged with one of these prefixes is a VPN kill switch: every hit raises a VPN leak threat">
      </div></details></div>
      <span></span><div class="btnrow"><button class="btn primary" type="submit">Save settings</button></div></form>`;
  },
  bind(m) {
    $("#f-router", m).onsubmit = async (e) => {
      e.preventDefault();
      const btn = $("button[type=submit]", e.target);
      btn.disabled = true; btn.textContent = "Connecting…";
      try {
        const res = await api.post("/api/connect", { router: { host: $("#r-host").value, user: $("#r-user").value, password: $("#r-pass").value,
          scheme: $("#r-scheme").value, port: +$("#r-port").value || 0, pin: $("#r-pin").checked, repin: $("#r-repin") ? $("#r-repin").checked : false } });
        $("#r-pass").value = "";
        toast(`Connected to ${res.identity || "router"}`, `${res.board} · RouterOS ${res.version}${res.newly_pinned ? " · certificate pinned" : ""}`, { good: true });
        if (res.newly_pinned) toast("Certificate pinned", res.newly_pinned + " — compare with /certificate print on the router.", { ms: 15000 });
        S.config = (await api.get("/api/state")).config;
        setTimeout(() => this.render($("#main")), 400);
      } catch (err) { toast("Couldn't connect", err.message, { bad: true, ms: 12000 }); btn.disabled = false; btn.textContent = "Connect"; }
    };
    const off = $("#r-off", m);
    if (off) off.onclick = async () => { await api.post("/api/disconnect", { what: "router" }); setTimeout(() => this.render($("#main")), 300); };
    this.bindSwitches($("#sw-panel", m));
    const pl = $("#plan-load", m);
    if (pl) pl.onclick = () => this.loadPlan("/api/setup/plan");
    const pr = $("#plan-remove", m);
    if (pr) pr.onclick = () => this.loadPlan("/api/setup/removal");
    $("#f-settings", m).onsubmit = async (e) => {
      e.preventDefault();
      const lines = (id) => $(id).value.split(/[\n,]/).map((s) => s.trim()).filter(Boolean);
      const detect = {};
      $$("[data-detect]").forEach((i) => { if (i.value !== "") detect[i.dataset.detect] = +i.value; });
      detect.leak_prefixes = lines("#d-leak");
      try {
        S.config = await api.post("/api/settings", { lan_networks: lines("#x-lan"), never_block: lines("#x-never"),
          wan: { interfaces: lines("#x-wan"), down_mbps: +$("#x-down").value || 0, up_mbps: +$("#x-up").value || 0 },
          actions: { default_block: $("#x-block").value }, collectors: { advertise_ip: $("#x-adv").value.trim() }, detect });
        toast("Settings saved", "", { good: true });
      } catch (err) { toast("Not saved", err.message, { bad: true, ms: 10000 }); }
    };
  },
  async loadPlan(url, lists) {
    const el = $("#plan");
    el.innerHTML = '<div class="note">Reading the router…</div>';
    let plan;
    try { plan = await api.get(url + (lists ? "?lists=1" : "")); } catch (err) { el.innerHTML = `<div class="callout bad">${esc(err.message)}</div>`; return; }
    if (!el.isConnected) return;  // the page changed while the router was being read
    const removal = plan.kind === "remove";
    const sl = { installed: "green", partial: "amber", missing: "red", unavailable: "", present: "amber", clean: "green", optional: "blue" };
    el.innerHTML = `${removal ? `<label class="check" style="margin-bottom:10px"><input type="checkbox" id="rm-lists" ${lists ? "checked" : ""}> Also empty MCC's block and quarantine lists</label>` :
      `<div class="note" style="margin-bottom:10px">MCC listens on UDP <b>${plan.flow_port}</b> (flows) and <b>${plan.syslog_port}</b> (syslog) at <b>${esc(plan.mcc_ip)}</b>. Each item below shows the exact commands; tick the ones you want.</div>`}
      ${plan.items.map((it) => `<div class="plan-item"><div class="head">${it.changes.length ? `<input type="checkbox" data-item="${esc(it.id)}" ${it.status !== "installed" && it.status !== "optional" ? "checked" : ""} aria-label="include">` : ""}
        <h3>${esc(it.title)}</h3><span class="pill ${sl[it.status] || ""}">${esc(it.status)}</span></div><p>${esc(it.why)}</p>
        ${it.detail ? `<div class="note" style="margin-bottom:8px">${esc(it.detail)}</div>` : ""}${it.changes.length ? changesHtml(it.changes) : '<div class="note">Nothing to change.</div>'}</div>`).join("")}
      <div class="btnrow"><button class="btn ${removal ? "danger" : "primary"}" id="plan-apply">${removal ? "Approve removal" : "Approve & apply selected"}</button><button class="btn ghost" id="plan-cancel">Cancel</button>
        <span class="note">This plan is valid for 10 minutes; MCC applies exactly what is shown.</span></div>`;
    const rl = $("#rm-lists");
    if (rl) rl.onchange = () => this.loadPlan("/api/setup/removal", rl.checked);
    $("#plan-cancel").onclick = () => this.render($("#main"));
    $("#plan-apply").onclick = async (e) => {
      const items = $$("[data-item]", el).filter((c) => c.checked).map((c) => c.dataset.item);
      if (!items.length) return toast("Nothing selected", "", {});
      const n = plan.items.filter((i) => items.includes(i.id)).reduce((a, i) => a + i.changes.length, 0);
      e.target.disabled = true;
      e.target.textContent = `Applying ${n} change${n === 1 ? "" : "s"}…`;
      try {
        const res = await api.post("/api/setup/apply", { plan_id: plan.id, items, approve: true });
        el.innerHTML = res.results.map((r) => `<div class="plan-item"><div class="head"><h3>${r.ok ? "✓" : "✗"} ${esc(r.title)}</h3></div>${stepsHtml(r.steps)}</div>`).join("") +
          '<div class="btnrow"><button class="btn" id="plan-again">Review again</button></div>';
        $("#plan-again").onclick = () => this.loadPlan("/api/setup/plan");
        const ok = res.results.every((r) => r.ok);
        toast(ok ? "Router configured" : "Some changes failed", ok ? "Telemetry should start arriving within a minute." : "See the steps for details.", ok ? { good: true } : { bad: true });
      } catch (err) { toast("Not applied", err.message, { bad: true, ms: 10000 }); this.loadPlan(url); }
    };
  },
  drawCollectors() {
    const st = S.snap.status, el = $("#collectors");
    if (!el) return;
    const row = (name, c) => `<tr><td><b>${name}</b></td><td class="num">UDP ${c.port}</td><td>${c.live ? '<span class="pill green">receiving</span>' : c.listening ? '<span class="pill">idle</span>' : '<span class="pill red">not listening</span>'}</td>
      <td class="num r">${c.packets.toLocaleString()}</td><td class="muted">${c.last_at ? fmt.ago(c.last_at) : "never"}</td></tr>`;
    const rej = Object.entries(Object.assign({}, st.flows.rejected, st.syslog.rejected));
    el.innerHTML = `<table class="t"><thead><tr><th></th><th>Port</th><th>State</th><th class="r">Packets</th><th>Last</th></tr></thead><tbody>${row("Flows", st.flows)}${row("Syslog", st.syslog)}</tbody></table>
      ${st.flows.last_error || st.syslog.last_error ? `<div class="callout bad" style="margin-top:10px">${esc(st.flows.last_error || st.syslog.last_error)}</div>` : ""}
      ${rej.length ? `<div class="callout warn" style="margin-top:10px"><b>Ignored packets from other senders.</b> MCC only accepts telemetry from the router. If one of these is your router's other address, accept it:
        ${rej.map(([ip, n]) => `<div class="btnrow" style="margin-top:6px"><span class="mono">${esc(ip)}</span><span class="faint">${n} packets</span><button class="btn sm" data-accept="${esc(ip)}">Accept from ${esc(ip)}</button></div>`).join("")}</div>` : ""}
      ${st.server ? `<div class="note" style="margin-top:10px">Server load: each update takes <b>${st.server.tick_ms} ms</b> of its 1 s budget${st.server.tick_ms > 600 ? ' — <b style="color:var(--high)">this machine is struggling; give the VM more CPU</b>' : ""} ·
        ${st.server.clients} open console${st.server.clients === 1 ? "" : "s"}${st.server.ticks_skipped ? ` · ${st.server.ticks_skipped} updates skipped for slow consoles` : ""}${st.server.resyncs ? ` · ${st.server.resyncs} resyncs` : ""}</div>` : ""}
      <div class="note" style="margin-top:10px">Telemetry source: <b>${esc(st.traffic_source)}</b>. Flow records arrive in batches (active flows every minute); live rates come from the connection table.</div>`;
    $$("[data-accept]", el).forEach((b) => (b.onclick = async () => {
      const cur = ((S.config.collectors || {}).accept_from || []).concat([b.dataset.accept]);
      try { S.config = await api.post("/api/settings", { collectors: { accept_from: cur } }); toast("Accepted", b.dataset.accept, { good: true }); } catch (err) { toast("Not saved", err.message, { bad: true }); }
    }));
  },
  async drawGeo() {
    const el = $("#geo-panel");
    if (!el) return;
    let g;
    try { g = await api.get("/api/geo"); } catch (err) { el.innerHTML = `<div class="callout bad">${esc(err.message)}</div>`; return; }
    if (!$("#geo-panel")) return;
    const c = S.config.geo || {}, hm = c.home || {};
    const dl = g.download || {};
    const pct = dl.total ? Math.round((dl.bytes / dl.total) * 100) : 0;
    const running = dl.state === "running" || dl.state === "unpacking";
    el.innerHTML = `
      <div class="grid" style="gap:18px">
        <div class="s6">
          ${g.source === "database" ? `<div class="callout good"><b>${esc(g.type || g.file)}</b> · ${esc(g.file)}${g.built ? " · built " + esc(g.built) : ""}<br>
              <span class="note">${/city/i.test((g.type || "") + g.file) ? "City-level locations." : "Country-level: peers are placed at the middle of their country. The City edition is more precise."}</span></div>`
            : g.source === "demo" ? '<div class="callout">Demo: simulated locations. Add a database to locate real addresses.</div>'
            : '<div class="callout warn"><b>No geolocation database.</b> The globe needs one to place Internet addresses.</div>'}
          ${g.error ? `<div class="callout bad" style="margin-top:8px">${esc(g.error)}</div>` : ""}
          <p class="note" style="margin:12px 0 8px">Download the free <b>DB-IP Lite</b> database (CC BY 4.0, no account). It's a single download from <span class="mono">download.db-ip.com</span>, made only when you click. Lookups afterwards are local. DB-IP updates it monthly; download again to refresh.</p>
          <div class="btnrow">
            <button class="btn" data-dl="country" ${running ? "disabled" : ""}>Country Lite <span class="faint">≈4 MB</span></button>
            <button class="btn primary" data-dl="city" ${running ? "disabled" : ""}>City Lite <span style="opacity:.75">≈60 MB</span></button>
          </div>
          ${running ? `<div class="kpi" style="padding:10px 0 0"><div class="note">${dl.state === "unpacking" ? "Unpacking…" : `Downloading ${esc(dl.url)} — ${fmt.bytes(dl.bytes)}${dl.total ? " of " + fmt.bytes(dl.total) : ""}`}</div><div class="bar"><i style="width:${dl.state === "unpacking" ? 100 : pct}%"></i></div></div>` : ""}
          ${dl.state === "error" ? `<div class="callout bad" style="margin-top:10px">Download failed: ${esc(dl.error)}</div>` : ""}
          ${dl.state === "done" ? `<div class="callout good" style="margin-top:10px">Installed ${esc(dl.file)}.</div>` : ""}
          <p class="note" style="margin:14px 0 6px">Or use your own <span class="mono">.mmdb</span> (MaxMind GeoLite2, IPinfo…): put it in <span class="mono">data/geo/</span>, or give its path:</p>
          <div class="btnrow"><input type="text" id="geo-db" value="${esc(c.db || "")}" placeholder="blank = newest .mmdb in data/geo" style="max-width:420px"><button class="btn" id="geo-db-save">Use</button></div>
        </div>
        <div class="s6">
          <h4 style="margin:0 0 8px;font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)">Home (where arcs start)</h4>
          <div class="note" style="margin-bottom:10px">Now: ${g.home ? `<b>${esc(g.home.label || "")}</b> ${(+g.home.lat).toFixed(2)}, ${(+g.home.lon).toFixed(2)} <span class="faint">(${esc(g.home.source || "")})</span>` : "<b>unknown</b>"}.
            Leave blank to locate the router's public address. If you're behind CGNAT, or want it exact, set it here.</div>
          <form class="form" id="f-home">
            <label for="h-lat">Latitude</label><input type="number" step="any" id="h-lat" value="${esc(hm.lat)}" placeholder="e.g. 32.78">
            <label for="h-lon">Longitude</label><input type="number" step="any" id="h-lon" value="${esc(hm.lon)}" placeholder="e.g. -96.80">
            <label for="h-label">Label</label><input type="text" id="h-label" value="${esc(hm.label)}" placeholder="Home">
            <span></span><div class="btnrow"><button class="btn primary" type="submit">Save home</button><button class="btn ghost" type="button" id="h-clear">Use router's address</button></div>
          </form>
        </div>
      </div>`;
    $$("[data-dl]", el).forEach((b) => (b.onclick = async () => {
      try {
        await api.post("/api/geo/download", { edition: b.dataset.dl, confirm: true });
        this.geoPoll();
      } catch (err) { toast("Download not started", err.message, { bad: true }); }
    }));
    const saveGeo = async (geo, msg) => {
      try { S.config = await api.post("/api/settings", { geo }); toast(msg, "", { good: true }); this.drawGeo(); }
      catch (err) { toast("Not saved", err.message, { bad: true, ms: 9000 }); }
    };
    $("#geo-db-save", el).onclick = () => saveGeo({ db: $("#geo-db").value.trim() }, "Geolocation database set");
    $("#f-home", el).onsubmit = (e) => { e.preventDefault(); saveGeo({ home: { lat: $("#h-lat").value, lon: $("#h-lon").value, label: $("#h-label").value } }, "Home saved"); };
    $("#h-clear", el).onclick = () => saveGeo({ home: { lat: "", lon: "", label: "" } }, "Home follows the router's public address");
    if (running) this.geoPoll();
  },
  geoPoll() {
    clearTimeout(this.geoT);
    this.geoT = setTimeout(() => this.drawGeo(), 800);
  },
  async drawIdent() {
    const el = $("#ident-panel");
    if (!el) return;
    let o;
    try { o = await api.get("/api/oui"); } catch (err) { el.innerHTML = `<div class="callout bad">${esc(err.message)}</div>`; return; }
    if (!$("#ident-panel")) return;
    const dl = o.download || {};
    const running = dl.state === "running";
    const lookupVal = ($("#mac-q") || {}).value || "";
    el.innerHTML = `
      <div class="grid" style="gap:18px">
        <div class="s6">
          ${o.entries ? `<div class="callout good"><b>IEEE MAC vendor registry</b> · ${o.entries.toLocaleString()} prefixes (MA-L, MA-M, MA-S) · ${o.origin === "downloaded" ? "updated" : "shipped with MCC"} ${esc(o.built)}</div>`
            : `<div class="callout warn"><b>No MAC vendor database.</b> ${esc(o.error)}</div>`}
          <p class="note" style="margin:12px 0 8px">The first half of every MAC is assigned to its maker by the IEEE. MCC ships a copy of the registry, so lookups work offline. The IEEE adds new prefixes every week, so refresh it now and then: a single download of about 5 MB from <span class="mono">standards-oui.ieee.org</span>, made only when you click.</p>
          <div class="btnrow"><button class="btn" id="oui-dl" ${running ? "disabled" : ""}>Update from the IEEE</button>
            ${running ? `<span class="note">Downloading ${esc((dl.url || "").replace("https://", ""))} — ${fmt.bytes(dl.bytes || 0)}</span>` : ""}</div>
          ${dl.state === "error" ? `<div class="callout bad" style="margin-top:10px">Update failed: ${esc(dl.error)}</div>` : ""}
          ${dl.state === "done" ? `<div class="callout good" style="margin-top:10px">Updated: ${(dl.entries || 0).toLocaleString()} prefixes.</div>` : ""}
          <h4 class="mini" style="margin-top:16px">How MCC tells what a device is</h4>
          <ul class="clues">
            <li><span class="src">MAC</span><span>Who made its network chip. Decisive for single-purpose makers (Brother, Sonos, Wyze), a hint for others (Apple, Samsung, Intel). A <b>private (randomized) MAC</b> means a phone, tablet or laptop hiding its hardware address.</span></li>
            <li><span class="src">Host name</span><span>The name it sends with DHCP: <span class="mono">Janes-iPhone</span>, <span class="mono">DESKTOP-4F1K2LQ</span>, <span class="mono">BRW0080927AFBCE</span>, <span class="mono">ESP_3A1F2C</span>.</span></li>
            <li><span class="src">DHCP</span><span>Its vendor class, when your RouterOS version reports it: <span class="mono">MSFT 5.0</span> is Windows, <span class="mono">android-dhcp-14</span> Android 14.</span></li>
            <li><span class="src">Discovery</span><span>Switches, access points and IP phones announce their model over LLDP, CDP or MNDP (<span class="mono">/ip neighbor</span>).</span></li>
            <li><span class="src">Traffic</span><span>The names it looks up (<span class="mono">captive.apple.com</span>, <span class="mono">connectivitycheck.gstatic.com</span>, <span class="mono">*.lgtvsdp.com</span>, Tuya, Ring, Sonos…) and the services it offers (printing, RTSP video, Cast). Remembered per device for 30 days.</span></li>
          </ul>
        </div>
        <div class="s6">
          <h4 class="mini">Look up a MAC</h4>
          <form class="btnrow" id="f-mac"><input type="text" id="mac-q" value="${esc(lookupVal)}" placeholder="e.g. 3C:22:FB:12:34:56" style="max-width:260px" autocomplete="off"><button class="btn primary" type="submit">Look up</button></form>
          <p class="note" style="margin-top:8px">Also from anywhere: <b>Ctrl+K</b>, then paste a MAC.</p>
        </div>
      </div>`;
    $("#oui-dl", el).onclick = async () => {
      try { await api.post("/api/oui/download", { confirm: true }); this.identPoll(); } catch (err) { toast("Update not started", err.message, { bad: true }); }
    };
    $("#f-mac", el).onsubmit = (e) => {
      e.preventDefault();
      const q = $("#mac-q").value.trim();
      if (!Ident.isMac(q)) return toast("Not a MAC address", "Give all six bytes, e.g. 3C:22:FB:12:34:56", { bad: true });
      Ident.lookup(q);
    };
    if (running) this.identPoll();
  },
  identPoll() {
    clearTimeout(this.identT);
    this.identT = setTimeout(() => this.drawIdent(), 800);
  },
  leave() { clearTimeout(this.geoT); clearTimeout(this.identT); },
  tick() {
    if (++this.n % 3 !== 0) return;
    this.drawCollectors();
    const el = $("#sw-panel");  // switch states, unless a switch form is open
    if (el && !this.swForm) Live.set(el, this.switchesPanel(), (e) => this.bindSwitches(e));
  },
  n: 0,
};

/* ================= VLANs ================= */
// There is one place for this: Topology > Cabling. Pick a VLAN in its VLANs tab and the cabling map shows where it goes
// (mcc/vlans.py via /api/vlans): each cable T / U / stops here, the gateway, devices cut off from it, and where it is carried.
// #/vlans (a bookmark, the palette) lands there.
const VLAN_LINK = {  // link state -> [short label, what it means]
  tagged: ["T", "carried tagged"], untagged: ["U", "carried untagged"], transparent: ["any", "VLAN filtering is off: every VLAN passes"],
  broken: ["✕", "stops here: one end isn't a member"], dangling: ["unused", "tagged toward a device that doesn't use it"],
  mismatch: ["T≠U", "tagged on one end, untagged on the other"], "native-mismatch": ["native≠", "the untagged VLAN differs across the link"],
  edge: ["?", "reaches a device MCC can't read"], absent: ["", "not carried"],
};
VIEWS.vlans = {
  render(m, params) {
    const T = VIEWS.topology;
    T.mode = "cabling";
    T.tab = "vlans";
    if (params && params.vlan) { T.trace = +params.vlan; T.tab = "details"; }
    go("topology");
  },
};
