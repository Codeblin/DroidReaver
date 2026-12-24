// DroidReaver web dashboard. Plain JavaScript, no build step, no dependencies.
// Everything the model or the APK wrote reaches the page through textContent only.
"use strict";

const $ = (id) => document.getElementById(id);
const SVG = "http://www.w3.org/2000/svg";

// 24x24 outline icons.
const ICONS = {
  logo: "M4 17a8 8 0 0 1 16 0v2H4zM7 9 5 5.5M17 9l2-3.5M9 14h.01M15 14h.01",
  home: "M4 11 12 4l8 7v9h-5v-6H9v6H4z",
  agents: "M12 11a3.5 3.5 0 1 0 0-7 3.5 3.5 0 0 0 0 7zM5 20a7 7 0 0 1 14 0M4.5 11.5a2 2 0 1 1 .5-3.9M19.5 11.5a2 2 0 1 0-.5-3.9",
  bug: "M8 9h8v6a4 4 0 0 1-8 0zM9 9a3 3 0 0 1 6 0M12 9v10M4 8l4 3M20 8l-4 3M3 14h5M16 14h5M5 20l3-3M19 20l-3-3",
  doc: "M6 3h8l4 4v14H6zM14 3v4h4M9 12h6M9 16h6",
  phone: "M7 3h10v18H7zM11 18h2",
  gear: "M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM12 3v3M12 18v3M3 12h3M18 12h3M5.6 5.6l2.2 2.2M16.2 16.2l2.2 2.2M18.4 5.6l-2.2 2.2M7.8 16.2l-2.2 2.2",
  target: "M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6z",
  chip: "M7 7h10v10H7zM10 3v4M14 3v4M10 17v4M14 17v4M3 10h4M3 14h4M17 10h4M17 14h4",
  pause: "M8 5v14M16 5v14", stop: "M6 6h12v12H6z", play: "M7 5l12 7-12 7z",
  sun: "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8zM12 2v3M12 19v3M2 12h3M19 12h3M5 5l2 2M17 17l2 2M19 5l-2 2M7 17l-2 2",
  clock: "M12 20a8 8 0 1 0 0-16 8 8 0 0 0 0 16zM12 8v4l3 2",
  stack: "M4 7c0-4 16-4 16 0s-16 4-16 0zM4 7v10c0 4 16 4 16 0V7M4 12c0 4 16 4 16 0",
  pulse: "M3 12h4l3-7 4 14 3-7h4", bars: "M6 20v-8M12 20V4M18 20v-11", send: "M4 12 20 4l-5 16-3-7z",
  check: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM8 12l3 3 5-6",
  cross: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM9 9l6 6M15 9l-6 6",
  warn: "M12 4 2.5 20h19zM12 10v4M12 17h.01",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM12 11v5M12 8h.01",
  chat: "M4 5h16v11H10l-4 4v-4H4z",
};
const KIND_ICON = { tool: "check", error: "cross", finding: "warn", approval: "warn", observation: "info", coverage: "check",
  thinks: "chat", root: "chat", agent: "chat", delegation: "agents", user: "send", system: "gear" };
const KIND_TAG = { thinks: "thinking", root: "message", agent: "message", delegation: "delegation", user: "to this agent" };
const STEPS = new Set(["tool", "error", "finding", "observation", "coverage", "approval", "system"]);
const EXPLOIT = { proven: ["proven live", "good"], attempted: ["tried, not proven", "warn"],
  inconclusive: ["tried, inconclusive", "warn"], blocked: ["blocked", "bad"], none: ["not tried", ""] };
const FORMATS = {
  "pdf-locked": ["PDF with password", "Encrypted; the password is shown once it is ready"],
  pdf: ["PDF", "Not encrypted"], docx: ["Word", "To edit before delivery"], html: ["HTML", "One file, opens in any browser"],
  md: ["Markdown", "Plain text with all details"], json: ["JSON", "Every record, for other tools"] };

const S = { view: null, elapsed: null, at: 0, streams: {}, page: "dashboard", agent: "root", details: null, detailKey: "", told: new Set(), closed: false };

// -- small helpers ---------------------------------------------------------------

function el(tag, attrs, ...kids) {
  const n = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === false || v == null) continue;
    if (k === "class") n.className = v; else if (k.startsWith("on")) n.addEventListener(k.slice(2), v); else n.setAttribute(k, v);
  }
  n.append(...kids.flat().filter((k) => k != null && k !== ""));
  return n;
}
function svg(tag, attrs) {
  const n = document.createElementNS(SVG, tag);
  for (const [k, v] of Object.entries(attrs || {})) n.setAttribute(k, v);
  return n;
}
function icon(name) {
  const s = svg("svg", { class: "i", viewBox: "0 0 24 24", fill: "none", stroke: "currentColor", "stroke-width": 1.8,
    "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" });
  s.append(svg("path", { d: ICONS[name] || ICONS.info }));
  return s;
}
const text = (id, value) => { const n = $(id); if (n.textContent !== String(value)) n.textContent = value; };
const cap = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");
const num = (v) => (v == null || v === "" || isNaN(Number(v)) ? null : Number(v));
const usd = (v) => "$" + (num(v) || 0).toFixed(2);
const count = (n) => (n >= 1e6 ? (n / 1e6).toFixed(2) + "M" : n >= 1e4 ? (n / 1e3).toFixed(1) + "K" : (n || 0).toLocaleString("en-US"));
const clock = (ts, seconds) => { const d = new Date(ts); return ts && !isNaN(d) ? d.toLocaleTimeString([], { hour12: false, hour: "2-digit", minute: "2-digit", second: seconds === false ? undefined : "2-digit" }) : ""; };
const duration = (s) => { if (s == null) return "not started"; const h = Math.floor(s / 3600), m = Math.floor(s / 60) % 60; return (h ? h + "h " : "") + (h || m ? m + "m " : "") + (s % 60) + "s"; };
const share = (a, b) => (b ? Math.max(0, Math.min(1, a / b)) : 0);
const list = (o) => Object.entries(o || {}).map(([k, v]) => `${v} ${k}`).join(", ");
const elapsedNow = () => (S.elapsed == null ? null : S.elapsed + (S.view.active && !S.closed ? Math.floor((Date.now() - S.at) / 1000) : 0));

let toastTimer;
function toast(message, warn) {
  const t = $("toast");
  t.textContent = message;
  t.className = "show" + (warn ? " warn" : "");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => { t.className = ""; }, warn ? 8000 : 4500);
}

async function post(name, body) {
  let r, data;
  try {
    r = await fetch("/api/" + name, { method: "POST", headers: { "Content-Type": "application/json", "X-DroidReaver": "1" }, body: JSON.stringify(body || {}) });
    data = await r.json();
  } catch (e) {
    throw new Error("The dashboard did not answer. Is DroidReaver still running?");
  }
  if (!r.ok) throw new Error(data.error || "That did not work.");
  return data;
}
async function act(name, body) {
  try {
    const r = await post(name, body);
    toast(r.warning || cap(r.message), r.warning);
    return true;
  } catch (e) { toast(e.message, true); return false; }
}

// -- shared pieces -----------------------------------------------------------------

function meter(value, total, tone) {
  const bar = el("i", { class: tone });
  bar.style.width = share(value, total) * 100 + "%";
  return el("div", { class: "meter" }, bar);
}
function severity(f) {
  const sev = f.severity || f.suggested_severity;
  return el("span", { class: "sev " + (sev || ""), title: f.severity ? "Severity set by the tester" : sev ? "Suggested by the agent, not reviewed" : "No severity yet" }, cap(sev || "unrated"));
}
function outcome(status) { const [word, tone] = EXPLOIT[status || "none"] || EXPLOIT.none; return el("span", { class: "pill " + tone }, word); }
function agentIcon(a) { return icon(a.id === "root" ? "gear" : a.awaiting ? "warn" : "target"); }
function agentRow(a, onclick, pressed) {
  const steps = a.max_steps ? `${a.steps} of ${a.max_steps} steps` : `${a.steps || 0} steps`;
  return el("button", { type: "button", class: "agent", onclick, "aria-pressed": pressed == null ? null : String(pressed), title: a.stop_text || a.role },
    agentIcon(a), el("span", {}, el("b", {}, a.label), el("small", {}, a.role)),
    el("span", { class: "side" }, el("span", { class: "pill " + a.tone }, a.pill), el("small", {}, steps),
      a.max_steps ? meter(a.steps, a.max_steps, a.tone) : null));
}
const label = (id) => (S.view.agents.find((a) => a.id === id) || {}).label || cap(id);

function merged(ids) {
  // One message to every agent is filed under each of them: show it once.
  const seen = new Set(), out = [];
  for (const id of ids) for (const e of S.streams[id] || []) {
    const key = e.kind === "user" ? "u" + e.seq : id + ":" + e.seq;
    if (!seen.has(key)) { seen.add(key); out.push({ ...e, stream: id }); }
  }
  return out.sort((a, b) => a.seq - b.seq);
}
const speaker = (e) => (e.kind === "user" ? `You, to ${label(e.stream)}` : e.stream === "system" ? e.actor : label(e.stream));

// -- dashboard -----------------------------------------------------------------------

function feedRow(e) {
  return el("li", { class: "row k-" + e.kind }, el("time", {}, clock(e.ts)), icon(KIND_ICON[e.kind] || "info"),
    el("div", {}, el("b", {}, speaker(e)), el("p", {}, e.text)));
}
function addToFeed(entries) {
  const feed = $("feed");
  for (const e of entries.slice(-120)) feed.prepend(feedRow(e));
  while (feed.children.length > 120) feed.lastChild.remove();
}

function spark(id, values) {
  const s = $(id);
  s.replaceChildren();
  if (values.length < 2) return;
  const max = Math.max(...values) || 1, w = 88, h = 38;
  s.setAttribute("viewBox", `0 0 ${w} ${h}`);
  s.append(svg("polyline", { fill: "none", stroke: "currentColor", "stroke-width": 2, "stroke-linejoin": "round",
    points: values.map((v, i) => `${(i / (values.length - 1)) * w},${h - 2 - (v / max) * (h - 6)}`).join(" ") }));
}

function ring(done, total) {
  const r = 50, len = 2 * Math.PI * r, s = $("ring"), f = share(done, total);
  const at = { cx: 60, cy: 60, r, fill: "none", "stroke-width": 11 };
  const label = svg("text", { x: 60, y: 60 });
  label.textContent = Math.round(f * 100) + "%";
  const track = svg("circle", at), arc = svg("circle", { ...at, "stroke-dasharray": `${f * len} ${len}`, transform: "rotate(-90 60 60)" });
  track.style.stroke = "var(--track)"; arc.style.stroke = "var(--good)";
  s.setAttribute("aria-label", `${done} of ${total} coverage areas recorded`);
  s.replaceChildren(track, ...(f ? [arc] : []), label);
}

let chartKey = "";
function chart(view) {
  const money = num(view.budget.limit_usd) != null || num(view.budget.spent_usd) > 0;
  const box = $("chart"), W = box.clientWidth, H = box.clientHeight;
  const points = view.series.usage.map(([ts, cost, tokens]) => [Date.parse(ts), money ? cost : tokens]);
  const key = JSON.stringify([points.length, points[points.length - 1], W, H, money]);
  if (key === chartKey || !W) return;
  chartKey = key;
  text("chart-title", money ? "Spend over time (USD)" : "Tokens over time");
  if (points.length < 2) { box.replaceChildren(el("p", { class: "empty" }, "The line starts once two model calls are charged.")); return; }
  const fmt = (v) => (money ? "$" + v.toFixed(v < 1 ? 3 : 2) : count(v));
  const max = points[points.length - 1][1] || 1, t0 = points[0][0], t1 = points[points.length - 1][0] || t0 + 1;
  const L = 48, R = 8, T = 10, B = 20, x = (t) => L + ((t - t0) / (t1 - t0 || 1)) * (W - L - R), y = (v) => H - B - (v / max) * (H - T - B);
  const s = svg("svg", { viewBox: `0 0 ${W} ${H}`, role: "img", "aria-label": `${money ? "Spend" : "Tokens"} rose to ${fmt(max)}` });
  const put = (tag, attrs, style, words) => { const n = svg(tag, attrs); if (style) n.style.stroke = style; if (words) n.textContent = words; s.append(n); return n; };
  for (const v of [0, max / 2, max]) {
    put("line", { x1: L, x2: W - R, y1: y(v), y2: y(v), "stroke-width": 1 }, "var(--line)");
    put("text", { x: L - 6, y: y(v) + 4, "text-anchor": "end" }, null, fmt(v));
  }
  put("text", { x: L, y: H - 4 }, null, clock(t0, false));
  put("text", { x: W - R, y: H - 4, "text-anchor": "end" }, null, clock(t1, false));
  put("polyline", { fill: "none", "stroke-width": 2, "stroke-linejoin": "round", points: points.map(([t, v]) => `${x(t)},${y(v)}`).join(" ") }, "var(--violet)");
  const line = put("line", { y1: T, y2: H - B, "stroke-width": 1, visibility: "hidden" }, "var(--muted)");
  const dot = put("circle", { r: 4, visibility: "hidden" });
  dot.style.fill = "var(--violet)";
  const tip = el("div", { class: "tip", hidden: "" });
  s.addEventListener("pointermove", (ev) => {
    const px = ev.clientX - box.getBoundingClientRect().left;
    const p = points.reduce((a, b) => (Math.abs(x(b[0]) - px) < Math.abs(x(a[0]) - px) ? b : a));
    line.setAttribute("x1", x(p[0])); line.setAttribute("x2", x(p[0]));
    dot.setAttribute("cx", x(p[0])); dot.setAttribute("cy", y(p[1]));
    line.setAttribute("visibility", "visible"); dot.setAttribute("visibility", "visible");
    tip.hidden = false; tip.textContent = `${clock(p[0])}  ${fmt(p[1])}`;
    tip.style.left = Math.max(60, Math.min(W - 60, x(p[0]))) + "px";
  });
  s.addEventListener("pointerleave", () => { tip.hidden = true; line.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); });
  box.replaceChildren(s, tip);
}

function drawDashboard() {
  const v = S.view, c = v.coverage, f = v.findings, b = v.budget, run = v.run || {};
  text("t-coverage", `${c.recorded} of ${c.expected} areas`);
  $("t-coverage-bar").style.width = share(c.recorded, c.expected) * 100 + "%";
  text("t-findings", f.total);
  text("t-findings-sub", f.total ? `${f.unreviewed} to review` : "none yet");
  text("t-tokens", count(b.spent_tokens));
  const money = num(b.limit_usd) != null || num(b.spent_usd) > 0;
  text("t-tokens-sub", money ? usd(b.spent_usd) + (num(b.limit_usd) != null ? ` of ${usd(b.limit_usd)}` : "") : b.limit_tokens ? `of ${count(b.limit_tokens)}` : "");
  text("t-elapsed-sub", v.idle ? "waiting for your message" : v.active ? "running" : run.started_at ? "run ended" : "");
  spark("s-findings", [0, ...v.series.findings.map((p) => p[1])]);
  spark("s-tokens", v.series.usage.map((p) => p[2]));
  $("overview").replaceChildren(...v.agents.map((a) => agentRow(a, () => { location.hash = "#/agents/" + a.id; })));
  const found = [...(v.finding_list || [])].reverse().slice(0, 8);
  $("latest").replaceChildren(...(found.length ? found.map((x) => el("a", { class: "find", href: "#/findings/" + x.id }, severity(x),
    el("span", {}, el("span", {}, x.title), " ", outcome(x.exploit)))) : [el("p", { class: "empty" }, "No findings yet.")]));
  ring(c.recorded, c.expected);
  chart(v);
  const facts = [["Orchestrator steps", run.max_steps ? `${run.root_calls} of ${run.max_steps}` : run.root_calls || 0], ["Model calls", run.model_calls || 0],
    ["Observations", v.observations]];
  if (num(b.reserved_usd)) facts.push(["Reserved", usd(b.reserved_usd)]);
  if (Object.keys(f.by_state || {}).length) facts.push(...Object.entries(f.by_state).map(([k, n]) => [cap(k), n]));
  $("facts").replaceChildren(...facts.flatMap(([k, n]) => [el("dt", {}, k), el("dd", {}, String(n))]));
  const parts = [];
  if (Object.keys(c.by_status || {}).length) parts.push(`Areas: ${list(c.by_status)}.`);
  if ((c.unrecorded || []).length) parts.push(`Not recorded yet: ${c.unrecorded.join(", ")}.`);
  text("areas", parts.join(" "));
  drawInFlight();
}

function drawInFlight() {
  const v = S.view, now = v.in_flight, box = $("inflight");
  if (!v.active || S.closed) { box.replaceChildren(); return; }
  if (v.idle) { box.replaceChildren(el("div", { class: "row k-agent" }, el("time", {}), icon("chat"), el("div", {}, el("b", {}, "Waiting for your message"), el("p", {}, "The agents have stopped. Send a message to start them again.")))); return; }
  if (v.waiting) { box.replaceChildren(el("div", { class: "row k-approval" }, el("time", {}), icon("warn"), el("div", {}, el("b", {}, "Waiting for your approval"), el("p", {}, "The agents have nothing else to do until you decide.")))); return; }
  const secs = now && now.ts ? Math.max(0, Math.floor((Date.now() - Date.parse(now.ts)) / 1000)) : null;
  box.replaceChildren(el("div", { class: "row" }, el("time", {}, now ? clock(now.ts) : ""), el("span", { class: "spin" }),
    el("div", {}, el("b", {}, now ? `${label(now.actor)} is running ${now.tool || "a tool"}` : "Agents are thinking"), now && now.args ? el("p", {}, now.args) : null),
    secs == null ? "" : el("span", { class: "pill good" }, duration(secs))));
}

// -- agents page ----------------------------------------------------------------------

function message(e) {
  if (STEPS.has(e.kind)) {
    const who = S.agent === "everyone" ? speaker(e) + ": " : "";
    return el("div", { class: "step k-" + e.kind, title: clock(e.ts) }, icon(KIND_ICON[e.kind]), el("div", {}, el("pre", {}, who + e.text), e.detail ? el("pre", {}, e.detail) : null));
  }
  return el("article", { class: "msg k-" + e.kind }, el("header", {}, el("b", {}, speaker(e)), el("small", {}, KIND_TAG[e.kind] || ""), el("small", {}, clock(e.ts))), el("div", {}, e.text));
}
const shown = () => (S.agent === "everyone" ? ["system", ...S.view.agents.map((a) => a.id)] : [S.agent]);
function appendMessages(entries, first) {
  const box = $("conversation"), stick = first || box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  if (first) box.replaceChildren();
  const hint = box.querySelector(".empty");
  if (hint && entries.length) hint.remove();
  box.append(...entries.map(message));
  if (!box.children.length) box.append(el("p", { class: "empty" }, "No activity from this agent yet."));
  if (stick) box.scrollTop = box.scrollHeight;
}
function openConversation() {
  if (S.agent !== "everyone" && !S.view.agents.some((a) => a.id === S.agent)) S.agent = "root";
  appendMessages(merged(shown()), true);
  if (S.agent !== "everyone") $("to").value = S.agent;
}
function drawAgents() {
  const all = { id: "everyone", label: "Full log", role: "Every agent and the runtime, in order" };
  const pick = (id) => () => { location.hash = "#/agents/" + id; };
  $("roster").replaceChildren(el("button", { type: "button", class: "agent", onclick: pick("everyone"), "aria-pressed": String(S.agent === "everyone") }, icon("pulse"), el("span", {}, el("b", {}, all.label), el("small", {}, all.role))),
    ...S.view.agents.map((a) => agentRow(a, pick(a.id), a.id === S.agent)));
  const a = S.view.agents.find((x) => x.id === S.agent);
  $("conv-title").replaceChildren(icon("chat"), a ? a.label : all.label);
  const about = [];
  if (a) {
    if (a.assignment) about.push(["Task", a.assignment]);
    if (a.areas.length) about.push(["Areas", a.areas.join(", ")]);
    if (a.recent_tools.length) about.push(["Recent tools", a.recent_tools.join(", ")]);
    if (a.stop_text) about.push(["Stopped", a.stop_text]);
    if (a.summary) about.push(["Summary, written by the model and not verified", a.summary]);
  }
  $("conv-about").replaceChildren(...about.map(([k, t]) => el("p", {}, `${k}: ${t}`)));
}

// -- findings, reports, device, settings ----------------------------------------------

async function loadDetails(again) {
  const key = JSON.stringify([S.view.finding_list, S.view.observations, S.view.session.status, S.view.budget.limit_usd, S.view.budget.limit_tokens]);
  if (S.details && S.detailKey === key && !again) { if (S.drawn !== S.page || S.finding) drawDetails(); return; }
  try {
    const r = await fetch("/api/details"), d = await r.json();
    if (!r.ok) throw new Error(d.error);
    S.details = d; S.detailKey = key;
    drawDetails();
  } catch (e) { if (!S.closed) toast(e.message || "Could not read the session.", true); }
}
const kv = (rows) => el("dl", { class: "kv" }, rows.filter(([, v]) => v != null && v !== "").flatMap(([k, v]) => [el("dt", {}, k), el("dd", {}, typeof v === "boolean" ? (v ? "yes" : "no") : String(v))]));
function keepOpen(box, nodes) {
  const open = new Set([...box.querySelectorAll("details[open]")].map((n) => n.dataset.id));
  nodes.forEach((n) => { if (open.has(n.dataset && n.dataset.id)) n.open = true; });
  box.replaceChildren(...nodes);
}

// Text with `code` in it, as the agents write commands.
const inline = (words) => String(words).split(/(`[^`\n]+`)/).map((t) => (t.length > 2 && t[0] === "`" && t.endsWith("`") ? el("code", {}, t.slice(1, -1)) : t));
const block = (title, by, ...body) => (body.flat().some((x) => x != null && x !== "") ? [el("h3", {}, title, by ? el("small", {}, by) : null), ...body.flat()] : []);
const para = (words) => (words ? el("p", {}, inline(words)) : null);
const steps = (items) => (items && items.length ? el("ol", {}, items.map((x) => el("li", {}, inline(x)))) : null);
const code = (words) => el("pre", { class: "code" }, words);
const AGENT = "written by the agent", TESTER = "written by the tester";

function evidenceLine(e) {
  const what = e.type === "invocation" ? e.tool + (e.summary ? `: ${e.summary}` : "") : e.type === "attachment" ? `file ${e.filename}${e.note ? `: ${e.note}` : ""}`
    : e.type === "exploit" ? `live attempt: ${e.title}` : e.type === "artifact" ? `recorded output (${e.kind})` : "no longer available";
  return el("li", {}, what, " ", el("small", {}, e.id + (e.intact ? "" : ", does not match its record")));
}
function findingBody(f, observations) {
  const now = (list) => (list || []).filter((x) => x.current !== false);
  const pocs = now(f.pocs), tries = now(f.exploits), seen = (f.observations || []).map((id) => observations.get(id)).filter(Boolean);
  const written = (f.reproduction || []).length || pocs.length;
  return el("div", { class: "body" },
    el("p", { class: "facts" }, [["State", f.state], ["Confidence", f.confidence], ["Severity", f.severity ? `${f.severity}, set by the tester` : f.suggested_severity ? `${f.suggested_severity}, suggested by the agent` : "not rated"],
      ["Review", f.review], ["CVSS", f.cvss], ["ID", f.id]].filter(([, v]) => v).map(([k, v]) => el("span", {}, el("small", {}, k + " "), v))),
    f.evidence_problem ? el("p", { class: "notice warn" }, `Evidence problem: ${f.evidence_problem}`) : null,
    block("What it is", AGENT, para(f.claim)),
    block("Where", "", para(f.component)),
    f.impact ? block("Impact", TESTER, para(f.impact)) : block("Impact", AGENT, para(f.agent_impact)),
    block("How to reproduce", AGENT, steps(f.reproduction)),
    pocs.flatMap((p) => block(`Proof of concept: ${p.title}`, TESTER, para(p.purpose), p.prerequisites ? para("Before you start: " + p.prerequisites) : null,
      code(p.steps), p.expected ? para("Expected: " + p.expected) : null, (p.results || []).map((r) => para(`Result (${r.outcome}): ${r.observed}`)))),
    block("How to confirm or rule it out", AGENT, para(f.validation)),
    written ? [] : block("How to reproduce", "", el("p", { class: "muted" }, "No step-by-step instructions were recorded for this finding. " + (S.view.active ? "You can ask the agent for them in the box below, or add" : "Add") + " your own with \"droidreaver session poc add\".")),
    tries.flatMap((x) => block(`Live test: ${(EXPLOIT[x.state] || [x.state])[0]}`, AGENT, para(x.title), para(x.claim), para("Method: " + x.technique))),
    f.exploit_status === "blocked" ? block("Why it was not tested live", AGENT, para(f.exploit_blocked_reason)) : [],
    (f.live_runs || []).flatMap((x) => block("Command that ran", `${x.tool}, ${new Date(x.ran_at).toLocaleString()}`, code(x.command))),
    (f.excerpts || []).flatMap((x) => block("Code", `${x.file}, lines ${x.start} to ${x.end}`, x.note ? para(x.note) : null, code(x.code))),
    seen.length ? block("What the agents saw", "", seen.map((o) => el("div", { class: "seen" }, el("b", {}, o.title), para(o.detail)))) : [],
    (f.supporting || []).length ? block("Evidence for it", "", el("ul", {}, f.supporting.map(evidenceLine))) : [],
    (f.refuting || []).length ? block("Evidence against it", "", el("ul", {}, f.refuting.map(evidenceLine))) : [],
    f.remediation ? block("How to fix it", TESTER, para(f.remediation)) : block("How to fix it", AGENT, para(f.agent_remediation)),
    f.severity_rationale ? block("Why this severity", TESTER, para(f.severity_rationale)) : block("Why this severity", AGENT, para(f.suggested_severity_rationale)));
}
function drawFindings(d) {
  const f = S.view.findings, observations = new Map(d.observations.map((o) => [o.id, o]));
  text("findings-lead", f.total ? `${f.total} recorded, ${f.unreviewed} not reviewed. Open one for the full description. Review them with "droidreaver session review".` : "Nothing recorded yet.");
  // The demo has no records behind its list; show what the live view has.
  const items = d.findings.length ? d.findings : (S.view.finding_list || []).map((x) => ({ ...x, exploit_status: x.exploit, exploit_blocked_reason: x.exploit_reason }));
  keepOpen($("finding-list"), items.map((x) => el("details", { class: "record", "data-id": x.id },
    el("summary", {}, severity(x), el("b", {}, x.title), outcome(x.exploit_status)), findingBody(x, observations))));
  if (S.finding) {
    const n = [...$("finding-list").children].find((x) => x.dataset.id === S.finding);
    if (n) { n.open = true; n.scrollIntoView({ block: "start" }); S.finding = null; }
  }
  keepOpen($("observation-list"), d.observations.length ? d.observations.map((o) => el("details", { class: "record", "data-id": o.id },
    el("summary", {}, el("b", {}, o.title), el("small", {}, label(o.actor))),
    el("div", { class: "body" }, block("Where", "", para(o.component)), block("Detail", AGENT, para(o.detail))))) : [el("p", { class: "lead" }, `${S.view.observations} recorded.`)]);
}

function drawReports(d) {
  text("report-lead", !d.formats.length ? "The demo has no records to report on." : S.view.active ? "The run is still going, so a report made now covers what has been recorded so far." : "Built from the session's records. No model is involved.");
  if (!$("formats").children.length) {
    $("formats").replaceChildren(...Object.entries(FORMATS).filter(([k]) => d.formats.includes(k)).map(([k, [name, note]]) =>
      el("button", { type: "button", onclick: () => makeReport(k, name) }, el("b", {}, "Download " + name), el("small", {}, note))));
  }
  $("redact").parentElement.hidden = !d.formats.length;
  $("earlier").replaceChildren(...(d.reports.length ? [el("h1", {}, "Reports made earlier"), ...d.reports.map((r) => el("div", { class: "card block made" },
    el("div", { class: "grow" }, el("b", {}, r.name), el("small", {}, [new Date(r.ts).toLocaleString(), r.redacted || r.audience === "client" ? "secrets masked" : "not masked"].join(", ")),
      r.path ? el("small", {}, `Saved at ${r.path}`) : null, r.password ? password(r.password) : null),
    r.id ? el("div", { class: "buttons" }, el("a", { class: "button", href: "/download/" + r.id, download: r.name }, "Download"), emailButton(r.id, r.name, !!r.password)) : null))] : []));
}
function password(words) {
  return el("p", { class: "password" }, "Password: ", el("code", {}, words), el("button", { type: "button", onclick: async () => {
    try { await navigator.clipboard.writeText(words); toast("Password copied"); } catch (e) { toast("Could not copy. Select the password instead.", true); } } }, "Copy"));
}
async function makeReport(format, name) {
  const buttons = [...$("formats").children], result = $("report-result");
  buttons.forEach((b) => { b.disabled = true; });
  result.replaceChildren(el("div", { class: "notice" }, `Making the ${name} report. A PDF can take a few seconds.`));
  try {
    const r = await post("report", { format, redact: $("redact").checked });
    const link = el("a", { class: "button", href: r.download, download: r.name }, "Download again");
    result.replaceChildren(el("div", { class: "card block made" }, el("div", { class: "grow" }, el("b", {}, r.name), el("small", {}, "Ready, and downloading now"), r.password ? password(r.password) : null),
      el("div", { class: "buttons" }, link, emailButton(r.download.split("/").pop(), r.name, !!r.password))));
    link.click();
    loadDetails(true);
  } catch (e) { result.replaceChildren(el("div", { class: "notice warn" }, e.message)); }
  buttons.forEach((b) => { b.disabled = false; });
}

// -- email: a draft for your own mail program, or the system's share window ----------------

function emailButton(ref, name, locked) { return el("button", { type: "button", onclick: () => openEmail(ref, name, locked) }, "Email"); }
function openEmail(ref, name, locked) {
  S.mail = { ref, name, locked, file: null };
  text("mail-file", `Attached: ${name}`);
  text("mail-note", locked ? "The password is not in the email. Send it another way, for example by phone or chat." : "This report has no password, so anyone who gets the email can read it.");
  $("mail-subject").value = `Security assessment report: ${S.view.session.package}`;
  $("mail-share").hidden = true;
  $("mail").showModal();
  // Sharing has to start from a click with the file already at hand, so fetch it now.
  if (navigator.canShare) {
    const mine = S.mail;
    fetch("/download/" + ref).then((r) => (r.ok ? r.blob() : Promise.reject())).then((b) => {
      const file = new File([b], name, { type: b.type.split(";")[0] });
      if (S.mail === mine && navigator.canShare({ files: [file] })) { mine.file = file; $("mail-share").hidden = false; }
    }).catch(() => { /* the draft still works */ });
  }
}
async function emailDraft() {
  try {
    const r = await post("email", { ref: S.mail.ref, locked: S.mail.locked, to: $("mail-to").value, subject: $("mail-subject").value });
    el("a", { href: r.download, download: r.name }).click();
    $("mail").close();
    toast("Draft downloaded. Open it to check and send it from your mail program.");
  } catch (e) { text("mail-note", e.message); }
}
async function shareReport() {
  try { await navigator.share({ files: [S.mail.file], title: $("mail-subject").value }); $("mail").close(); } catch (e) { if (e.name !== "AbortError") text("mail-note", "Sharing did not work here. Use the email draft instead."); }
}
function drawDevice(d) {
  const serials = S.view.session.devices || [];
  if (!serials.length) return $("devices").replaceChildren(el("p", { class: "lead" }, "No device is in scope. This run analyses the APK only."));
  $("devices").replaceChildren(...serials.map((serial) => {
    const dev = d.devices.find((x) => x.serial === serial) || { data: {}, warnings: [] }, i = dev.data.identity || {}, app = dev.data.app || {}, root = dev.data.root || {};
    const known = Object.keys(dev.data).length > 0;
    return el("div", { class: "card block" }, el("h2", {}, icon("phone"), serial),
      known ? kv([["Model", [i.manufacturer, i.model].filter(Boolean).join(" ")], ["Type", i.emulator ? "Emulator" : "Physical device"], ["Android", i.android && `${i.android} (API ${i.sdk || "?"})`],
        ["Security patch", i.security_patch], ["ABI", i.abi], ["Root", root.available ? `Yes, ${root.how}` : "No"], ["Frida server", dev.data.frida_server_running ? "Running" : "Not running"],
        ["App installed", app.installed && `${app.package} ${app.version_name || ""}`], ["Same APK as in scope", app.matches_scope === null ? "Unknown" : app.matches_scope], ["App debuggable", app.debuggable],
        ["Available methods", (dev.data.methods || []).filter((m) => m.status === "available").map((m) => m.id).join(", ")], ["Probed", dev.probed_at && new Date(dev.probed_at).toLocaleString()]])
        : el("p", { class: "empty" }, "In scope. Details appear after the capability probe at the start of a run."),
      dev.warnings.map((w) => el("p", { class: "empty" }, "Warning: " + w)));
  }));
}
function drawSettings(d) {
  const v = S.view, run = v.run || {}, s = d.scope, many = (x) => (x && x.length ? x.join(", ") : "none");
  const group = (title, rows) => el("div", { class: "card block" }, el("h2", {}, title), kv(rows));
  $("settings").replaceChildren(
    group("Run", [["Session", v.session.id], ["Depth", cap(v.session.depth)], ["Provider", run.provider], ["Model", run.model], ["Orchestrator step limit", run.max_steps || "none"],
      ["Budget", num(v.budget.limit_usd) != null ? usd(v.budget.limit_usd) : v.budget.limit_tokens ? count(v.budget.limit_tokens) + " tokens" : "none"]]),
    ...(s.package_name ? [group("Scope", [["Package", s.package_name], ["Other packages", many(s.permitted_packages)], ["APK SHA-256", s.apk_sha256], ["Devices", many(s.permitted_devices)],
      ["Network", s.network], ["Hosts", many(s.lab_hosts)], ["Excluded", many(s.exclusions)], ["Lab auto mode", !!s.lab_auto], ["Agent may request tool installs", !!s.allow_tool_install],
      ["Authorized by", s.authorized_by], ["Authorization note", s.authorization_note], ["Confirmed", s.confirmed_at && new Date(s.confirmed_at).toLocaleString()]])] : []),
    el("p", { class: "lead" }, `To change the budget: droidreaver session budget ${v.session.id}`));
}
function drawDetails() { S.drawn = S.page; ({ findings: drawFindings, reports: drawReports, device: drawDevice, settings: drawSettings }[S.page] || (() => {}))(S.details); }

// -- frame: top bar, approvals, notices, composer ----------------------------------------

const cards = new Map();
function drawApprovals() {
  const box = $("approvals"), waiting = new Set(S.view.approvals.map((a) => a.id));
  for (const [id, n] of cards) if (!waiting.has(id)) { n.remove(); cards.delete(id); }
  for (const a of S.view.approvals) {
    if (cards.has(a.id)) continue;
    const decide = (name) => async () => { buttons.forEach((b) => { b.disabled = true; }); if (!(await act(name, { id: a.id }))) buttons.forEach((b) => { b.disabled = false; }); };
    const buttons = [el("button", { type: "button", class: "approve", onclick: decide("approve") }, "Approve once"), el("button", { type: "button", onclick: decide("deny") }, "Deny")];
    // A card that slides under the pointer must not catch a click meant for the one before it.
    buttons.forEach((b) => { b.disabled = true; });
    setTimeout(() => buttons.forEach((b) => { b.disabled = false; }), 700);
    const n = el("div", { class: "approval" }, icon("warn"), el("div", { class: "grow" }, el("b", {}, `Approval needed: ${a.tool}` + (a.device ? ` on ${a.device}` : "")), el("pre", {}, a.preview || "No preview.")), el("div", { class: "buttons" }, buttons));
    cards.set(a.id, n);
    box.append(n);
  }
}
function drawFrame() {
  const v = S.view, s = v.session, run = v.run || {}, n = v.approvals.length;
  text("session-status", v.idle ? "Waiting for your message" : v.active ? "Active session" : cap(s.status));
  text("session-id", s.id);
  $("session-dot").className = "dot " + (v.active || s.status === "completed" ? "good" : s.status === "failed" ? "bad" : "warn");
  text("target", s.package); $("target").title = s.package;
  text("device", (s.devices || []).join(", ") || "none, static analysis");
  text("model", run.model ? `${run.provider}/${run.model}` : "no run yet"); $("model").title = run.model || "";
  $("pause").disabled = S.closed || s.status !== "running";
  $("stop").disabled = S.closed || !["running", "paused"].includes(s.status);
  document.title = (n ? `(${n}) approval needed, ` : "") + s.package + " - DroidReaver";
  const notes = [];
  if (S.closed) notes.push([`This dashboard has closed; the page shows its last state. Open it again with: droidreaver session dashboard ${s.id === "demo" ? "" : s.id}`, true]);
  if (v.approved_text) notes.push([v.approved_text]);
  if (!v.active && !S.closed && run.model) notes.push([run.reason && run.reason !== "finished" ? `The run stopped: ${v.stop_text}.` : "The run has ended.", run.reason && run.reason !== "finished"]);
  $("notices").replaceChildren(...notes.map(([t, w]) => el("div", { class: "notice" + (w ? " warn" : "") }, t)));
  const to = $("to"), have = [...to.options].map((o) => o.value + o.text).join(), want = v.agents.map((a) => a.id + a.label).join();
  if (have !== want) { const keep = to.value; to.replaceChildren(...v.agents.map((a) => el("option", { value: a.id }, a.label))); to.value = v.agents.some((a) => a.id === keep) ? keep : "root"; }
  drawApprovals();
}
function tick() {
  if (!S.view) return;
  text("t-elapsed", duration(elapsedNow()));
  if (S.view.in_flight && S.page === "dashboard") drawInFlight();
}

// -- pages and live updates -----------------------------------------------------------------

function drawPage() {
  if (S.page === "dashboard") drawDashboard();
  else if (S.page === "agents") drawAgents();
  else loadDetails();
}
function route() {
  const [, page, arg] = location.hash.split("/");
  S.page = document.getElementById("page-" + page) ? page : "dashboard";
  if (S.page === "agents" && arg) S.agent = decodeURIComponent(arg);
  if (S.page === "findings") S.finding = arg || null;
  document.querySelectorAll(".page").forEach((p) => { p.hidden = p.id !== "page-" + S.page; });
  document.querySelectorAll(".nav").forEach((a) => { if (a.dataset.page === S.page) a.setAttribute("aria-current", "page"); else a.removeAttribute("aria-current"); });
  if (!S.view) return;
  if (S.page === "agents") openConversation();
  drawPage();
}

function receive(msg) {
  if (msg.reset) { S.streams = {}; S.told = new Set(); $("feed").replaceChildren(); }
  S.view = msg.view; S.elapsed = msg.elapsed_s; S.at = Date.now();
  for (const [id, entries] of Object.entries(msg.entries)) (S.streams[id] = S.streams[id] || []).push(...entries);
  const added = Object.entries(msg.entries).flatMap(([id, entries]) => entries.map((e) => ({ ...e, stream: id }))).sort((x, y) => x.seq - y.seq);
  // One message to every agent is filed under each of them: list it once.
  const once = added.filter((e) => e.kind !== "user" || (!S.told.has(e.seq) && S.told.add(e.seq)));
  addToFeed(once);
  drawFrame();
  if (S.page === "agents") {
    if (msg.reset) openConversation();
    else appendMessages((S.agent === "everyone" ? once : added).filter((e) => shown().includes(e.stream)));
  }
  drawPage();
  tick();
}

function serverState(words, tone) { text("server-state", words); $("server").querySelector(".dot").className = "dot " + tone; }
function closed() { S.closed = true; serverState("Closed", "bad"); if (S.view) { drawFrame(); drawPage(); } }
function connect() {
  const es = new EventSource("/api/stream");
  es.onopen = () => serverState("Server online", "good");
  es.onmessage = (e) => receive(JSON.parse(e.data));
  es.addEventListener("closed", () => { es.close(); closed(); });
  // The browser retries by itself unless the server refused it (a new run has a new key).
  es.onerror = () => { if (es.readyState === EventSource.CLOSED) closed(); else serverState("Reconnecting", "warn"); };
}

document.querySelectorAll("[data-icon]").forEach((n) => n.append(icon(n.dataset.icon)));
text("server-url", location.origin);
try { document.documentElement.dataset.theme = localStorage.getItem("droidreaver-theme") || "dark"; } catch (e) { /* storage is off */ }
$("theme").onclick = () => {
  const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
  document.documentElement.dataset.theme = t;
  try { localStorage.setItem("droidreaver-theme", t); } catch (e) { /* storage is off */ }
};
$("mail-cancel").onclick = () => $("mail").close();
$("mail-draft").onclick = emailDraft;
$("mail-share").onclick = shareReport;
$("pause").onclick = () => act("pause");
$("stop").onclick = () => $("confirm").showModal();
$("stop-no").onclick = () => $("confirm").close();
$("stop-yes").onclick = () => { $("confirm").close(); act("stop"); };
async function send() {
  const box = $("message"), words = box.value.trim();
  if (words && !box.readOnly) { box.readOnly = true; if (await act("message", { target: $("to").value, text: words })) box.value = ""; box.readOnly = false; }
}
$("composer").onsubmit = (e) => { e.preventDefault(); send(); };
$("message").onkeydown = (e) => { if (e.key === "Enter" && !e.shiftKey && !e.isComposing) { e.preventDefault(); send(); } };
window.addEventListener("hashchange", route);
window.addEventListener("resize", () => { if (S.view && S.page === "dashboard") chart(S.view); });
setInterval(tick, 1000);
route();
connect();
