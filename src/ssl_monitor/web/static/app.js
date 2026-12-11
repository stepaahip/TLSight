// SSL Expiry Monitor UI. Data from GET /api/endpoints; every action is a request to the
// worker: POST/PATCH/DELETE → 202 {request_id} → poll GET /api/requests/<id> (architecture §5).
// DOM is built with textContent only (no innerHTML): certificate data is untrusted.
"use strict";

const HEADERS = { "X-Requested-By": "ssl-monitor", "Content-Type": "application/json" };
const POLL_MS = 500;
const ACTION_TIMEOUT_MS = 30000;   // D41
const REFRESH_MS = 60000;          // D41
const MAX_IPS_SHOWN = 3;           // D39
const IMPORT_CHUNK_ROWS = 20;      // ipc.MAX_IMPORT_ROWS
const IMPORT_CHUNK_BYTES = 3000;   // JSON body per chunk; the request file is capped at 4 KiB
const WATCH_MS = 3000;             // refresh while imported endpoints wait for their first check
const MAX_LISTED_ERRORS = 10;

let allEndpoints = [];
const pending = new Map();         // endpoint id → "working…" label
const watched = new Set();         // imported endpoint ids without a first check yet
let watchStats = { ok: 0, failed: [], fresh: [] };  // fresh: failures not shown yet
let importing = false;
let sortKey = localStorage.getItem("sortKey") || "";
let sortDir = localStorage.getItem("sortDir") === "desc" ? -1 : 1;

const $ = (id) => document.getElementById(id);

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) {
    if (key === "class") node.className = value;
    else if (key === "text") node.textContent = value;
    else if (key === "dataset") Object.assign(node.dataset, value);
    else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
    else if (value === true) node.setAttribute(key, "");
    else if (value !== false && value !== null && value !== undefined) node.setAttribute(key, value);
  }
  for (const child of children) {
    if (child !== null && child !== undefined) node.append(child);
  }
  return node;
}

// -- messages --------------------------------------------------------------------------

// Messages close by themselves: successes after 5 s, errors after 15 s.
const MESSAGE_MS = { ok: 5000, error: 15000 };
let messageTimer = null;

function hideMessage() {
  clearTimeout(messageTimer);
  messageTimer = null;
  $("message").hidden = true;
}

function showMessage(text, isError = false) {
  $("messageText").textContent = text;
  $("message").classList.toggle("error", isError);
  $("message").hidden = false;
  clearTimeout(messageTimer);
  messageTimer = setTimeout(hideMessage, isError ? MESSAGE_MS.error : MESSAGE_MS.ok);
}
$("messageClose").addEventListener("click", hideMessage);

// Distinguished names have no spaces after commas; allow a line break after each comma.
function dnNode(text) {
  const span = el("span", { class: "dn" });
  (text || "").split(",").forEach((part, i, parts) => {
    span.append(i < parts.length - 1 ? `${part},` : part);
    if (i < parts.length - 1) span.append(document.createElement("wbr"));
  });
  return span;
}

// -- API -------------------------------------------------------------------------------

async function loadEndpoints() {
  try {
    const r = await fetch("/api/endpoints", { cache: "no-store" });
    const data = await r.json();
    if (!r.ok) {
      $("statusText").textContent = data.error || `error ${r.status}`;
      return;
    }
    allEndpoints = data.endpoints || [];
    reportWatched();
    const w = data.worker;
    $("workerText").textContent = w && w.last_cycle_finished_at
      ? `Last cycle (UTC): ${fmtTs(w.last_cycle_finished_at)}` : "";
    render();
  } catch (e) {
    $("statusText").textContent = "cannot reach the server";
  }
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// Returns the worker's result, or {status: "timeout"} / {status: "http", error}.
async function workerAction(method, url, body) {
  let r;
  try {
    r = await fetch(url, { method, headers: HEADERS, body: body ? JSON.stringify(body) : undefined });
  } catch (e) {
    return { status: "http", error: "cannot reach the server" };
  }
  const data = await r.json().catch(() => ({}));
  if (r.status !== 202 || !data.request_id) {
    return { status: "http", error: data.error || `HTTP ${r.status}` };
  }
  const deadline = Date.now() + ACTION_TIMEOUT_MS;
  while (Date.now() < deadline) {
    await sleep(POLL_MS);
    let p;
    try {
      p = await fetch(`/api/requests/${data.request_id}`, { cache: "no-store" });
    } catch (e) {
      continue;
    }
    if (p.status === 202) continue;
    const result = await p.json().catch(() => ({}));
    if (!p.ok) return { status: "http", error: result.error || `HTTP ${p.status}` };
    return result;
  }
  return { status: "timeout", error: "worker did not answer" };
}

function failureText(result) {
  return result.error || result.status;
}

// -- formatting ------------------------------------------------------------------------

// "2026-12-08T02:28:33Z" → "2026-12-08 02:28:33" (UTC, D24)
function fmtTs(iso) {
  return iso ? iso.replace("T", " ").replace("Z", "") : "";
}

function target(ep) {
  return `${ep.host}:${ep.port}${ep.connect_ip ? ` via ${ep.connect_ip}` : ""}`;
}

function daysValue(ep) {
  return ep.last_ok && ep.days_left !== null && ep.days_left !== undefined ? ep.days_left : null;
}

function ipSortValue(ep) {
  return ep.connect_ip || ep.connected_ip || (ep.resolved_ips && ep.resolved_ips[0]) || "";
}

function ipCell(ep) {
  if (ep.connect_ip) {
    return el("td", { class: "nowrap", title: "set manually" }, ep.connect_ip);
  }
  const ips = ep.resolved_ips || [];
  if (!ips.length) return el("td", { class: "muted" }, "—");
  const box = el("div", { class: "ips", title: `Resolved by DNS:\n${ips.join("\n")}` });
  ips.slice(0, MAX_IPS_SHOWN).forEach((ip) => {
    const used = ip === ep.connected_ip;
    box.append(el("span", { class: used ? "used" : "", title: used ? "checked via this address" : null }, ip));
  });
  if (ips.length > MAX_IPS_SHOWN) {
    box.append(el("span", { class: "more", title: ips.join("\n") }, `+${ips.length - MAX_IPS_SHOWN}`));
  }
  return el("td", { class: "nowrap" }, box);
}

// -- search and sorting (D26) ----------------------------------------------------------

const collator = new Intl.Collator(undefined, { numeric: true, sensitivity: "base" });
const sorters = {
  host: (a, b) => collator.compare(a.host, b.host),
  port: (a, b) => a.port - b.port,
  connect_ip: (a, b) => collator.compare(ipSortValue(a), ipSortValue(b)),
  days: (a, b) => daysValue(a) - daysValue(b),
};
const emptyLast = {
  connect_ip: (ep) => !ipSortValue(ep),
  days: (ep) => daysValue(ep) === null,
};

function visibleEndpoints() {
  const q = $("searchInput").value.trim().toLowerCase();
  let items = allEndpoints;
  if (q) {
    items = items.filter((ep) =>
      [ep.host, ep.connect_ip, String(ep.port), ep.subject, ep.issuer, ep.last_error,
        ...(ep.resolved_ips || [])]
        .some((v) => (v || "").toLowerCase().includes(q)));
  }
  items = [...items];
  if (sortKey && sorters[sortKey]) {
    const isEmpty = emptyLast[sortKey] || (() => false);
    items.sort((a, b) => {
      const ea = isEmpty(a), eb = isEmpty(b);
      if (ea || eb) return ea === eb ? a.id - b.id : (ea ? 1 : -1);
      return sortDir * sorters[sortKey](a, b) || a.id - b.id;
    });
  }
  return items;
}

// -- rendering -------------------------------------------------------------------------

function renderRow(ep, index) {
  const busy = pending.has(ep.id);
  const failed = ep.last_ok === false;

  let daysCell;
  if (failed) {
    daysCell = el("td", {}, el("span", { class: "warn", title: ep.last_error || "check failed", "aria-label": "check failed" }, "⚠"));
  } else {
    daysCell = el("td", {}, daysValue(ep) === null ? "" : String(daysValue(ep)));
  }

  const toggle = el("div", { class: "toggle", role: "group", "aria-label": "Enabled" },
    el("button", {
      type: "button", class: "btn btn-sm btn-on", "aria-pressed": String(ep.enabled),
      disabled: busy, onclick: () => { if (!ep.enabled) setEnabled(ep, true); },
    }, "On"),
    el("button", {
      type: "button", class: "btn btn-sm btn-off", "aria-pressed": String(!ep.enabled),
      disabled: busy, onclick: () => { if (ep.enabled) setEnabled(ep, false); },
    }, "Off"));

  const actions = el("div", { class: "actions" },
    el("button", {
      type: "button", class: "btn btn-sm btn-outline", disabled: busy || !ep.enabled,
      title: ep.enabled ? null : "endpoint is disabled", onclick: () => runCheck(ep),
    }, "Run"),
    el("button", { type: "button", class: "btn btn-sm btn-danger", disabled: busy, onclick: () => deleteEndpoint(ep) }, "Delete"),
    busy ? el("span", { class: "working" }, pending.get(ep.id)) : null);

  return el("tr", { dataset: { id: ep.id }, class: ep.enabled ? "" : "row-off" },
    el("td", {}, String(index + 1)),
    el("td", { class: "nowrap" }, el("code", {}, ep.host)),
    el("td", {}, String(ep.port)),
    ipCell(ep),
    daysCell,
    el("td", { class: "nowrap" }, fmtTs(ep.last_checked_at)),
    el("td", { class: "small" }, failed ? el("span", { class: "error-text" }, ep.last_error || "") : dnNode(ep.subject)),
    el("td", { class: "small" }, failed ? "" : dnNode(ep.issuer)),
    el("td", {}, toggle),
    el("td", {}, actions));
}

function render() {
  const items = visibleEndpoints();
  $("tbody").replaceChildren(...items.map(renderRow));
  $("emptyText").hidden = items.length > 0 || allEndpoints.length === 0;
  const total = allEndpoints.length;
  $("statusText").textContent =
    items.length === total ? `Endpoints: ${total}` : `Endpoints: ${items.length} of ${total}`;
  document.querySelectorAll(".sort-btn").forEach((btn) => {
    const active = btn.dataset.sort === sortKey;
    btn.dataset.dir = active ? (sortDir === 1 ? "asc" : "desc") : "";
    btn.setAttribute("aria-sort", active ? (sortDir === 1 ? "ascending" : "descending") : "none");
  });
}

// Highlights a row; returns its visible row number (or null).
function highlightRow(id) {
  const tr = document.querySelector(`#tbody tr[data-id="${Number(id)}"]`);
  if (!tr) return null;
  tr.scrollIntoView({ behavior: "smooth", block: "center" });
  tr.classList.add("highlight");
  setTimeout(() => tr.classList.remove("highlight"), 4000);
  return tr.firstElementChild.textContent;
}

// -- actions ---------------------------------------------------------------------------

async function withRow(ep, label, fn) {
  pending.set(ep.id, label);
  render();
  try {
    return await fn();
  } finally {
    pending.delete(ep.id);
    await loadEndpoints();
  }
}

async function addEndpoint(event) {
  event.preventDefault();
  const host = $("hostInput").value.trim();
  const portText = $("portInput").value.trim();
  const connectIp = $("ipInput").value.trim();
  if (!host) return;
  const port = portText ? Number(portText) : 443;
  if (!Number.isInteger(port)) {
    showMessage("Port must be a number.", true);
    return;
  }
  const body = { host, port };
  if (connectIp) body.connect_ip = connectIp;

  $("addBtn").disabled = true;
  $("addBtn").textContent = "Adding…";
  let result;
  try {
    result = await workerAction("POST", "/api/endpoints", body);
  } finally {
    $("addBtn").disabled = false;
    $("addBtn").textContent = "Add";
  }

  if (result.status === "ok" || result.status === "exists") {
    $("searchInput").value = "";  // make sure the row is visible
    await loadEndpoints();
    const id = result.data.endpoint_id;
    const row = highlightRow(id);
    const ep = allEndpoints.find((e) => e.id === id);
    const name = ep ? target(ep) : `${host}:${port}`;
    if (result.status === "exists") {
      showMessage(`${name} is already monitored${row ? ` (row ${row})` : ""}.`);
      return;
    }
    $("hostInput").value = "";
    $("ipInput").value = "";
    if (ep && ep.last_ok === false) {
      showMessage(`Added ${name}${row ? ` (row ${row})` : ""}, but the check failed:\n${ep.last_error}`, true);
    } else {
      showMessage(`Added ${name}${row ? ` (row ${row})` : ""}.`);
    }
    return;
  }
  showMessage(`Cannot add ${host}:${port}: ${failureText(result)}`, true);
}

// -- CSV import / export (D43) ---------------------------------------------------------

// Parses the file text. Returns {rows: [{line, body}], errors: [{line, text}]}.
function parseCsv(text, maxRows) {
  const rows = [], errors = [];
  let first = true;
  text.replace(/^\uFEFF/, "").split(/\r?\n/).forEach((raw, i) => {
    const line = raw.trim();
    if (!line || line.startsWith("#")) return;
    const fields = line.split(line.includes(";") ? ";" : ",").map((f) => f.trim());
    const isHeader = first && fields[0].toLowerCase() === "host";
    first = false;
    if (isHeader) return;
    const fail = (text) => errors.push({ line: i + 1, text });
    if (fields.length > 3) { fail("more than 3 fields"); return; }
    const [host, portText = "", ip = ""] = fields;
    if (!host) { fail("host is empty"); return; }
    if (portText && !/^\d{1,5}$/.test(portText)) { fail("port is not a number"); return; }
    const body = { host, port: portText ? Number(portText) : 443 };
    if (ip) body.connect_ip = ip;
    rows.push({ line: i + 1, body });
  });
  if (rows.length > maxRows) {
    return { rows: [], errors: [{ line: 0, text: `the file has ${rows.length} rows, at most ${maxRows} are allowed` }] };
  }
  return { rows, errors };
}

function chunks(rows) {
  const out = [];
  let current = [];
  for (const row of rows) {
    const next = [...current, row];
    const size = JSON.stringify({ rows: next.map((r) => r.body) }).length;
    if (current.length && (next.length > IMPORT_CHUNK_ROWS || size > IMPORT_CHUNK_BYTES)) {
      out.push(current);
      current = [row];
    } else {
      current = next;
    }
  }
  if (current.length) out.push(current);
  return out;
}

// "\nTitle:\nline1\nline2\n… and N more" (at most MAX_LISTED_ERRORS lines), or "".
function listErrors(title, errors) {
  if (!errors.length) return "";
  const shown = errors.slice(0, MAX_LISTED_ERRORS).join("\n");
  const more = errors.length > MAX_LISTED_ERRORS ? `\n… and ${errors.length - MAX_LISTED_ERRORS} more` : "";
  return `\n${title}:\n${shown}${more}`;
}

async function importCsv(file) {
  const btn = $("importBtn");
  const maxRows = Number(btn.dataset.maxRows), maxBytes = Number(btn.dataset.maxBytes);
  if (file.size > maxBytes) {
    showMessage(`Cannot import ${file.name}: the file is larger than ${maxBytes / 1024} KiB.`, true);
    return;
  }
  const { rows, errors } = parseCsv(await file.text(), maxRows);
  const lines = () => errors.sort((a, b) => a.line - b.line)
    .map((e) => (e.line ? `line ${e.line}: ${e.text}` : e.text));
  if (!rows.length) {
    showMessage(`Nothing imported from ${file.name}.${listErrors("Errors", lines())}`, true);
    return;
  }
  btn.disabled = true;
  importing = true;
  watchStats = { ok: 0, failed: [], fresh: [] };
  let added = 0, exists = 0, done = 0;
  try {
    for (const chunk of chunks(rows)) {
      btn.textContent = `Importing… ${done}/${rows.length}`;
      let result;
      for (let attempt = 0; attempt < 5; attempt++) {
        result = await workerAction("POST", "/api/endpoints/import", { rows: chunk.map((r) => r.body) });
        if (!(result.status === "http" && /too many pending/.test(result.error))) break;
        await sleep(1000);  // queue full (429): wait and send the chunk again
      }
      if (result.status === "ok") {
        added += result.data.added.length;
        exists += result.data.exists;
        result.data.added.forEach((id) => watched.add(id));
        result.data.failed.forEach((f) => errors.push({ line: chunk[f.index].line, text: f.error }));
      } else {
        chunk.forEach((r) => errors.push({ line: r.line, text: failureText(result) }));
      }
      done += chunk.length;
    }
    await loadEndpoints();
  } finally {
    importing = false;
    btn.disabled = false;
    btn.textContent = "Import CSV";
  }
  let text = `Imported ${file.name}: ${added} added, ${exists} already monitored, ` +
    `${errors.length} not imported.${listErrors("Not imported", lines())}`;
  if (added && !watched.size) {
    text += `\n${checksDone()}`;            // all checks finished during the import
  } else if (added) {
    text += "\nNew endpoints are being checked in the background." +
      listErrors("Check failed so far", watchStats.fresh);
  }
  watchStats.fresh = [];
  showMessage(text, errors.length > 0 || watchStats.failed.length > 0);
}

function checksDone() {
  const { ok, failed } = watchStats;
  return `Background checks of imported endpoints finished: ${ok} ok, ${failed.length} failed.` +
    listErrors("Check failed", failed);
}

// After an import: reports failed first checks as they arrive, then a summary.
function reportWatched() {
  if (!watched.size) return;
  const byId = new Map(allEndpoints.map((ep) => [ep.id, ep]));
  for (const id of [...watched]) {
    const ep = byId.get(id);
    if (!ep) { watched.delete(id); continue; }          // deleted meanwhile
    if (!ep.last_checked_at) continue;
    watched.delete(id);
    if (ep.last_ok === false) {
      const text = `${target(ep)}: ${ep.last_error}`;
      watchStats.failed.push(text);
      watchStats.fresh.push(text);
    } else {
      watchStats.ok += 1;
    }
  }
  if (importing) return;                                 // the import summary reports them
  if (!watched.size) {
    showMessage(checksDone(), watchStats.failed.length > 0);
  } else if (watchStats.fresh.length) {
    showMessage(listErrors("Check failed", watchStats.fresh).trim(), true);
  }
  watchStats.fresh = [];
}

async function runCheck(ep) {
  const result = await withRow(ep, "checking…", () =>
    workerAction("POST", `/api/endpoints/${ep.id}/check`));
  if (result.status !== "ok") {
    showMessage(`Check of ${target(ep)} was not run: ${failureText(result)}`, true);
    return;
  }
  const fresh = allEndpoints.find((e) => e.id === ep.id);
  if (fresh && fresh.last_ok === false) {
    showMessage(`Check failed for ${target(ep)}:\n${fresh.last_error}`, true);
  }
}

async function setEnabled(ep, enabled) {
  const result = await withRow(ep, enabled ? "enabling…" : "disabling…", () =>
    workerAction("PATCH", `/api/endpoints/${ep.id}`, { enabled }));
  if (result.status !== "ok") {
    showMessage(`Cannot ${enabled ? "enable" : "disable"} ${target(ep)}: ${failureText(result)}`, true);
  }
}

async function deleteEndpoint(ep) {
  if (!confirm(`Delete ${target(ep)} and ALL its history?`)) return;
  const result = await withRow(ep, "deleting…", () =>
    workerAction("DELETE", `/api/endpoints/${ep.id}`));
  if (result.status !== "ok" && result.status !== "not_found") {
    showMessage(`Cannot delete ${target(ep)}: ${failureText(result)}`, true);
  }
}

async function sendTestEmail() {
  const btn = $("testEmailBtn");
  btn.disabled = true;
  btn.textContent = "Sending…";
  try {
    const result = await workerAction("POST", "/api/test-email");
    if (result.status === "ok") {
      showMessage(`Test email sent to ${result.data.recipients.join(", ")}.`);
    } else {
      showMessage(`Test email failed: ${failureText(result)}`, true);
    }
  } finally {
    btn.disabled = false;
    btn.textContent = "Send test email";
  }
}

// -- wiring ----------------------------------------------------------------------------

document.querySelectorAll(".sort-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    const key = btn.dataset.sort;
    if (sortKey === key) {
      sortDir = -sortDir;
    } else {
      sortKey = key;
      sortDir = 1;
    }
    localStorage.setItem("sortKey", sortKey);
    localStorage.setItem("sortDir", sortDir === 1 ? "asc" : "desc");
    render();
  });
});
$("searchInput").addEventListener("input", render);
$("addForm").addEventListener("submit", addEndpoint);
$("testEmailBtn").addEventListener("click", sendTestEmail);
$("importBtn").addEventListener("click", () => $("importFile").click());
$("importFile").addEventListener("change", (event) => {
  const file = event.target.files[0];
  event.target.value = "";  // the same file can be chosen again
  if (file) importCsv(file);
});

const toTop = $("toTop");
window.addEventListener("scroll", () => {
  toTop.classList.toggle("show", window.scrollY > 300);
}, { passive: true });
toTop.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));

// Faster refresh while imported endpoints wait for their first check (D43).
setInterval(() => {
  if (watched.size && !document.hidden && pending.size === 0) loadEndpoints();
}, WATCH_MS);

// Auto-refresh (D41); skipped while the tab is hidden or an action is running.
setInterval(() => {
  if (!document.hidden && pending.size === 0) loadEndpoints();
}, REFRESH_MS);

loadEndpoints();
