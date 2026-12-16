// TLSight UI. Data from GET /api/endpoints; every action is a request to the
// worker: POST/PATCH/DELETE → 202 {request_id} → poll GET /api/requests/<id> (architecture, "Request files").
// DOM is built with textContent only (no innerHTML): certificate data is untrusted.
"use strict";

const REFRESH_MS = 60000;
const MAX_IPS_SHOWN = 3;
const IMPORT_CHUNK_ROWS = 20;      // ipc.MAX_IMPORT_ROWS
const IMPORT_CHUNK_BYTES = 3000;   // JSON body per chunk; the request file is capped at 4 KiB
const WATCH_MS = 3000;             // refresh while imported endpoints wait for their first check
const MAX_LISTED_ERRORS = 10;
const BULK_CHUNK_IDS = 100;        // ipc.MAX_BULK_IDS
const BULK_CHUNK_BYTES = 3000;     // JSON body per chunk; the request file is capped at 4 KiB

let allEndpoints = [];
const pending = new Map();         // endpoint id → "working…" label
const watched = new Set();         // imported endpoint ids without a first check yet
let watchStats = { ok: 0, failed: [], fresh: [] };  // fresh: failures not shown yet
let importing = false;
const selected = new Set();        // endpoint ids ticked in the table
const rechecks = new Map();        // queued check: endpoint id → last_checked_at before it
let recheckStats = { ok: 0, failed: [] };
let sortKey = localStorage.getItem("sortKey") || "";
let sortDir = localStorage.getItem("sortDir") === "desc" ? -1 : 1;

// -- API -------------------------------------------------------------------------------

// Two lines: the last cycle, then the next one (or that one is running now).
function cycleText(w) {
  if (!w) return "";
  const lines = [];
  if (w.last_cycle_finished_at) lines.push(`Last cycle (UTC): ${fmtTs(w.last_cycle_finished_at)}`);
  if (w.last_cycle_started_at && !w.last_cycle_finished_at) lines.push("Cycle running now");
  else if (w.next_cycle_at) lines.push(`Next cycle (UTC): ${fmtTs(w.next_cycle_at)}`);
  return lines.join("\n");
}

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
    reportRechecked();
    const w = data.worker;
    showWorkerHealth(w);
    // A cycle over no endpoints is not worth a time: say there are no checks yet.
    const checked = allEndpoints.some((ep) => ep.last_checked_at);
    $("workerText").textContent = !checked ? "No checks yet" : cycleText(w);
    render();
  } catch (e) {
    $("statusText").textContent = "cannot reach the server";
  }
}

function failureText(result) {
  return result.error || result.status;
}

// -- formatting ------------------------------------------------------------------------

function target(ep) {
  return `${ep.host}:${ep.port}${ep.connect_ip ? ` via ${ep.connect_ip}` : ""}`;
}

function daysValue(ep) {
  return ep.last_ok && ep.days_left !== null && ep.days_left !== undefined ? ep.days_left : null;
}

// Trust status of the last check: ✓ trusted, ✗ not trusted, ? verification failed.
const TRUST = {
  trusted: { mark: "✓", cls: "trust-ok", label: "Trusted" },
  untrusted: { mark: "✗", cls: "trust-bad", label: "Not trusted" },
  hostname_mismatch: { mark: "✗", cls: "trust-bad", label: "Hostname mismatch" },
  error: { mark: "?", cls: "trust-unknown", label: "Trust not verified" },
};

// With a custom CA a trusted endpoint shows a green gear instead of ✓.
function trustMark(ep) {
  const t = ep.last_ok ? TRUST[ep.trust_status] : null;
  if (!t) return null;
  const custom = ep.trust_custom_ca;
  const mark = custom && ep.trust_status === "trusted" ? "⚙" : t.mark;
  const label = custom ? `${t.label} (custom CA)` : t.label;
  const title = ep.trust_reason ? `${label}: ${ep.trust_reason}` : label;
  return el("span", { class: `trust ${t.cls}`, title, "aria-label": title }, mark);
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
    box.append(used
      ? el("span", { class: "used" }, el("span", { title: "checked via this address" }, ip), copyButton(ip, "IP address"))
      : el("span", {}, ip));
  });
  if (ips.length > MAX_IPS_SHOWN) {
    box.append(el("span", { class: "more", title: ips.join("\n") }, `+${ips.length - MAX_IPS_SHOWN}`));
  }
  return el("td", { class: "nowrap" }, box);
}

// -- search and sorting ----------------------------------------------------------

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
    daysCell = el("td", { class: "nowrap" }, daysValue(ep) === null ? "" : String(daysValue(ep)), trustMark(ep));
  }

  const toggle = el("div", { class: "toggle", role: "group", "aria-label": "Enabled" },
    el("button", {
      type: "button", class: "btn btn-sm btn-on", "aria-pressed": String(ep.enabled),
      disabled: busy, onclick: () => { if (!ep.enabled) runAsync(setEnabled(ep, true)); },
    }, "On"),
    el("button", {
      type: "button", class: "btn btn-sm btn-off", "aria-pressed": String(!ep.enabled),
      disabled: busy, onclick: () => { if (ep.enabled) runAsync(setEnabled(ep, false)); },
    }, "Off"));

  const actions = el("div", { class: "actions" },
    el("button", {
      type: "button", class: "btn btn-sm btn-outline", disabled: busy || !ep.enabled,
      title: ep.enabled ? "check now" : "endpoint is disabled", onclick: () => runCheck(ep),
    }, "Check"),
    el("button", { type: "button", class: "btn btn-sm btn-danger", disabled: busy, onclick: () => deleteEndpoint(ep) }, "Delete"));

  // The "working…" label goes under the control that started it, in a line every row
  // reserves, so the columns never move.
  const queued = !busy && rechecks.has(ep.id);
  const label = busy ? pending.get(ep.id) : (queued ? "queued…" : "");
  const isToggle = label === "enabling…" || label === "disabling…";
  const withLabel = (control, shown) =>
    el("div", { class: "cell-stack" }, control,
      el("span", { class: "working", "aria-live": "polite" }, shown ? label : ""));

  const box = el("input", {
    type: "checkbox", "aria-label": `Select ${target(ep)}`,
    onchange: (event) => {
      if (event.target.checked) selected.add(ep.id); else selected.delete(ep.id);
      updateSelection(visibleEndpoints());
    },
  });
  box.checked = selected.has(ep.id);

  return el("tr", { dataset: { id: ep.id }, class: ep.enabled ? "" : "row-off" },
    el("td", { class: "select-col" }, box),
    el("td", {}, String(index + 1)),
    el("td", { class: "nowrap" }, el("a", { href: `/endpoints/${ep.id}`, title: "certificate details and history" }, el("code", {}, ep.host))),
    el("td", {}, String(ep.port)),
    ipCell(ep),
    daysCell,
    el("td", { class: "nowrap" }, fmtTs(ep.last_checked_at)),
    // Issuer in short; the full DN in the tooltip and on the endpoint page.
    el("td", { class: "small" }, failed
      ? el("span", { class: "error-text" }, ep.last_error || "")
      : el("span", { title: ep.issuer || "" }, ep.issuer_short || "")),
    el("td", {}, withLabel(toggle, isToggle)),
    el("td", {}, withLabel(actions, (busy && !isToggle) || queued)));
}

function render() {
  $("searchClear").hidden = !$("searchInput").value;
  const items = visibleEndpoints();
  const ids = new Set(allEndpoints.map((ep) => ep.id));
  for (const id of [...selected]) if (!ids.has(id)) selected.delete(id);  // deleted meanwhile
  const columns = document.querySelectorAll("thead th").length;
  $("tbody").replaceChildren(...(allEndpoints.length
    ? items.map((ep, index) => renderRow(ep, index))
    : [el("tr", {}, el("td", { colspan: String(columns), class: "table-empty" },
      "No endpoints yet: add one above or import a CSV file"))]));
  updateSelection(items);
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

// -- selection and bulk actions --------------------------------------------------

// Header checkbox: ticked when every shown row is selected, a dash when some are.
function updateSelection(items) {
  const shown = items.filter((ep) => selected.has(ep.id)).length;
  $("selectAll").checked = items.length > 0 && shown === items.length;
  $("selectAll").indeterminate = shown > 0 && shown < items.length;
  for (const id of ["bulkCheck", "bulkEnable", "bulkDisable", "bulkDelete", "bulkClear"]) {
    $(id).hidden = selected.size === 0;
  }
  const hidden = selected.size - shown;
  $("bulkCount").textContent = `Selected: ${selected.size}` +
    (hidden > 0 ? ` (${hidden} not shown by the search)` : "");
}

function idChunks(ids) {
  const out = [];
  for (let i = 0; i < ids.length; i += BULK_CHUNK_IDS) {
    let chunk = ids.slice(i, i + BULK_CHUNK_IDS);
    while (JSON.stringify({ endpoint_ids: chunk }).length > BULK_CHUNK_BYTES) {
      chunk = chunk.slice(0, Math.ceil(chunk.length / 2));
    }
    out.push(chunk);
    i -= BULK_CHUNK_IDS - chunk.length;
  }
  return out;
}

// Sends the ids in chunks; returns {data: [result.data…], errors: [text…]}.
async function bulkRequest(path, extra, working) {
  const ids = [...selected].sort((a, b) => a - b);
  const data = [], errors = [];
  setBulkBusy(true, working);
  try {
    for (const chunk of idChunks(ids)) {
      let result;
      for (let attempt = 0; attempt < 5; attempt++) {
        result = await workerAction("POST", path, { endpoint_ids: chunk, ...extra });
        if (!(result.status === "http" && /too many pending/.test(result.error))) break;
        await sleep(1000);  // queue full (429): wait and send the chunk again
      }
      if (result.status === "ok") data.push(result.data); else errors.push(failureText(result));
    }
  } finally {
    setBulkBusy(false, "");
  }
  return { data, errors };
}

function setBulkBusy(busy, working) {
  for (const id of ["bulkCheck", "bulkEnable", "bulkDisable", "bulkDelete", "bulkClear", "checkAllBtn"]) {
    $(id).disabled = busy;
  }
  $("bulkWorking").textContent = working;
}

function nameOf(id) {
  const ep = allEndpoints.find((e) => e.id === id);
  return ep ? target(ep) : `#${id}`;
}

// Remembers the queued checks; the table refreshes until each has a new result.
function trackChecks(ids) {
  const byId = new Map(allEndpoints.map((ep) => [ep.id, ep]));
  if (!rechecks.size) recheckStats = { ok: 0, failed: [] };
  for (const id of ids) {
    if (!rechecks.has(id)) rechecks.set(id, byId.get(id)?.last_checked_at ?? null);
  }
}

function reportRechecked() {
  if (!rechecks.size) return;
  const byId = new Map(allEndpoints.map((ep) => [ep.id, ep]));
  for (const [id, before] of [...rechecks]) {
    const ep = byId.get(id);
    if (!ep || !ep.enabled) { rechecks.delete(id); continue; }  // deleted or disabled meanwhile
    if (!ep.last_checked_at || ep.last_checked_at === before) continue;
    rechecks.delete(id);
    if (ep.last_ok === false) recheckStats.failed.push(`${target(ep)}: ${ep.last_error}`);
    else recheckStats.ok += 1;
  }
  if (!rechecks.size) {
    const { ok, failed } = recheckStats;
    showMessage(`Checks finished: ${ok} ok, ${failed.length} failed.` +
      listErrors("Check failed", failed), failed.length > 0);
  }
}

function queuedText(results, errors) {
  const ids = results.flatMap((d) => d.endpoint_ids);
  const skipped = results.flatMap((d) => d.skipped);
  let text = ids.length
    ? `Checking ${ids.length} endpoint(s) in the background; the table updates as results arrive.`
    : "Nothing to check.";
  if (skipped.length) text += `\nSkipped ${skipped.length} disabled or deleted endpoint(s).`;
  return text + listErrors("Not queued", errors);
}

async function bulkCheck() {
  const { data, errors } = await bulkRequest("/api/endpoints/check", {}, "queueing…");
  trackChecks(data.flatMap((d) => d.endpoint_ids));
  render();
  showMessage(queuedText(data, errors), errors.length > 0);
}

async function checkAll() {
  setBulkBusy(true, "");
  $("checkAllBtn").textContent = "Queueing…";
  let result;
  try {
    result = await workerAction("POST", "/api/endpoints/check-all");
  } finally {
    setBulkBusy(false, "");
    $("checkAllBtn").textContent = "Check all";
  }
  if (result.status !== "ok") {
    showMessage(`Checks were not queued: ${failureText(result)}`, true);
    return;
  }
  trackChecks(result.data.endpoint_ids);
  render();
  showMessage(queuedText([result.data], []));
}

async function bulkEnabled(enabled) {
  const { data, errors } = await bulkRequest(
    "/api/endpoints/enabled", { enabled }, enabled ? "enabling…" : "disabling…");
  await loadEndpoints();
  const updated = data.flatMap((d) => d.updated).length;
  const verb = enabled ? "Enabled" : "Disabled";
  showMessage(`${verb}: ${updated}.${listErrors("Failed", errors)}`, errors.length > 0);
}

async function bulkDelete() {
  const ids = [...selected];
  const names = ids.slice(0, MAX_LISTED_ERRORS).map(nameOf).join("\n");
  const more = ids.length > MAX_LISTED_ERRORS ? `\n… and ${ids.length - MAX_LISTED_ERRORS} more` : "";
  if (!confirm(`Delete ${ids.length} endpoint(s) and ALL their history?\n\n${names}${more}`)) return;
  const { data, errors } = await bulkRequest("/api/endpoints/delete", {}, "deleting…");
  const deleted = data.flatMap((d) => d.deleted);
  deleted.forEach((id) => selected.delete(id));
  await loadEndpoints();
  showMessage(`Deleted: ${deleted.length}.${listErrors("Failed", errors)}`, errors.length > 0);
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
  const caFile = addCa;
  if (caFile) {
    try {
      body.ca_b64 = await readCaFile(caFile);
    } catch (e) {
      showMessage(`Cannot use ${caFile.name}: ${e.message}.`, true);
      return;
    }
  }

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
      const caNote = caFile ? " Its custom CA was not changed: use the endpoint page." : "";
      showMessage(`${name} is already monitored${row ? ` (row ${row})` : ""}.${caNote}`);
      return;
    }
    $("hostInput").value = "";
    $("ipInput").value = "";
    setAddCa(null);
    const withCa = caFile ? " with a custom CA" : "";
    if (ep && ep.last_ok === false) {
      showMessage(`Added ${name}${withCa}${row ? ` (row ${row})` : ""}, but the check failed:\n${ep.last_error}`, true);
    } else {
      showMessage(`Added ${name}${withCa}${row ? ` (row ${row})` : ""}.`);
    }
    return;
  }
  showMessage(`Cannot add ${host}:${port}: ${failureText(result)}`, true);
}

// Custom CA chosen for the next Add; sent with the endpoint, parsed by the worker.
let addCa = null;
function setAddCa(file) {
  addCa = file;
  $("addCaBtn").textContent = file ? file.name : "Choose file…";
  $("addCaBtn").classList.toggle("chosen", Boolean(file));
  $("addCaClear").hidden = !file;
}

// -- CSV import / export ---------------------------------------------------------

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
function clearSearch() {
  $("searchInput").value = "";
  render();
  $("searchInput").focus();
}
$("searchClear").addEventListener("click", clearSearch);
$("searchInput").addEventListener("keydown", (event) => {
  if (event.key === "Escape" && $("searchInput").value) {
    event.preventDefault();
    clearSearch();
  }
});
$("selectAll").addEventListener("change", (event) => {
  for (const ep of visibleEndpoints()) {
    if (event.target.checked) selected.add(ep.id); else selected.delete(ep.id);
  }
  render();
});
$("bulkCheck").addEventListener("click", bulkCheck);
$("bulkEnable").addEventListener("click", () => bulkEnabled(true));
$("bulkDisable").addEventListener("click", () => bulkEnabled(false));
$("bulkDelete").addEventListener("click", bulkDelete);
$("bulkClear").addEventListener("click", () => { selected.clear(); render(); });
$("checkAllBtn").addEventListener("click", checkAll);
$("addForm").addEventListener("submit", addEndpoint);
$("addCaBtn").addEventListener("click", () => $("addCaFile").click());
$("addCaFile").addEventListener("change", (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (file) setAddCa(file);
});
$("addCaClear").addEventListener("click", () => setAddCa(null));
$("importBtn").addEventListener("click", () => $("importFile").click());
$("importFile").addEventListener("change", (event) => {
  const file = event.target.files[0];
  event.target.value = "";  // the same file can be chosen again
  if (file) runAsync(importCsv(file));
});

// Faster refresh while imported endpoints wait for their first check or queued
// checks wait for their result.
setInterval(() => {
  if ((watched.size || rechecks.size) && !document.hidden && pending.size === 0) runAsync(loadEndpoints());
}, WATCH_MS);

// Auto-refresh; skipped while the tab is hidden or an action is running.
setInterval(() => {
  if (!document.hidden && pending.size === 0) runAsync(loadEndpoints());
}, REFRESH_MS);

runAsync(loadEndpoints());
