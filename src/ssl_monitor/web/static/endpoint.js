// Endpoint page (Phase 5, D25): the latest check (or one picked from the history), leaf
// details, presented and verified chains with downloads, and the check history.
"use strict";

const ENDPOINT_ID = Number($("page").dataset.endpointId);
const HISTORY_PAGE = 50;
let endpoint = null;
let shownCheckId = null;
let lastHistoryId = null;
let editingIp = false;
let shownCheck = null;

const TRUST_TEXT = {
  trusted: "Trusted (verified to a trusted root, hostname matches)",
  untrusted: "Not trusted",
  hostname_mismatch: "Hostname mismatch",
  error: "Trust not verified (the verifying handshake failed)",
};
const TRUST_MARK = { trusted: "✓", untrusted: "✗", hostname_mismatch: "✗", error: "?" };
const TRUST_CLASS = { trusted: "trust-ok", untrusted: "trust-bad", hostname_mismatch: "trust-bad", error: "trust-unknown" };

function target(ep) {
  return `${ep.host}:${ep.port}${ep.connect_ip ? ` via ${ep.connect_ip}` : ""}`;
}

function fact(list, label, value) {
  if (value === null || value === undefined || value === "" || (Array.isArray(value) && !value.length)) return;
  list.append(el("dt", {}, label), el("dd", {}, value));
}

function trustNode(status, reason, custom) {
  if (!status) return null;
  const mark = custom && status === "trusted" ? "⚙" : TRUST_MARK[status];
  const text = (custom && status === "trusted" ? "Trusted by the custom CA, hostname matches"
    : TRUST_TEXT[status] + (custom ? " (custom CA)" : "")) + (reason ? `: ${reason}` : "");
  return el("span", { class: TRUST_CLASS[status] }, `${mark} ${text}`);
}

function lines(values) {
  const box = el("div", { class: "lines" });
  values.forEach((v) => box.append(el("div", {}, v)));
  return box;
}

function ipWithCopy(ip) {
  return withCopy(ip, ip, "IP address");
}

function fpWithCopy(fp, shown) {
  return withCopy(el("code", { class: "fp", title: fp }, shown), fp, "SHA-256");
}

function link(href, text) {
  return el("a", { class: "btn btn-outline btn-sm", href, download: true }, text);
}

function base(check) {
  return `/endpoints/${ENDPOINT_ID}/checks/${check.id}`;
}

// -- rendering -------------------------------------------------------------------------

function renderSummary(check) {
  const dl = $("summary");
  dl.replaceChildren();
  fact(dl, "Endpoint", target(endpoint));
  if (endpoint.connect_ip) fact(dl, "Connect IP", connectIpNode());
  fact(dl, "Enabled", endpoint.enabled ? "yes" : "no (not checked on schedule, no alerts)");
  if (!check) {
    fact(dl, "Status", "not checked yet");
    return;
  }
  const latest = check.id === endpoint.latest_check_id;
  $("checkLabel").textContent = latest ? "(latest)" : `#${check.id} from the history`;
  fact(dl, "Checked (UTC)", `${fmtTs(check.checked_at)} (${check.trigger}, ${check.duration_ms} ms)`);
  if (!check.ok) {
    fact(dl, "Result", el("span", { class: "error-text" }, `⚠ ${check.error}`));
  } else {
    fact(dl, "Days left", String(check.days_left));
    const t = (check.details && check.details.trust) || {};
    fact(dl, "Trust", trustNode(check.trust_status, t.reason, t.custom_ca));
  }
  fact(dl, "Connected to", check.connected_ip ? withCopy(check.connected_ip, check.connected_ip, "IP address") : null);
  fact(dl, "Resolved by DNS", check.resolved_ips ? lines(check.resolved_ips.map(ipWithCopy)) : null);
}

function renderLeaf(check) {
  const d = check && check.details;
  $("leafCard").hidden = !d;
  if (!d) return;
  const dl = $("leaf");
  dl.replaceChildren();
  const key = d.public_key;
  fact(dl, "Subject", dnNode(check.subject));
  fact(dl, "Issuer (CA)", dnNode(check.issuer));
  fact(dl, "Valid from (UTC)", fmtTs(d.not_before_utc));
  fact(dl, "Valid until (UTC)", fmtTs(d.not_after_utc));
  fact(dl, "SAN (DNS)", d.san_dns.length ? lines(d.san_dns) : null);
  fact(dl, "SAN (IP)", d.san_ip.length ? lines(d.san_ip.map(ipWithCopy)) : null);
  fact(dl, "Serial", lines([
    withCopy(`hex ${d.serial_hex}`, d.serial_hex, "serial (hex)"),
    withCopy(`dec ${d.serial_decimal}`, d.serial_decimal, "serial (decimal)"),
  ]));
  fact(dl, "SHA-256", withCopy(el("code", { class: "fp" }, d.fingerprint_sha256), d.fingerprint_sha256, "SHA-256"));
  fact(dl, "Public key", [key.type, key.bits ? `${key.bits} bits` : null, key.curve].filter(Boolean).join(", "));
  fact(dl, "Signature", `${d.signature_algorithm_name || d.signature_algorithm_oid}` +
    (d.signature_hash ? ` (${d.signature_hash})` : ""));
  fact(dl, "Version", d.version);
  fact(dl, "CA issuers (AIA)", d.aia_ca_issuers.length ? lines(d.aia_ca_issuers) : null);
  fact(dl, "OCSP", d.ocsp_urls.length ? lines(d.ocsp_urls) : null);
}

function chainTable(check, kind, chain) {
  const rows = chain.map((c) => el("tr", {},
    el("td", {}, c.position === 0 ? "leaf" : `CA ${c.position}`),
    el("td", { class: "small" }, dnNode(c.subject)),
    el("td", { class: "small" }, dnNode(c.issuer)),
    el("td", { class: "nowrap" }, fmtTs(c.not_after_utc)),
    el("td", { class: "nowrap" }, fpWithCopy(c.fingerprint_sha256, c.fingerprint_sha256.slice(0, 16) + "…")),
    el("td", { class: "nowrap" },
      link(`${base(check)}/certs/${c.fingerprint_sha256}.pem`, "PEM"), " ",
      link(`${base(check)}/certs/${c.fingerprint_sha256}.cer`, "DER"))));
  return el("table", { class: "table" },
    el("thead", {}, el("tr", {}, ...["#", "Subject", "Issuer", "Expires (UTC)", "SHA-256", "Download"]
      .map((h) => el("th", {}, h)))),
    el("tbody", {}, ...rows));
}

function renderChains(check) {
  const box = $("chains");
  box.replaceChildren();
  const chains = check && check.chains;
  $("chainsCard").hidden = !chains || (!chains.presented.length && !chains.verified.length);
  if (!chains) return;
  const sections = [
    ["presented", "Presented by the server",
      "The certificates exactly as the server sent them, in its order. Read without verification: "
      + "they may include extra or missing intermediates and do not prove trust."],
    ["verified", "Verified to a trusted root",
      "The chain built by a separate verifying handshake, from the server certificate to a trusted "
      + "root (the public CAs of the worker image, or the custom CA when set). Empty when the "
      + "certificate is not trusted."],
  ];
  for (const [kind, title, help] of sections) {
    const chain = chains[kind];
    box.append(el("h3", {}, title));
    box.append(el("p", { class: "muted small section-help" }, help));
    if (!chain.length) {
      box.append(el("p", { class: "muted small" }, kind === "verified" ? "No verified chain." : "No certificates."));
      continue;
    }
    box.append(el("div", { class: "table-wrap" }, chainTable(check, kind, chain)));
    box.append(el("div", { class: "file-actions" },
      el("span", { class: "muted small" }, "Whole chain:"),
      link(`${base(check)}/chain/${kind}.pem`, "PEM bundle"),
      link(`${base(check)}/chain/${kind}.p7b`, "PKCS#7"),
      link(`${base(check)}/chain/${kind}.zip`, "ZIP (all)")));
  }
}

function historyRow(c) {
  const trust = c.ok && c.trust_status
    ? el("span", { class: `trust ${TRUST_CLASS[c.trust_status]}`, title: TRUST_TEXT[c.trust_status] }, TRUST_MARK[c.trust_status])
    : "";
  return el("tr", { class: `clickable${c.id === shownCheckId ? " highlight" : ""}`, dataset: { id: c.id },
    title: "show this check", onclick: () => loadCheck(c.id) },
    el("td", { class: "nowrap" }, fmtTs(c.checked_at)),
    el("td", {}, c.trigger),
    el("td", {}, c.ok ? "ok" : el("span", { class: "error-text", title: c.error }, "⚠ failed")),
    el("td", {}, c.days_left === null ? "" : String(c.days_left)),
    el("td", {}, trust),
    el("td", { class: "nowrap" }, c.fingerprint_sha256 ? fpWithCopy(c.fingerprint_sha256, c.fingerprint_sha256.slice(0, 8)) : ""),
    el("td", { class: "nowrap" }, c.connected_ip ? ipWithCopy(c.connected_ip) : ""));
}

function renderCustomCa() {
  const cas = endpoint.custom_ca || [];
  $("caHelp").hidden = cas.length > 0;
  $("caRemoveBtn").hidden = !cas.length;
  $("caUploadBtn").textContent = cas.length ? "Replace CA" : "Upload CA";
  const box = $("caList");
  box.replaceChildren();
  if (!cas.length) return;
  box.append(el("p", { class: "small" }, "This endpoint is verified against these certificates only:"));
  box.append(el("div", { class: "table-wrap" }, el("table", { class: "table" },
    el("thead", {}, el("tr", {}, ...["Subject", "Issuer", "Expires (UTC)", "SHA-256", ""].map((h) => el("th", {}, h)))),
    el("tbody", {}, ...cas.map((c) => el("tr", {},
      el("td", { class: "small" }, dnNode(c.subject)),
      el("td", { class: "small" }, dnNode(c.issuer)),
      el("td", { class: "nowrap" }, fmtTs(c.not_after_utc)),
      el("td", { class: "nowrap" }, fpWithCopy(c.fingerprint_sha256, c.fingerprint_sha256.slice(0, 16) + "…")),
      el("td", {}, link(`/endpoints/${ENDPOINT_ID}/ca/${c.fingerprint_sha256}.pem`, "PEM"))))))));
}

async function caBusy(label, fn) {
  const buttons = [$("caUploadBtn"), $("caRemoveBtn")];
  buttons.forEach((b) => { b.disabled = true; });
  const old = $("caUploadBtn").textContent;
  $("caUploadBtn").textContent = label;
  try {
    return await fn();
  } finally {
    buttons.forEach((b) => { b.disabled = false; });
    $("caUploadBtn").textContent = old;
  }
}

async function uploadCa(file) {
  let data;
  try {
    data = await readCaFile(file);
  } catch (e) {
    showMessage(`Cannot use ${file.name}: ${e.message}.`, true);
    return;
  }
  const result = await caBusy("Uploading…", () =>
    workerAction("POST", `/api/endpoints/${ENDPOINT_ID}/ca`, { data_b64: data }));
  if (result.status !== "ok") {
    showMessage(`Cannot use ${file.name}: ${result.error || result.status}`, true);
    return;
  }
  await refresh();
  showMessage(`Custom CA set (${result.data.certificates} certificate(s)); the endpoint was checked again.`);
}

async function removeCa() {
  if (!confirm("Remove the custom CA? The endpoint will be verified against the public CAs again.")) return;
  const result = await caBusy("Removing…", () => workerAction("DELETE", `/api/endpoints/${ENDPOINT_ID}/ca`));
  if (result.status !== "ok") {
    showMessage(`Cannot remove the custom CA: ${result.error || result.status}`, true);
    return;
  }
  await refresh();
  showMessage("Custom CA removed; the endpoint was checked again.");
}

async function refresh() {
  await loadCheck(null);
  lastHistoryId = null;
  await loadHistory(false);
}

// Connect IP: shown only for endpoints added with one; empty removes it (DNS again).
function connectIpNode() {
  if (!editingIp) {
    return el("span", {}, withCopy(el("code", {}, endpoint.connect_ip), endpoint.connect_ip, "IP address"), " ",
      el("button", { type: "button", class: "btn btn-outline btn-sm", id: "ipEditBtn",
        onclick: () => { editingIp = true; renderSummary(shownCheck); $("ipEdit").focus(); } }, "Edit Connect IP"));
  }
  const input = el("input", { id: "ipEdit", class: "input input-sm ip-edit", value: endpoint.connect_ip,
    maxlength: "45", "aria-label": "Connect IP", placeholder: "empty: resolve by DNS" });
  const form = el("form", { class: "inline-form", onsubmit: (event) => { event.preventDefault(); saveConnectIp(input.value.trim()); } },
    input, " ",
    el("button", { type: "submit", class: "btn btn-primary btn-sm", id: "ipSaveBtn" }, "Save"), " ",
    el("button", { type: "button", class: "btn btn-outline btn-sm",
      onclick: () => { editingIp = false; renderSummary(shownCheck); } }, "Cancel"));
  return form;
}

async function saveConnectIp(value) {
  if (value === endpoint.connect_ip) {
    editingIp = false;
    renderSummary(shownCheck);
    return;
  }
  if (!value && !confirm("Remove the connect IP? The host will be resolved by DNS on every check.")) return;
  $("ipSaveBtn").disabled = true;
  $("ipSaveBtn").textContent = "Saving…";
  const result = await workerAction("PATCH", `/api/endpoints/${ENDPOINT_ID}`, { connect_ip: value || null });
  if (result.status === "exists") {
    showMessage(`${endpoint.host}:${endpoint.port}${value ? ` via ${value}` : ""} is already monitored ` +
      `(endpoint #${result.data.endpoint_id}).`, true);
  } else if (result.status !== "ok") {
    showMessage(`Cannot change the connect IP: ${result.error || result.status}`, true);
  } else {
    editingIp = false;
    await refresh();
    showMessage(value ? `Connect IP changed to ${value}; the endpoint was checked again.`
      : "Connect IP removed; the endpoint was checked again.");
    return;
  }
  if ($("ipSaveBtn")) {
    $("ipSaveBtn").disabled = false;
    $("ipSaveBtn").textContent = "Save";
  }
}

// -- data ------------------------------------------------------------------------------

async function getJson(url) {
  const r = await fetch(url, { cache: "no-store" });
  const data = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(data.error || `HTTP ${r.status}`);
  return data;
}

async function loadCheck(checkId) {
  try {
    const data = await getJson(`/api/endpoints/${ENDPOINT_ID}${checkId ? `?check=${checkId}` : ""}`);
    endpoint = data.endpoint;
    showWorkerHealth(data.worker);
    document.title = `SSL Monitor – ${endpoint.host}`;
    $("title").textContent = target(endpoint);
    renderCustomCa();
    shownCheckId = data.check ? data.check.id : null;
    shownCheck = data.check;
    renderSummary(data.check);
    renderLeaf(data.check);
    renderChains(data.check);
    document.querySelectorAll("#history tr").forEach((tr) =>
      tr.classList.toggle("highlight", Number(tr.dataset.id) === shownCheckId));
  } catch (e) {
    showMessage(`Cannot load the endpoint: ${e.message}`, true);
  }
}

async function loadHistory(more) {
  const before = more && lastHistoryId ? `&before=${lastHistoryId}` : "";
  try {
    const data = await getJson(`/api/endpoints/${ENDPOINT_ID}/checks?limit=${HISTORY_PAGE}${before}`);
    if (!more) $("history").replaceChildren();
    data.checks.forEach((c) => $("history").append(historyRow(c)));
    if (data.checks.length) lastHistoryId = data.checks[data.checks.length - 1].id;
    $("moreBtn").hidden = !data.more;
  } catch (e) {
    showMessage(`Cannot load the history: ${e.message}`, true);
  }
}

$("moreBtn").addEventListener("click", () => loadHistory(true));
$("caUploadBtn").addEventListener("click", () => $("caFile").click());
$("caFile").addEventListener("change", (event) => {
  const file = event.target.files[0];
  event.target.value = "";
  if (file) uploadCa(file);
});
$("caRemoveBtn").addEventListener("click", removeCa);
loadCheck(null).then(() => loadHistory(false));
