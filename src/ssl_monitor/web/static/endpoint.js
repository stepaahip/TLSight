// Endpoint page (Phase 5, D25): the latest check (or one picked from the history), leaf
// details, presented and verified chains with downloads, and the check history.
"use strict";

const ENDPOINT_ID = Number($("page").dataset.endpointId);
const HISTORY_PAGE = 50;
let endpoint = null;
let shownCheckId = null;
let lastHistoryId = null;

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

function trustNode(status, reason) {
  if (!status) return null;
  const text = TRUST_TEXT[status] + (reason ? `: ${reason}` : "");
  return el("span", { class: TRUST_CLASS[status] }, `${TRUST_MARK[status]} ${text}`);
}

function lines(values) {
  const box = el("div", { class: "lines" });
  values.forEach((v) => box.append(el("div", {}, v)));
  return box;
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
    fact(dl, "Trust", trustNode(check.trust_status, check.details && check.details.trust && check.details.trust.reason));
  }
  fact(dl, "Connected to", check.connected_ip);
  fact(dl, "Resolved by DNS", check.resolved_ips ? lines(check.resolved_ips) : null);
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
  fact(dl, "SAN (IP)", d.san_ip.length ? lines(d.san_ip) : null);
  fact(dl, "Serial", lines([`hex ${d.serial_hex}`, `dec ${d.serial_decimal}`]));
  fact(dl, "SHA-256", el("code", { class: "fp" }, d.fingerprint_sha256));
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
    el("td", {}, el("code", { class: "fp", title: c.fingerprint_sha256 }, c.fingerprint_sha256.slice(0, 16) + "…")),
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
    ["presented", "Presented by the server", "The certificates the server sent, in its order."],
    ["verified", "Verified to a trusted root", "The chain built by the verifying handshake; empty when the certificate is not trusted."],
  ];
  for (const [kind, title, help] of sections) {
    const chain = chains[kind];
    box.append(el("h3", { title: help }, title));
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
    el("td", {}, c.fingerprint_sha256 ? el("code", { class: "fp", title: c.fingerprint_sha256 }, c.fingerprint_sha256.slice(0, 8)) : ""),
    el("td", { class: "nowrap" }, c.connected_ip || ""));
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
    shownCheckId = data.check ? data.check.id : null;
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
loadCheck(null).then(() => loadHistory(false));
