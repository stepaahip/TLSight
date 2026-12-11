// Helpers shared by the pages (loaded before the page script). DOM is built with
// textContent only (no innerHTML): certificate data is untrusted.
"use strict";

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

// "2026-12-08T02:28:33Z" → "2026-12-08 02:28:33" (UTC, D24)
function fmtTs(iso) {
  return iso ? iso.replace("T", " ").replace("Z", "") : "";
}

// Worker heartbeat (D46, Phase 7): a warning when the worker has been silent too long.
const HEARTBEAT_STALE_SECONDS = 180;

function showWorkerHealth(worker) {
  const box = $("workerAlert");
  if (!box) return;
  const age = worker ? worker.heartbeat_age_seconds : null;
  const stale = age === null || age === undefined || age > HEARTBEAT_STALE_SECONDS;
  box.hidden = !stale;
  if (stale) {
    box.textContent = worker && worker.heartbeat_at
      ? `The worker is not responding: last heartbeat ${fmtTs(worker.heartbeat_at)} UTC ` +
        `(${Math.round(age / 60)} min ago). Checks and actions are not running.`
      : "The worker has not reported yet. Checks and actions are not running.";
  }
}
