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

// -- copy to clipboard -----------------------------------------------------------------

// The Clipboard API needs a secure context (https or localhost); elsewhere the legacy
// execCommand path is used.
async function copyText(text) {
  if (navigator.clipboard && window.isSecureContext) {
    await navigator.clipboard.writeText(text);
    return;
  }
  const area = el("textarea", { class: "copy-buffer", readonly: true });
  area.value = text;
  document.body.append(area);
  area.select();
  const ok = document.execCommand("copy");
  area.remove();
  if (!ok) throw new Error("copy failed");
}

function copyButton(text, what = "value") {
  const label = `Copy ${what}`;
  const btn = el("button", { type: "button", class: "copy-btn", title: label, "aria-label": label }, "⧉");
  btn.addEventListener("click", async (event) => {
    event.stopPropagation();  // rows with a click handler must not react
    try {
      await copyText(text);
      btn.textContent = "✓";
      btn.classList.add("copied");
    } catch (e) {
      btn.textContent = "✗";
    }
    setTimeout(() => { btn.textContent = "⧉"; btn.classList.remove("copied"); }, 1500);
  });
  return btn;
}

// A value followed by its copy button.
function withCopy(node, text, what) {
  return el("span", { class: "with-copy" }, node, copyButton(text, what));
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

// Starts an async action from an event handler or a timer. An unexpected failure is shown
// instead of being lost as an unhandled promise rejection.
function runAsync(promise) {
  promise.catch((e) => showMessage(`Unexpected error: ${e?.message || e}`, true));
}

// Distinguished names have no spaces after commas; allow a line break after each comma.
function dnNode(text) {
  const span = el("span", { class: "dn" });
  (text || "").split(",").forEach((part, i, parts) => {
    span.append(i < parts.length - 1 ? `${part},` : part);
    if (i < parts.length - 1) span.append(document.createElement("wbr"));
  });
  return span;
}

// "2026-12-08T02:28:33Z" → "2026-12-08 02:28:33" (UTC)
function fmtTs(iso) {
  return iso ? iso.replace("T", " ").replace("Z", "") : "";
}

// Worker heartbeat: a warning when the worker has been silent too long.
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

// -- worker requests (architecture, "Request files") -------------------------------------------------

const HEADERS = { "X-Requested-By": "tlsight", "Content-Type": "application/json" };
const POLL_MS = 500;
const ACTION_TIMEOUT_MS = 30000;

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

// -- custom CA files --------------------------------------------------------------

const CA_MAX_BYTES = 22 * 1024;  // the request (base64) must stay under 32 KiB

// Reads a CA file for upload; throws an Error with a message for the user.
async function readCaFile(file) {
  if (file.size > CA_MAX_BYTES) throw new Error(`${file.name} is larger than ${CA_MAX_BYTES / 1024} KiB`);
  const bytes = new Uint8Array(await file.arrayBuffer());
  if (!bytes.length) throw new Error(`${file.name} is empty`);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 0x8000) {
    binary += String.fromCharCode(...bytes.subarray(i, i + 0x8000));
  }
  return btoa(binary);
}

// -- "Top" button on long pages ---------------------------------------------------------

const toTop = $("toTop");
if (toTop) {
  window.addEventListener("scroll", () => {
    toTop.classList.toggle("show", window.scrollY > 300);
  }, { passive: true });
  toTop.addEventListener("click", () => window.scrollTo({ top: 0, behavior: "smooth" }));
}
