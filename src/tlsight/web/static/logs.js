// Logs page: the newest entries of the worker, web and access logs (GET /api/logs).
// Filters (level, search, health checks) work on the loaded entries in the browser.
// Messages are shown with textContent only: log lines contain host names and errors from
// remote servers.
"use strict";

const LEVELS = ["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"];
const LIMIT = Number(document.querySelector(".log-toolbar").dataset.limit);
const HEALTH = 'path="/health"';
let entries = [];
let loaded = false;

// The choices survive a reload of the page
for (const [id, key] of [["logSource", "logs.source"], ["logLevel", "logs.level"]]) {
  const saved = localStorage.getItem(key);
  if (saved && [...$(id).options].some((o) => o.value === saved)) $(id).value = saved;
  $(id).addEventListener("change", () => localStorage.setItem(key, $(id).value));
}

function visibleEntries() {
  const minLevel = LEVELS.indexOf($("logLevel").value);
  const q = $("searchInput").value.trim().toLowerCase();
  const hideHealth = $("logSource").value === "access" && !$("showHealth").checked;
  return entries.filter((e) =>
    LEVELS.indexOf(e.level) >= minLevel &&
    !(hideHealth && e.message.includes(HEALTH)) &&
    (!q || `${e.logger} ${e.message}`.toLowerCase().includes(q)));
}

function render() {
  $("searchClear").hidden = !$("searchInput").value;
  $("healthToggle").hidden = $("logSource").value !== "access";
  const items = visibleEntries();
  $("logRows").replaceChildren(...(items.length
    ? items.map((e) => el("tr", { class: `log-${e.level.toLowerCase()}` },
        el("td", { class: "nowrap" }, fmtTs(e.time)),
        el("td", {}, el("span", { class: "log-level" }, e.level)),
        el("td", { class: "muted" }, e.logger),
        el("td", { class: "log-message" }, e.message)))
    : [el("tr", {}, el("td", { colspan: 4, class: "table-empty" },
        loaded ? "No log entries match the filters." : "Loading…"))]));
  $("logSummary").textContent = loaded
    ? `Shown: ${items.length} of the newest ${entries.length} entries, newest first`
    : "";
}

async function load() {
  $("refreshBtn").disabled = true;
  try {
    const source = encodeURIComponent($("logSource").value);
    const r = await fetch(`/api/logs?source=${source}&limit=${LIMIT}`, { cache: "no-store" });
    const data = await r.json().catch(() => ({}));
    if (!r.ok) {
      showMessage(`Cannot load the log: ${data.error || `HTTP ${r.status}`}`, true);
      return;
    }
    entries = data.entries;
    loaded = true;
    if (!data.found) showMessage("There is no log file yet.");
    render();
  } finally {
    $("refreshBtn").disabled = false;
  }
}

function clearSearch() {
  $("searchInput").value = "";
  render();
  $("searchInput").focus();
}

$("logSource").addEventListener("change", () => runAsync(load()));
$("logLevel").addEventListener("change", render);
$("showHealth").addEventListener("change", render);
$("searchInput").addEventListener("input", render);
$("searchClear").addEventListener("click", clearSearch);
$("searchInput").addEventListener("keydown", (event) => {
  if (event.key === "Escape" && $("searchInput").value) {
    event.preventDefault();
    clearSearch();
  }
});
$("refreshBtn").addEventListener("click", () => runAsync(load()));

render();
runAsync(load());
