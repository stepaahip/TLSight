// Settings page (roadmap D52): sends only changed values; the worker validates them like
// the environment and answers with a safe error text. The page reloads to show the result.
"use strict";

const FLASH_KEY = "tlsight.settings.message";

function flashAndReload(text) {
  sessionStorage.setItem(FLASH_KEY, text);
  location.reload();
}

const flash = sessionStorage.getItem(FLASH_KEY);
if (flash) {
  sessionStorage.removeItem(FLASH_KEY);
  showMessage(flash);
}

// The page shows the interval in hours; the worker takes seconds (CHECK_INTERVAL_SECONDS).
function wireValue(input) {
  const text = input.value.trim();
  if (input.dataset.kind !== "hours") return text;
  const hours = Number(text);
  if (!text || !Number.isFinite(hours) || hours < 1 || hours > 168) {
    throw new Error("Check interval must be 1-168 hours");
  }
  return String(Math.round(hours * 3600));
}

function changedValues() {
  const values = {};
  for (const input of document.querySelectorAll("[data-key][data-initial]")) {
    if (input.value.trim() === input.dataset.initial) continue;
    if (!input.value.trim()) {
      throw new Error(`${input.labels[0].textContent}: empty; use Reset to .env to remove a value`);
    }
    values[input.dataset.key] = wireValue(input);
  }
  return values;
}

function resultText(result) {
  if (result.status === "rejected") return `Not saved:\n${result.error}`;
  return result.error || `Failed (${result.status})`;
}

async function save(values, working) {
  $("saveBtn").disabled = true;
  $("saveWorking").textContent = working;
  const result = await workerAction("POST", "/api/settings", { values });
  $("saveBtn").disabled = false;
  $("saveWorking").textContent = "";
  if (result.status === "ok") {
    const changed = result.data.changed || [];
    flashAndReload(changed.length ? `Saved: ${changed.join(", ")}` : "Saved (no effective change)");
    return;
  }
  showMessage(resultText(result), true);
}

const form = $("settingsForm");
if (form) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    let values;
    try {
      values = changedValues();
    } catch (e) {
      showMessage(e.message, true);
      return;
    }
    if (!Object.keys(values).length) {
      showMessage("Nothing changed");
      return;
    }
    save(values, "saving…");
  });

  for (const btn of document.querySelectorAll(".reset-btn")) {
    btn.addEventListener("click", () => save({ [btn.dataset.key]: null }, "resetting…"));
  }

  $("testEmailBtn").addEventListener("click", async () => {
    const btn = $("testEmailBtn");
    btn.disabled = true;
    const result = await workerAction("POST", "/api/test-email");
    btn.disabled = false;
    if (result.status === "ok") {
      showMessage(`Test email sent to ${result.data.recipients.join(", ")}`);
    } else {
      showMessage(`Test email failed: ${result.error || result.status}`, true);
    }
  });
}
