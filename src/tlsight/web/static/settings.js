// Settings page (roadmap D52): sends only changed values; the worker validates them like
// the environment and answers with a safe error text, one "KEY: problem" line each. Errors
// are shown under their field and next to Save (they stay until the next save); the page
// reloads after a successful save.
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

// Same rule as the worker's check (config._email); the worker stays the authority.
function isEmail(text) {
  const at = text.indexOf("@");
  if (at <= 0 || /\s/.test(text)) return false;
  return text.slice(at + 1).includes(".");
}

class FieldError extends Error {
  constructor(key, message) {
    super(message);
    this.key = key;
  }
}

// The value to send, in its environment-variable form; throws FieldError when it is unusable.
function wireValue(input) {
  const key = input.dataset.key;
  const text = input.value.trim();
  if (!text) throw new FieldError(key, "Empty: enter a value");
  switch (input.dataset.kind) {
    case "hours": {
      // The page shows the interval in hours; the worker takes seconds.
      const hours = Number(text);
      if (!Number.isFinite(hours) || hours < 1 || hours > 168) {
        throw new FieldError(key, "Must be 1-168 hours");
      }
      return String(Math.round(hours * 3600));
    }
    case "email":
      if (!isEmail(text)) throw new FieldError(key, `Not an email address: ${text}`);
      return text;
    case "emails": {
      const bad = text.split(",").map((s) => s.trim()).filter((s) => s && !isEmail(s));
      if (bad.length) throw new FieldError(key, `Not an email address: ${bad.join(", ")}`);
      return text;
    }
    default:
      return text;
  }
}

function inputs() {
  return document.querySelectorAll("[data-key][data-initial]");
}

function clearErrors() {
  for (const input of inputs()) {
    input.classList.remove("invalid");
    input.removeAttribute("aria-invalid");
    const box = $(`err-${input.dataset.key}`);
    box.textContent = "";
    box.hidden = true;
  }
  $("saveError").textContent = "";
  $("saveError").hidden = true;
}

// errors: [{key, message}]; a null key (or one not on this page) goes only next to Save.
function showErrors(errors) {
  clearErrors();
  const general = [];
  let first = null;
  for (const { key, message } of errors) {
    const input = key && document.querySelector(`[data-key="${key}"][data-initial]`);
    if (!input) {
      general.push(key ? `${key}: ${message}` : message);
      continue;
    }
    input.classList.add("invalid");
    input.setAttribute("aria-invalid", "true");
    const box = $(`err-${key}`);
    box.textContent = box.textContent ? `${box.textContent}\n${message}` : message;
    box.hidden = false;
    first = first || input;
  }
  const marked = errors.length > general.length;
  $("saveError").textContent = [
    `Not saved${marked ? ": see the marked fields" : ""}.`,
    ...general,
  ].join("\n");
  $("saveError").hidden = false;
  if (first) {
    first.scrollIntoView({ block: "center" });
    first.focus();
  } else {
    $("saveError").scrollIntoView({ block: "center" });
  }
}

// The worker's "KEY: problem" lines; other lines are general errors.
function parseWorkerError(text) {
  return (text || "")
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const match = /^([A-Z_]+): (.*)$/.exec(line);
      return match ? { key: match[1], message: match[2] } : { key: null, message: line };
    });
}

function changedValues() {
  const values = {};
  const errors = [];
  for (const input of inputs()) {
    if (input.value.trim() === input.dataset.initial) continue;
    try {
      values[input.dataset.key] = wireValue(input);
    } catch (e) {
      if (!(e instanceof FieldError)) throw e;
      errors.push({ key: e.key, message: e.message });
    }
  }
  return { values, errors };
}

async function save(values, working) {
  clearErrors();
  $("saveBtn").disabled = true;
  $("saveWorking").textContent = working;
  const result = await workerAction("POST", "/api/settings", { values });
  $("saveBtn").disabled = false;
  $("saveWorking").textContent = "";
  if (result.status === "ok") {
    const changed = result.data.changed || [];
    flashAndReload(changed.length ? `Saved: ${changed.join(", ")}` : "Saved (no effective change)");
  } else if (result.status === "rejected") {
    showErrors(parseWorkerError(result.error));
  } else {
    showErrors([{ key: null, message: result.error || `Failed (${result.status})` }]);
  }
}

const form = $("settingsForm");
if (form) {
  form.addEventListener("submit", (event) => {
    event.preventDefault();
    const { values, errors } = changedValues();
    if (errors.length) {
      showErrors(errors);
      return;
    }
    clearErrors();
    if (!Object.keys(values).length) {
      showMessage("Nothing changed");
      return;
    }
    save(values, "saving…");
  });

  for (const btn of document.querySelectorAll(".reset-btn")) {
    btn.addEventListener("click", () => save({ [btn.dataset.key]: null }, "resetting…"));
  }

  // The result stays next to the button: the page banner is out of view there.
  $("testEmailBtn").addEventListener("click", async () => {
    const btn = $("testEmailBtn");
    const out = $("testEmailResult");
    btn.disabled = true;
    out.className = "working";
    out.textContent = "sending…";
    const result = await workerAction("POST", "/api/test-email");
    btn.disabled = false;
    if (result.status === "ok") {
      out.className = "muted small";
      out.textContent = `Sent to ${result.data.recipients.join(", ")}`;
    } else {
      out.className = "field-error";
      out.textContent = `Failed: ${result.error || result.status}`;
    }
  });
}
