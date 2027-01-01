"use strict";
const $ = (id) => document.getElementById(id);
const buttons = !$("btnOpen") ? {} : {
  open_full: "btnOpen",
  open_pedestrian: "btnPedestrian",
  close: "btnClose",
};
let verifiedAt = 0;
let csrf = "",
  busy = false,
  current = null,
  previous = null,
  timer,
  polling = null,
  resumeAt = null,
  suspendedAt = null,
  generation = 0,
  needsRefresh = true;
function disable(includeDoor = true) {
  if (includeDoor && $("unlock")) $("unlock").disabled = true;
  Object.values(buttons).forEach((id) => ($(id).disabled = true));
}
function disconnected() {
  needsRefresh = true;
  generation++;
  current = null;
  previous = null;
  csrf = "";
  disable();
  if ($("doorState")) $("doorState").textContent = "Unknown";
  if ($("gateSummary")) $("gateSummary").textContent = "Unavailable";
  if ($("statusBadge")) {
  $("statusBadge").textContent = "UNKNOWN";
  $("statusBadge").dataset.state = "unknown";
  $("lastOpenedLabel").textContent = "Gate position unverified";
  }
  $("connDot").dataset.online = "false";
  $("connDot").dataset.connection = "disconnected";
  $("connText").textContent = "Web Offline";
  $("haDot").dataset.connection = "unknown";
  $("haText").textContent = "HA Unknown";
  $("feedback").textContent = "Connection lost — controls disabled";
  document.body.classList.add("gate-unverified");
}
function gateSummary(s) {
  if (s.state === "open") return s.gate_mode === "pedestrian" ? "Pedestrian open" : "Fully open";
  return ({closed:"Closed", opening:"Opening…", closing:"Closing…"})[s.state] || "Unavailable";
}
function draw(s, latency) {
  const readonly = s.simulation !== true;
  const valid = ["closed", "open", "opening", "closing"].includes(s.state);
  if (!readonly && $("btnOpen") && !valid) {
    disconnected();
    return;
  }
  if (document.body.classList.contains("gate-unverified"))
    $("feedback").textContent = "";
  document.body.classList.remove("gate-unverified");
  current = s;
  verifiedAt = Date.now();
  needsRefresh = false;
  const health = s.ha_connection;
  const connection = readonly ? (health?.state || "connecting") : "connected";
  $("connDot").dataset.online = "true";
  $("connDot").dataset.connection = "connected";
  $("connText").textContent = "Web " + latency + " ms";
  $("haQuality").hidden = !readonly;
  $("haDot").dataset.connection = connection;
  $("haText").textContent = connection === "connected" ? "HA " + health.latency_ms + " ms" :
    connection === "connecting" ? "HA Connecting" : "HA Offline";
  if (readonly) disable();
  if ($("landing")) {
    $("welcome").textContent = s.name;
    if ($("gateSummary")) {
      $("homeGate").textContent = s.gate?.name || $("gateName").textContent;
      $("gateSummary").textContent = gateSummary(s);
    }
    if ($("unlock") && s.door) {
      const door = s.door;
      $("doorState").textContent = door.message === "timeout" ? "Confirmation timed out"
        : door.message === "failure" ? "Locked · Unlock failed"
        : ({locked:"Locked", pending:"Confirming…", unlocked:"Unlocked"})[door.state] || "Unavailable";
      $("unlock").disabled = readonly || busy || door.state !== "locked";
    }
    if (!$("btnOpen")) return;
  }
  if (s.name) $("profile").textContent = s.name;
  if (!valid) {
    previous = null;
    $("statusBadge").textContent = "UNKNOWN";
    $("statusBadge").dataset.state = "unknown";
    $("lastOpenedLabel").textContent = "Gate position unverified";
    document.body.classList.add("gate-unverified");
    return;
  }
  const state = s.state,
    mode = s.gate_mode;
  $("statusBadge").textContent = state.toUpperCase();
  $("statusBadge").dataset.state = state;
  const angle = state === "open" || state === "opening" ? 85 : 0;
  const left = mode === "pedestrian" ? 0 : angle;
  if (previous === null && state !== "opening" && state !== "closing") {
    $("hingeLeft").classList.add("no-transition");
    $("hingeRight").classList.add("no-transition");
  }
  $("hingeLeft").style.transform = "rotateY(" + left + "deg)";
  $("hingeRight").style.transform = "rotateY(" + -angle + "deg)";
  $("hingeLeft").getBoundingClientRect();
  $("hingeLeft").classList.remove("no-transition");
  $("hingeRight").classList.remove("no-transition");
  const color =
    state === "open"
      ? "#ef4444"
      : state === "opening" || state === "closing"
        ? "#d97706"
        : "#2e4a3f";
  $("gateLeft").style.color = color;
  $("gateRight").style.color = color;
  const opened = s.last_opened ? new Date(s.last_opened * 1000) : null;
  $("lastOpenedLabel").textContent = opened
    ? "Last opened" + (s.last_operator ? " by " + s.last_operator : "") +
      "\non " + opened.getDate() + "/" + (opened.getMonth() + 1) + "/" +
      opened.getFullYear() + " at " +
      [opened.getHours(), opened.getMinutes(), opened.getSeconds()]
        .map(n => String(n).padStart(2, "0")).join(":")
    : readonly ? "Last opening unavailable" : "";
  disable(false);
  if (!readonly && !busy && !s.cooldown) {
    $("btnOpen").disabled = state !== "closed";
    $("btnPedestrian").disabled = state !== "closed";
    $("btnClose").disabled = state !== "open";
  }
  if (s.gate) {
    if ($("gateName").textContent !== s.gate.name)
      document.title = $("gateName").textContent = s.gate.name;
    if ($("gateLocation").textContent !== s.gate.location)
      $("gateLocation").textContent = s.gate.location;
  }
  for (const [op, id] of Object.entries(buttons))
    if (!s.allowed?.includes(op)) $(id).disabled = true;
  previous = state;
}
async function api(path, data, signal) {
  const t = performance.now();
  const options = {
    cache: "no-store",
    credentials: "same-origin",
    signal: signal || AbortSignal.timeout(4500),
  };
  if (data !== undefined) {
    options.method = "POST";
    options.headers = {
      "Content-Type": "application/json",
      "X-CSRF-Token": csrf,
    };
    options.body = JSON.stringify(data);
  }
  const r = await fetch(path, options);
  if (r.status === 401) {
    location.reload();
    throw Error("Session expired");
  }
  const j = await r.json();
  if (!r.ok) throw Error(j.error || "Request rejected");
  return [j, Math.round(performance.now() - t)];
}
async function poll() {
  if (busy || polling || document.hidden) return;
  const request = new AbortController();
  polling = request;
  const timeout = setTimeout(() => request.abort(), 4500);
  const g = generation;
  const started = performance.now();
  try {
    const [s, ms] = await api("/api/state", undefined, request.signal);
    if (busy || g !== generation) return;
    csrf = s.csrf;
    draw(s, ms);
    if (resumeAt !== null) {
      console.info('[gate-resume] verified', { requestMs: ms, resumeMs: Math.round(performance.now() - resumeAt), pollMs: Math.round(performance.now() - started) });
      resumeAt = null;
    }
  } catch (e) {
    if (busy || g !== generation) return;
    if (resumeAt !== null) console.info('[gate-resume] refresh failed', { elapsedMs: Math.round(performance.now() - resumeAt) });
    resumeAt = null;
    disconnected();
  } finally {
    clearTimeout(timeout);
    if (polling === request) polling = null;
  }
}
window.addEventListener("gate-return", () => {
  if (current && Date.now() - verifiedAt > 4500) disable();
  poll();
});
async function command(action) {
  const door = action === "unlock_door";
  if (busy || document.hidden || current?.simulation !== true || $(door ? "unlock" : buttons[action]).disabled) return;
  if (needsRefresh) { await poll(); return; }
  if (Date.now() - verifiedAt > 4500) {
    disable();
    await poll();
    return;
  }
  busy = true;
  const g = ++generation;
  disable();
  $("feedback").textContent = "";
  try {
    const result = await verifyAccess(
      { op: action },
      csrf,
      false,
      () => g === generation,
    );
    if (g !== generation) return;
    if (door) return;
    $("feedback").textContent = "Simulated command accepted";
    draw(result, 0);
  } catch (e) {
    if (g === generation) $("feedback").textContent = e.message;
  } finally {
    busy = false;
    await poll();
  }
}
$("unlock")?.addEventListener("click", () => command("unlock_door"));
Object.entries(buttons).forEach(([action, id]) => {
  const button = $(id);
  let feedbackTimer;
  button.addEventListener("click", () => {
    if (button.disabled || document.hidden) return;
    clearTimeout(feedbackTimer);
    button.classList.add("gate-pressed");
    feedbackTimer = setTimeout(() => button.classList.remove("gate-pressed"), 180);
    command(action);
  });
});
$("logout").addEventListener("click", async () => {
  try {
    await api("/api/logout", {});
    location.reload();
  } catch (e) {
    $("feedback").textContent = e.message;
  }
});
window.addEventListener("offline", disconnected);
window.addEventListener("online", () => poll());
function suspend() {
  if (!busy) generation++;
  if (polling) { polling.abort(); polling = null; }
  suspendedAt = Date.now();
  needsRefresh = true;
  clearInterval(timer);
}
function resume() {
  if (document.hidden) return;
  clearInterval(timer);
  if (suspendedAt !== null) {
    resumeAt = performance.now();
    console.info('[gate-resume] foreground', { hiddenMs: Date.now() - suspendedAt, statusAgeMs: Date.now() - verifiedAt, busy });
    suspendedAt = null;
  }
  if (current?.simulation === false && Date.now() - verifiedAt > 4500) disconnected();
  if (!current || Date.now() - verifiedAt > 4500 || navigator.onLine === false) disable();
  poll();
  timer = setInterval(poll, 1000);
}
window.addEventListener("pagehide", suspend);
window.addEventListener("pageshow", resume);
document.addEventListener?.("visibilitychange", () =>
  document.hidden ? suspend() : resume(),
);
if ("serviceWorker" in navigator)
  navigator.serviceWorker.register("/sw.js").catch(() => {});

// Anchor to the visible viewport, including iOS standalone viewport changes.
(function anchorFooter() {
  const footer = document.querySelector(".dashboard-footer");
  if (!footer) return;
  const viewport = window.visualViewport;
  let frame = 0;
  function update() {
    frame = 0;
    const bottom = viewport ? viewport.offsetTop + viewport.height : window.innerHeight;
    if (!Number.isFinite(bottom) || bottom <= 0) return;
    const height = footer.getBoundingClientRect().height;
    if (!height) return;
    footer.style.top = Math.round(bottom - height) + "px";
    footer.style.bottom = "auto";
  }
  function schedule() {
    if (!frame) frame = requestAnimationFrame(update);
  }
  function settle() {
    schedule();
    [100, 300, 700].forEach(ms => setTimeout(schedule, ms));
  }
  viewport?.addEventListener("resize", schedule);
  viewport?.addEventListener("scroll", schedule);
  window.addEventListener("resize", settle);
  window.addEventListener("orientationchange", settle);
  window.addEventListener("pageshow", settle);
  window.addEventListener("gate-return", settle);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) settle(); });
  if (typeof ResizeObserver !== "undefined") new ResizeObserver(schedule).observe(footer);
  settle();
})();
