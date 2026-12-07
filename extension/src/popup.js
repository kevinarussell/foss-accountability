const ext = globalThis.browser ?? globalThis.chrome;

const daemonBadge = document.getElementById("daemon-badge");
const tabOverview = document.getElementById("tab-overview");
const tabActivity = document.getElementById("tab-activity");
const panelOverview = document.getElementById("panel-overview");
const panelActivity = document.getElementById("panel-activity");

const tabDecision = document.getElementById("tab-decision");
const tabDomain = document.getElementById("tab-domain");
const statBlocked = document.getElementById("stat-blocked");
const statPending = document.getElementById("stat-pending");
const statExcluded = document.getElementById("stat-excluded");
const statEvents = document.getElementById("stat-events");
const toggleNudge = document.getElementById("toggle-nudge");
const btnFlush = document.getElementById("btn-flush");
const flushFeedback = document.getElementById("flush-feedback");
const settingsForm = document.getElementById("settings-form");
const daemonUrlInput = document.getElementById("daemon-url");
const ipcTokenInput = document.getElementById("ipc-token");
const urlFeedback = document.getElementById("url-feedback");

const activityPending = document.getElementById("activity-pending");
const activityList = document.getElementById("activity-list");
const btnRefreshActivity = document.getElementById("btn-refresh-activity");

function switchTab(name) {
  const isOverview = name === "overview";
  tabOverview.classList.toggle("active", isOverview);
  tabActivity.classList.toggle("active", !isOverview);
  tabOverview.setAttribute("aria-selected", String(isOverview));
  tabActivity.setAttribute("aria-selected", String(!isOverview));
  panelOverview.classList.toggle("hidden", !isOverview);
  panelActivity.classList.toggle("hidden", isOverview);

  if (!isOverview) {
    loadActivity();
  }
}

tabOverview.addEventListener("click", () => switchTab("overview"));
tabActivity.addEventListener("click", () => switchTab("activity"));

function renderTabDecision(activeTab) {
  if (!activeTab || !activeTab.domain) {
    tabDomain.textContent = "No active web page";
    tabDecision.textContent = "—";
    tabDecision.className = "pill pill-muted";
    return;
  }

  tabDomain.textContent = activeTab.domain;

  switch (activeTab.decision) {
    case "excluded":
      tabDecision.textContent = "Excluded (Private)";
      tabDecision.className = "pill pill-ok";
      break;
    case "clean":
      tabDecision.textContent = "Clean";
      tabDecision.className = "pill pill-ok";
      break;
    case "queued_stage2":
      tabDecision.textContent = "Queued (Local Stage 2)";
      tabDecision.className = "pill pill-warn";
      break;
    case "blocked":
      tabDecision.textContent = "Blocked (Friction)";
      tabDecision.className = "pill pill-danger";
      break;
    case "auth_error":
      tabDecision.textContent = "Auth Token Required";
      tabDecision.className = "pill pill-danger";
      break;
    case "offline":
      tabDecision.textContent = "Daemon Offline";
      tabDecision.className = "pill pill-warn";
      break;
    default:
      tabDecision.textContent = activeTab.decision || "—";
      tabDecision.className = "pill pill-muted";
  }
}

function formatTime(iso) {
  try {
    return new Date(iso).toLocaleString([], {
      month: "short",
      day: "numeric",
      hour: "2-digit",
      minute: "2-digit",
    });
  } catch {
    return iso || "";
  }
}

async function loadActivity() {
  activityList.textContent = "Loading…";
  const res = await ext.runtime.sendMessage({ type: "POPUP_GET_ACTIVITY" });
  if (!res?.ok) {
    activityList.textContent = res?.error || "Unable to load local activity.";
    return;
  }

  const pending = res.recent?.pending_snippets ?? 0;
  activityPending.textContent = `${pending} raw snippet${pending === 1 ? "" : "s"}`;
  activityPending.className = pending === 0 ? "pill pill-ok" : "pill pill-warn";

  const events = res.recent?.events || [];
  if (events.length === 0) {
    activityList.textContent = "No events recorded yet — all clear.";
    return;
  }

  activityList.textContent = "";
  for (const ev of events) {
    const item = document.createElement("div");
    item.className = "event-item";

    const top = document.createElement("div");
    top.className = "event-top";

    const domainEl = document.createElement("span");
    domainEl.className = "event-domain";
    domainEl.textContent = ev.domain || ev.event_type;

    const pill = document.createElement("span");
    const isFlag = ev.event_type === "flagged";
    const isConfig = ev.event_type === "config_changed";
    pill.className = isFlag
      ? "pill pill-danger"
      : isConfig
        ? "pill pill-warn"
        : "pill pill-muted";
    pill.textContent = isFlag ? ev.action : ev.event_type;

    top.appendChild(domainEl);
    top.appendChild(pill);

    const meta = document.createElement("div");
    meta.className = "event-meta";
    const conf = isFlag ? ` • conf ${Number(ev.confidence).toFixed(2)}` : "";
    meta.textContent = `${formatTime(ev.created_at)} • ${ev.source}${conf}`;

    item.appendChild(top);
    item.appendChild(meta);
    activityList.appendChild(item);
  }
}

async function refresh() {
  const state = await ext.runtime.sendMessage({ type: "POPUP_GET_STATE" });
  daemonUrlInput.value = state.daemonUrl || "http://127.0.0.1:38421";
  ipcTokenInput.placeholder = state.hasIpcToken
    ? "Token saved (enter new value to replace)"
    : "Leave blank unless auth_token is set";
  toggleNudge.checked = state.showNudgeBanner !== false;

  if (state.authError) {
    daemonBadge.textContent = "Auth Required";
    daemonBadge.className = "badge badge-danger";
    btnFlush.disabled = true;
  } else if (state.daemonOnline && state.status) {
    daemonBadge.textContent = "Daemon Connected";
    daemonBadge.className = "badge badge-ok";
    btnFlush.disabled = false;

    statBlocked.textContent = String(state.status.metrics?.dns_queries_blocked ?? 0);
    statPending.textContent = String(state.status.storage?.pending_snippets ?? 0);
    statExcluded.textContent = String(state.status.excluded_domains_count ?? 0);
    statEvents.textContent = String(state.status.storage?.total_events ?? 0);
  } else {
    daemonBadge.textContent = "Daemon Offline";
    daemonBadge.className = "badge badge-warn";
    btnFlush.disabled = true;

    statBlocked.textContent = "—";
    statPending.textContent = "—";
    statExcluded.textContent = "—";
    statEvents.textContent = "—";
  }

  renderTabDecision(state.activeTab);
}

toggleNudge.addEventListener("change", async () => {
  await ext.runtime.sendMessage({
    type: "POPUP_SET_NUDGE",
    enabled: toggleNudge.checked,
  });
});

btnFlush.addEventListener("click", async () => {
  btnFlush.disabled = true;
  flushFeedback.textContent = "Running local Stage 2 classifier…";
  const res = await ext.runtime.sendMessage({ type: "POPUP_FLUSH" });
  if (res?.ok && res.stats) {
    flushFeedback.textContent = `Processed ${res.stats.processed} (${res.stats.flagged} flagged, ${res.stats.dismissed} dismissed) — raw snippets purged.`;
  } else {
    flushFeedback.textContent = `Flush failed: ${res?.error || "daemon unreachable"}`;
  }
  await refresh();
});

btnRefreshActivity.addEventListener("click", loadActivity);

settingsForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  urlFeedback.textContent = "Saving…";
  const payload = {
    type: "POPUP_SAVE_SETTINGS",
    url: daemonUrlInput.value,
  };
  if (ipcTokenInput.value.trim() !== "") {
    payload.token = ipcTokenInput.value.trim();
  }
  const res = await ext.runtime.sendMessage(payload);
  if (res?.ok) {
    ipcTokenInput.value = "";
    urlFeedback.textContent = res.authError
      ? "Saved, but daemon rejected token (401)."
      : res.daemonOnline
        ? "Saved and connected to local daemon."
        : "Saved (daemon currently offline).";
  } else {
    urlFeedback.textContent = res?.error || "Invalid settings.";
  }
  await refresh();
});

refresh();
