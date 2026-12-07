// foss-accountability browser extension background worker (Firefox + Chromium MV3)
// Privacy-first, 100% local IPC with the foss-accountability daemon.

const ext = globalThis.browser ?? globalThis.chrome;

const DEFAULT_DAEMON_URL = "http://127.0.0.1:38421";
const HEARTBEAT_ALARM = "fa_heartbeat_and_policy";

let cachedPolicy = null;
let daemonOnline = false;
let authError = false;
const tabDecisions = new Map();

function normalizeDomain(raw) {
  return (raw || "").trim().toLowerCase().replace(/^\.+|\.+$/g, "");
}

function matchesDomainList(domain, list) {
  const norm = normalizeDomain(domain);
  if (!norm || !Array.isArray(list) || list.length === 0) return false;
  let current = norm;
  while (true) {
    if (list.includes(current)) return true;
    const dot = current.indexOf(".");
    if (dot === -1) return false;
    current = current.slice(dot + 1);
  }
}

function isAllowedLocalUrl(rawUrl) {
  try {
    const u = new URL(rawUrl);
    if (u.protocol !== "http:") return false;
    return u.hostname === "127.0.0.1" || u.hostname === "localhost" || u.hostname === "[::1]";
  } catch {
    return false;
  }
}

async function getSettings() {
  const stored = await ext.storage.local.get([
    "daemonUrl",
    "ipcToken",
    "showNudgeBanner",
  ]);
  const rawUrl = stored?.daemonUrl;
  const daemonUrl =
    rawUrl && isAllowedLocalUrl(rawUrl)
      ? rawUrl.replace(/\/+$/, "")
      : DEFAULT_DAEMON_URL;
  const ipcToken = typeof stored?.ipcToken === "string" ? stored.ipcToken.trim() : "";
  const showNudgeBanner =
    typeof stored?.showNudgeBanner === "boolean" ? stored.showNudgeBanner : true;

  return { daemonUrl, ipcToken, showNudgeBanner };
}

async function daemonFetch(path, options = {}) {
  const { daemonUrl, ipcToken } = await getSettings();
  const headers = new Headers(options.headers || {});
  if (ipcToken) {
    headers.set("Authorization", `Bearer ${ipcToken}`);
  }
  const res = await fetch(`${daemonUrl}${path}`, { ...options, headers });
  authError = res.status === 401;
  return res;
}

async function setOnlineState(online, isAuthErr = false) {
  daemonOnline = online;
  authError = isAuthErr;
  try {
    if (isAuthErr) {
      await ext.action.setBadgeText({ text: "KEY" });
      await ext.action.setBadgeBackgroundColor({ color: "#dc2626" });
    } else if (online) {
      await ext.action.setBadgeText({ text: "" });
    } else {
      await ext.action.setBadgeText({ text: "!" });
      await ext.action.setBadgeBackgroundColor({ color: "#d97706" });
    }
  } catch {
    // Ignore badge errors on platforms without action badge support.
  }
}

async function fetchPolicyAndHeartbeat() {
  try {
    const [policyRes] = await Promise.all([
      daemonFetch("/v1/policy/client", { method: "GET" }),
      daemonFetch("/v1/heartbeat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ component: "extension" }),
      }),
    ]);

    if (policyRes.status === 401) {
      await setOnlineState(false, true);
      return null;
    }
    if (!policyRes.ok) {
      await setOnlineState(false, false);
      return null;
    }

    cachedPolicy = await policyRes.json();
    await ext.storage.local.set({ cachedPolicy });
    await setOnlineState(true, false);
    return cachedPolicy;
  } catch {
    await setOnlineState(false, false);
    return null;
  }
}

async function ensurePolicy() {
  if (cachedPolicy) return cachedPolicy;
  const stored = await ext.storage.local.get("cachedPolicy");
  if (stored?.cachedPolicy) {
    cachedPolicy = stored.cachedPolicy;
  }
  const fresh = await fetchPolicyAndHeartbeat();
  return fresh ?? cachedPolicy;
}

async function handlePageCheck(payload, tabId) {
  const domain = normalizeDomain(payload?.domain);
  if (!domain) {
    return { ok: true, decision: "clean" };
  }

  const [policy, settings] = await Promise.all([ensurePolicy(), getSettings()]);

  // Defense-in-depth exclusion gate before sending anything over localhost IPC.
  if (policy && matchesDomainList(domain, policy.excluded_domains)) {
    const info = { domain, decision: "excluded", updatedAt: Date.now() };
    if (tabId != null) tabDecisions.set(tabId, info);
    return {
      ok: true,
      showNudgeBanner: settings.showNudgeBanner,
      response: {
        decision: "excluded",
        matched_domain: null,
        matched_keywords: [],
        on_watchlist: false,
        pause_seconds: policy.pause_seconds ?? 15,
      },
    };
  }

  const keywordMatched = Boolean(payload?.keywordMatched);
  const body = {
    domain,
    url: "",
    title: keywordMatched ? String(payload?.title || "").slice(0, 300) : "",
    snippet: keywordMatched ? String(payload?.snippet || "").slice(0, 1200) : "",
  };

  try {
    const res = await daemonFetch("/v1/events/page", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(body),
    });

    if (res.status === 401) {
      await setOnlineState(false, true);
      if (tabId != null) tabDecisions.set(tabId, { domain, decision: "auth_error", updatedAt: Date.now() });
      return { ok: false, error: "IPC authentication required (401)" };
    }

    if (!res.ok) {
      await setOnlineState(false, false);
      if (tabId != null) tabDecisions.set(tabId, { domain, decision: "offline", updatedAt: Date.now() });
      return { ok: false, error: `HTTP ${res.status}` };
    }

    const data = await res.json();
    await setOnlineState(true, false);
    if (tabId != null) {
      tabDecisions.set(tabId, {
        domain,
        decision: data.decision,
        matchedKeywords: data.matched_keywords || [],
        updatedAt: Date.now(),
      });
    }
    return { ok: true, showNudgeBanner: settings.showNudgeBanner, response: data };
  } catch (err) {
    await setOnlineState(false, false);
    if (tabId != null) tabDecisions.set(tabId, { domain, decision: "offline", updatedAt: Date.now() });
    return { ok: false, error: String(err) };
  }
}

async function handleFrictionBypass(domain) {
  const norm = normalizeDomain(domain);
  if (!norm) return { ok: false };
  try {
    const res = await daemonFetch("/v1/events/friction-bypass", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: norm }),
    });
    return { ok: res.ok };
  } catch {
    return { ok: false };
  }
}

async function handlePopupGetState() {
  const settings = await getSettings();
  let status = null;
  let online = false;
  let isAuthErr = false;

  try {
    const res = await daemonFetch("/v1/status", { method: "GET" });
    if (res.status === 401) {
      isAuthErr = true;
    } else if (res.ok) {
      status = await res.json();
      online = true;
    }
  } catch {
    online = false;
  }

  await setOnlineState(online, isAuthErr);

  let activeTabState = null;
  try {
    const tabs = await ext.tabs.query({ active: true, currentWindow: true });
    const activeTab = tabs?.[0];
    if (activeTab?.id != null) {
      activeTabState = tabDecisions.get(activeTab.id) ?? null;
      if (!activeTabState && activeTab.url) {
        try {
          const u = new URL(activeTab.url);
          if (u.protocol === "http:" || u.protocol === "https:") {
            const domain = normalizeDomain(u.hostname);
            const excluded = cachedPolicy && matchesDomainList(domain, cachedPolicy.excluded_domains);
            activeTabState = {
              domain,
              decision: excluded
                ? "excluded"
                : isAuthErr
                  ? "auth_error"
                  : online
                    ? "clean"
                    : "offline",
            };
          }
        } catch {
          // Non-web tab (about:, chrome:, etc.)
        }
      }
    }
  } catch {
    // Ignore tab query errors.
  }

  return {
    daemonUrl: settings.daemonUrl,
    hasIpcToken: Boolean(settings.ipcToken),
    showNudgeBanner: settings.showNudgeBanner,
    daemonOnline: online,
    authError: isAuthErr,
    status,
    activeTab: activeTabState,
  };
}

async function handlePopupGetActivity() {
  try {
    const [recentRes, digestRes] = await Promise.all([
      daemonFetch("/v1/events/recent?limit=20", { method: "GET" }),
      daemonFetch("/v1/digest?hours=24", { method: "GET" }),
    ]);

    if (recentRes.status === 401 || digestRes.status === 401) {
      return { ok: false, error: "IPC Bearer token required (401)." };
    }
    if (!recentRes.ok || !digestRes.ok) {
      return { ok: false, error: `Daemon returned HTTP ${recentRes.status}/${digestRes.status}` };
    }

    const recent = await recentRes.json();
    const digest = await digestRes.json();
    return { ok: true, recent, digest };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

async function handlePopupFlush() {
  try {
    const res = await daemonFetch("/v1/worker/flush", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{}",
    });
    if (!res.ok) {
      return { ok: false, error: `HTTP ${res.status}` };
    }
    const stats = await res.json();
    return { ok: true, stats };
  } catch (err) {
    return { ok: false, error: String(err) };
  }
}

function scheduleHeartbeatAlarm() {
  try {
    ext.alarms.create(HEARTBEAT_ALARM, { periodInMinutes: 1 });
  } catch {
    // Ignore if alarms API unavailable.
  }
}

ext.runtime.onInstalled.addListener(() => {
  scheduleHeartbeatAlarm();
  fetchPolicyAndHeartbeat();
});

ext.runtime.onStartup.addListener(() => {
  scheduleHeartbeatAlarm();
  fetchPolicyAndHeartbeat();
});

ext.alarms.onAlarm.addListener((alarm) => {
  if (alarm?.name === HEARTBEAT_ALARM) {
    fetchPolicyAndHeartbeat();
  }
});

// Reliably catch SPA pushState/replaceState navigations (Reddit, X, YouTube, Google, Kagi, etc.)
// without monkey-patching page-world History APIs.
ext.tabs.onUpdated.addListener((tabId, changeInfo) => {
  if (changeInfo.url && (changeInfo.url.startsWith("http://") || changeInfo.url.startsWith("https://"))) {
    ext.tabs
      .sendMessage(tabId, { type: "SPA_NAVIGATE", url: changeInfo.url })
      .catch(() => {
        // Content script may not be loaded on this tab yet.
      });
  }
});

ext.tabs.onRemoved.addListener((tabId) => {
  tabDecisions.delete(tabId);
});

ext.runtime.onMessage.addListener((message, sender, sendResponse) => {
  const run = async () => {
    switch (message?.type) {
      case "GET_POLICY": {
        const [policy, settings] = await Promise.all([ensurePolicy(), getSettings()]);
        return {
          policy,
          daemonOnline,
          authError,
          showNudgeBanner: settings.showNudgeBanner,
        };
      }
      case "PAGE_CHECK":
        return handlePageCheck(message.payload, sender?.tab?.id);
      case "FRICTION_BYPASS":
        return handleFrictionBypass(message.domain);
      case "POPUP_GET_STATE":
        return handlePopupGetState();
      case "POPUP_GET_ACTIVITY":
        return handlePopupGetActivity();
      case "POPUP_FLUSH":
        return handlePopupFlush();
      case "POPUP_SET_NUDGE": {
        const enabled = Boolean(message.enabled);
        await ext.storage.local.set({ showNudgeBanner: enabled });
        return { ok: true, showNudgeBanner: enabled };
      }
      case "POPUP_SAVE_SETTINGS": {
        const candidate = String(message.url || "").trim().replace(/\/+$/, "");
        if (!isAllowedLocalUrl(candidate)) {
          return {
            ok: false,
            error: "Only local http://127.0.0.1 or http://localhost URLs are permitted.",
          };
        }
        const updates = { daemonUrl: candidate };
        if (typeof message.token === "string") {
          updates.ipcToken = message.token.trim();
        }
        await ext.storage.local.set(updates);
        await fetchPolicyAndHeartbeat();
        return { ok: true, daemonUrl: candidate, daemonOnline, authError };
      }
      default:
        return { ok: false, error: "unknown message type" };
    }
  };

  run()
    .then(sendResponse)
    .catch((err) => sendResponse({ ok: false, error: String(err) }));
  return true;
});

// Kick off initial sync when service worker wakes.
scheduleHeartbeatAlarm();
fetchPolicyAndHeartbeat();
