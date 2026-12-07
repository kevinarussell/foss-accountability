// foss-accountability content script (Firefox + Chromium MV3)
// Privacy guarantees:
// 1. Excluded domains are skipped before touching the DOM.
// 2. Inputs, textareas, password fields, and contenteditable elements are never read.
// 3. Page titles, search queries, and scrubbed snippets are only sent to the local daemon
//    when a Stage 1 keyword triggers locally.

(() => {
  if (window.top !== window) return;
  if (window.location.protocol !== "http:" && window.location.protocol !== "https:") return;

  const ext = globalThis.browser ?? globalThis.chrome;
  const OVERLAY_HOST_ID = "__fa_friction_overlay_host__";
  const NUDGE_HOST_ID = "__fa_nudge_toast_host__";
  const MAX_SNIPPET_CHARS = 1200;

  let lastCheckedSignature = "";
  let lastNudgedSignature = "";
  const bypassedDomainsThisTab = new Set();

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

  // Extracts the search query parameter on major search engines & social search routes.
  // Evaluated locally first; never sent to the daemon unless a Stage 1 keyword matches.
  function extractSearchQuery() {
    try {
      const u = new URL(window.location.href);
      const host = normalizeDomain(u.hostname);
      const path = u.pathname.toLowerCase();
      const params = u.searchParams;

      const isSearchEngine =
        host === "duckduckgo.com" ||
        host === "bing.com" ||
        host.endsWith(".bing.com") ||
        host === "search.brave.com" ||
        host === "startpage.com" ||
        host.endsWith(".startpage.com") ||
        host === "kagi.com" ||
        host === "ecosia.org" ||
        host.endsWith(".ecosia.org") ||
        /(^|\.)google\.[a-z.]+$/.test(host) ||
        (host.endsWith("reddit.com") && path.includes("/search")) ||
        ((host === "x.com" || host === "twitter.com") && path.startsWith("/search")) ||
        (host.endsWith("youtube.com") && path.startsWith("/results"));

      if (!isSearchEngine) return "";

      const candidates = ["q", "query", "search_query", "p", "text"];
      for (const key of candidates) {
        const val = params.get(key);
        if (val && val.trim()) {
          return val.trim().slice(0, 200);
        }
      }
      return "";
    } catch {
      return "";
    }
  }

  // Safely extracts visible text while skipping form inputs, password fields, scripts, and styles.
  function extractScrubbedSnippet() {
    const root = document.body;
    if (!root) return "";

    const SKIP_TAGS = new Set([
      "SCRIPT",
      "STYLE",
      "NOSCRIPT",
      "TEMPLATE",
      "INPUT",
      "TEXTAREA",
      "SELECT",
      "OPTION",
      "SVG",
      "CANVAS",
      "IFRAME",
    ]);

    const chunks = [];
    let totalLen = 0;

    const walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
      acceptNode(node) {
        const parent = node.parentElement;
        if (!parent) return NodeFilter.FILTER_REJECT;
        if (SKIP_TAGS.has(parent.tagName)) return NodeFilter.FILTER_REJECT;
        if (parent.isContentEditable) return NodeFilter.FILTER_REJECT;
        if (
          parent.closest &&
          parent.closest("input, textarea, select, [contenteditable='true'], [contenteditable='']")
        ) {
          return NodeFilter.FILTER_REJECT;
        }
        return NodeFilter.FILTER_ACCEPT;
      },
    });

    while (totalLen < MAX_SNIPPET_CHARS) {
      const node = walker.nextNode();
      if (!node) break;
      const text = (node.nodeValue || "").replace(/\s+/g, " ").trim();
      if (!text) continue;
      chunks.push(text);
      totalLen += text.length + 1;
    }

    return chunks.join(" ").slice(0, MAX_SNIPPET_CHARS);
  }

  function hasLocalKeywordTrigger(keywords, domain, title, searchQuery, snippet) {
    if (!Array.isArray(keywords) || keywords.length === 0) return false;
    const haystack = `${domain}\n${searchQuery}\n${title}\n${snippet}`.toLowerCase();
    for (const kw of keywords) {
      if (kw && haystack.includes(kw.toLowerCase())) {
        return true;
      }
    }
    return false;
  }

  function renderNudgeToast(domain, signature) {
    if (lastNudgedSignature === signature) return;
    if (document.getElementById(OVERLAY_HOST_ID)) return;
    lastNudgedSignature = signature;

    const existing = document.getElementById(NUDGE_HOST_ID);
    if (existing) existing.remove();

    const host = document.createElement("div");
    host.id = NUDGE_HOST_ID;
    host.style.all = "initial";

    const shadow = host.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .fa-toast {
          position: fixed;
          top: 16px;
          right: 16px;
          z-index: 2147483646;
          width: 310px;
          background: rgba(15, 23, 42, 0.96);
          color: #f8fafc;
          border: 1px solid #334155;
          border-left: 3px solid #f59e0b;
          border-radius: 12px;
          padding: 12px 14px;
          box-shadow: 0 12px 32px rgba(0, 0, 0, 0.4);
          font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
          font-size: 13px;
          line-height: 1.45;
        }
        .fa-top {
          display: flex;
          justify-content: space-between;
          align-items: center;
          gap: 8px;
          margin-bottom: 6px;
        }
        .fa-title {
          font-weight: 700;
          font-size: 13px;
          color: #fcd34d;
        }
        .fa-close {
          background: transparent;
          border: none;
          color: #94a3b8;
          cursor: pointer;
          font-size: 15px;
          padding: 0 4px;
        }
        .fa-close:hover {
          color: #f8fafc;
        }
        .fa-body {
          color: #cbd5e1;
          font-size: 12px;
          margin-bottom: 10px;
        }
        .fa-actions {
          display: flex;
          gap: 8px;
        }
        .fa-btn {
          flex: 1;
          border-radius: 8px;
          padding: 6px 10px;
          font-size: 12px;
          font-weight: 600;
          cursor: pointer;
          border: none;
        }
        .fa-back {
          background: #2563eb;
          color: #ffffff;
        }
        .fa-back:hover {
          background: #1d4ed8;
        }
        .fa-dismiss {
          background: #1e293b;
          color: #cbd5e1;
          border: 1px solid #334155;
        }
      </style>
      <div class="fa-toast" role="status">
        <div class="fa-top">
          <span class="fa-title">Quick check-in</span>
          <button class="fa-close" id="fa-x" aria-label="Dismiss">×</button>
        </div>
        <div class="fa-body">
          A keyword matched on <strong id="fa-host"></strong> and was queued for local context review (raw text is purged after scoring).
        </div>
        <div class="fa-actions">
          <button class="fa-btn fa-back" id="fa-back">Step Back</button>
          <button class="fa-btn fa-dismiss" id="fa-ok">Got it</button>
        </div>
      </div>
    `;

    shadow.getElementById("fa-host").textContent = domain;
    const dismiss = () => host.remove();

    shadow.getElementById("fa-x").addEventListener("click", dismiss);
    shadow.getElementById("fa-ok").addEventListener("click", dismiss);
    shadow.getElementById("fa-back").addEventListener("click", () => {
      dismiss();
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "about:blank";
      }
    });

    (document.documentElement || document.body).appendChild(host);
    window.setTimeout(() => {
      if (host.isConnected) host.remove();
    }, 10000);
  }

  function renderFrictionOverlay(domain, pauseSeconds) {
    if (bypassedDomainsThisTab.has(domain)) return;
    if (document.getElementById(OVERLAY_HOST_ID)) return;

    const existingNudge = document.getElementById(NUDGE_HOST_ID);
    if (existingNudge) existingNudge.remove();

    const secondsTotal = Math.max(1, Number(pauseSeconds) || 15);
    let remaining = secondsTotal;

    const host = document.createElement("div");
    host.id = OVERLAY_HOST_ID;
    host.style.all = "initial";

    const shadow = host.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .fa-backdrop {
          position: fixed;
          inset: 0;
          z-index: 2147483647;
          background: rgba(15, 23, 42, 0.94);
          backdrop-filter: blur(12px);
          display: flex;
          align-items: center;
          justify-content: center;
          font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
          color: #f8fafc;
          padding: 24px;
          box-sizing: border-box;
        }
        .fa-card {
          max-width: 460px;
          width: 100%;
          background: #1e293b;
          border: 1px solid #334155;
          border-radius: 16px;
          padding: 28px;
          box-shadow: 0 24px 60px rgba(0, 0, 0, 0.45);
          text-align: center;
        }
        .fa-pill {
          display: inline-block;
          font-size: 12px;
          font-weight: 600;
          letter-spacing: 0.04em;
          text-transform: uppercase;
          color: #93c5fd;
          background: rgba(59, 130, 246, 0.16);
          border: 1px solid rgba(59, 130, 246, 0.35);
          padding: 4px 10px;
          border-radius: 999px;
          margin-bottom: 14px;
        }
        h1 {
          margin: 0 0 10px 0;
          font-size: 22px;
          font-weight: 700;
          color: #f8fafc;
        }
        p {
          margin: 0 0 18px 0;
          font-size: 14px;
          line-height: 1.55;
          color: #cbd5e1;
        }
        .fa-domain {
          font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
          font-size: 13px;
          color: #f8fafc;
          background: #0f172a;
          border: 1px solid #334155;
          border-radius: 8px;
          padding: 8px 12px;
          margin-bottom: 20px;
          word-break: break-all;
        }
        .fa-actions {
          display: flex;
          flex-direction: column;
          gap: 10px;
        }
        button {
          width: 100%;
          padding: 12px 16px;
          border-radius: 10px;
          font-size: 14px;
          font-weight: 600;
          cursor: pointer;
          border: none;
          transition: opacity 0.15s ease, background 0.15s ease;
        }
        .fa-primary {
          background: #2563eb;
          color: #ffffff;
        }
        .fa-primary:hover {
          background: #1d4ed8;
        }
        .fa-secondary {
          background: transparent;
          color: #94a3b8;
          border: 1px solid #334155;
        }
        .fa-secondary:disabled {
          opacity: 0.55;
          cursor: not-allowed;
        }
        .fa-secondary:not(:disabled):hover {
          color: #f8fafc;
          border-color: #64748b;
        }
        .fa-footer {
          margin-top: 18px;
          font-size: 11px;
          color: #64748b;
        }
      </style>
      <div class="fa-backdrop" role="dialog" aria-modal="true" aria-label="Accountability pause">
        <div class="fa-card">
          <div class="fa-pill">Opt-In Pause &amp; Reflect</div>
          <h1>Take a breath before continuing</h1>
          <p>This site matched your local accountability list. Give yourself a moment to decide if you actually want to be here.</p>
          <div class="fa-domain" id="fa-domain"></div>
          <div class="fa-actions">
            <button class="fa-primary" id="fa-back">Step Back</button>
            <button class="fa-secondary" id="fa-continue" disabled>Continue anyway (${remaining}s)</button>
          </div>
          <div class="fa-footer">
            foss-accountability • 100% local processing • no screenshots • no cloud surveillance
          </div>
        </div>
      </div>
    `;

    shadow.getElementById("fa-domain").textContent = domain;
    const backBtn = shadow.getElementById("fa-back");
    const continueBtn = shadow.getElementById("fa-continue");

    const timer = window.setInterval(() => {
      remaining -= 1;
      if (remaining <= 0) {
        window.clearInterval(timer);
        continueBtn.disabled = false;
        continueBtn.textContent = "Continue anyway (logged locally)";
      } else {
        continueBtn.textContent = `Continue anyway (${remaining}s)`;
      }
    }, 1000);

    backBtn.addEventListener("click", () => {
      window.clearInterval(timer);
      if (window.history.length > 1) {
        window.history.back();
      } else {
        window.location.href = "about:blank";
      }
    });

    continueBtn.addEventListener("click", () => {
      if (continueBtn.disabled) return;
      window.clearInterval(timer);
      bypassedDomainsThisTab.add(domain);
      host.remove();
      ext.runtime.sendMessage({ type: "FRICTION_BYPASS", domain }).catch(() => {});
    });

    (document.documentElement || document.body).appendChild(host);
  }

  async function inspectCurrentPage() {
    const domain = normalizeDomain(window.location.hostname);
    if (!domain) return;

    const searchQuery = extractSearchQuery();
    const signature = `${window.location.href}|${document.title || ""}`;
    if (signature === lastCheckedSignature) return;
    lastCheckedSignature = signature;

    let policyResp;
    try {
      policyResp = await ext.runtime.sendMessage({ type: "GET_POLICY" });
    } catch {
      return;
    }

    const policy = policyResp?.policy;

    // Privacy gate first: excluded domains never have their DOM inspected.
    if (policy && matchesDomainList(domain, policy.excluded_domains)) {
      return;
    }

    const title = (document.title || "").trim();
    const snippet = extractScrubbedSnippet();
    const effectiveTitle = searchQuery ? `${title} [search: ${searchQuery}]`.trim() : title;
    const keywordMatched = hasLocalKeywordTrigger(
      policy?.trigger_keywords,
      domain,
      title,
      searchQuery,
      snippet
    );

    try {
      const result = await ext.runtime.sendMessage({
        type: "PAGE_CHECK",
        payload: {
          domain,
          title: keywordMatched ? effectiveTitle : "",
          snippet: keywordMatched ? snippet : "",
          keywordMatched,
        },
      });

      const decision = result?.response?.decision;
      if (decision === "blocked") {
        renderFrictionOverlay(
          domain,
          result?.response?.pause_seconds ?? policy?.pause_seconds ?? 15
        );
      } else if (decision === "queued_stage2" && result?.showNudgeBanner) {
        renderNudgeToast(domain, signature);
      }
    } catch {
      // Daemon offline or extension reloading; fail open cleanly.
    }
  }

  // Initial check after load.
  inspectCurrentPage();

  // Debounced check for SPA route/title changes.
  let debounceTimer = null;
  const scheduleCheck = (delayMs = 1200) => {
    if (debounceTimer) window.clearTimeout(debounceTimer);
    debounceTimer = window.setTimeout(() => {
      inspectCurrentPage();
    }, delayMs);
  };

  window.addEventListener("popstate", () => scheduleCheck(800));
  window.addEventListener("hashchange", () => scheduleCheck(800));

  // Receive SPA pushState/replaceState notifications from background worker tabs.onUpdated.
  ext.runtime.onMessage.addListener((message) => {
    if (message?.type === "SPA_NAVIGATE") {
      scheduleCheck(900);
    }
  });

  const titleEl = document.querySelector("title");
  if (titleEl) {
    const observer = new MutationObserver(() => scheduleCheck(1500));
    observer.observe(titleEl, { childList: true });
  }
})();
