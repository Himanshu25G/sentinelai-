/**
 * SentinelAI Link-Hover Verdict Preview (Content Script).
 *
 * Shows a compact, high-clarity security verdict tooltip near a link when the user
 * hovers over it before clicking. Rendered inside an isolated Shadow DOM with
 * pointer-events: none so host page CSS and link clicks are never disrupted.
 */

(() => {
  const HOVER_DELAY_MS = 75;
  const HIDE_DELAY_MS = 80;
  const LOADING_FLASH_MS = 110;
  const MAX_PAGE_CACHE = 300;

  const pageCache = new Map();
  let hoverTimer = null;
  let hideTimer = null;
  let activeUrl = null;
  let activeAnchor = null;
  let lastPointer = { x: 0, y: 0 };

  let hostEl = null;
  let shadowRoot = null;
  let tooltipEl = null;

  function ensureTooltip() {
    if (tooltipEl && document.documentElement.contains(hostEl)) {
      return tooltipEl;
    }
    hostEl = document.createElement("div");
    hostEl.id = "sentinelai-hover-host";
    hostEl.style.cssText =
      "position:fixed;inset:0;pointer-events:none;z-index:2147483647;margin:0;padding:0;border:none;background:transparent;";
    shadowRoot = hostEl.attachShadow({ mode: "closed" });

    const style = document.createElement("style");
    style.textContent = `
      .tip {
        position: fixed;
        min-width: 225px;
        max-width: 320px;
        background: rgba(11, 18, 32, 0.96);
        color: #e2e8f0;
        border: 1px solid #334155;
        border-left: 4px solid #38bdf8;
        border-radius: 10px;
        padding: 9px 11px;
        font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
        font-size: 12px;
        line-height: 1.4;
        box-shadow: 0 12px 30px rgba(0, 0, 0, 0.45);
        backdrop-filter: blur(8px);
        pointer-events: none;
        opacity: 0;
        transform: translateY(4px);
        transition: opacity 0.14s ease, transform 0.14s ease;
      }
      .tip.visible {
        opacity: 1;
        transform: translateY(0);
      }
      .tip.SAFE { border-color: #166534; border-left-color: #22c55e; }
      .tip.SUSPICIOUS { border-color: #92400e; border-left-color: #f59e0b; }
      .tip.UNSAFE { border-color: #991b1b; border-left-color: #ef4444; }
      .tip.INCONCLUSIVE { border-color: #475569; border-left-color: #94a3b8; }
      .tip.UNAVAILABLE { border-color: #9f1239; border-left-color: #fb7185; }
      .row {
        display: flex;
        align-items: center;
        justify-content: space-between;
        gap: 8px;
      }
      .brand {
        font-size: 10px;
        text-transform: uppercase;
        letter-spacing: 0.6px;
        color: #94a3b8;
        font-weight: 700;
      }
      .badge {
        display: inline-flex;
        align-items: center;
        gap: 4px;
        padding: 2px 9px;
        border-radius: 999px;
        font-size: 11px;
        font-weight: 800;
        letter-spacing: 0.4px;
      }
      .badge.SAFE { background: #16a34a; color: #ffffff; }
      .badge.SUSPICIOUS { background: #b45309; color: #fef3c7; }
      .badge.UNSAFE { background: #dc2626; color: #ffffff; }
      .badge.INCONCLUSIVE { background: #334155; color: #f1f5f9; }
      .badge.UNAVAILABLE { background: #881337; color: #ffe4e6; }
      .badge.LOADING { background: #1e293b; color: #38bdf8; }
      .score {
        font-size: 11px;
        color: #cbd5e1;
        font-weight: 600;
      }
      .domain {
        margin-top: 5px;
        font-size: 11.5px;
        font-weight: 700;
        color: #38bdf8;
        word-break: break-all;
      }
      .reason {
        margin-top: 3px;
        font-size: 11px;
        color: #cbd5e1;
      }
    `;

    tooltipEl = document.createElement("div");
    tooltipEl.className = "tip";
    shadowRoot.appendChild(style);
    shadowRoot.appendChild(tooltipEl);
    (document.body || document.documentElement).appendChild(hostEl);
    return tooltipEl;
  }

  function isInspectableHref(anchor) {
    if (!anchor || !anchor.href) return null;
    const rawAttr = (anchor.getAttribute("href") || "").trim();
    if (!rawAttr || rawAttr.startsWith("#")) return null;
    const lowerAttr = rawAttr.toLowerCase();
    if (
      lowerAttr.startsWith("javascript:") ||
      lowerAttr.startsWith("mailto:") ||
      lowerAttr.startsWith("tel:") ||
      lowerAttr.startsWith("data:")
    ) {
      return null;
    }
    try {
      const parsed = new URL(anchor.href, window.location.href);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return null;
      const host = parsed.hostname.toLowerCase();
      if (host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]") {
        return null;
      }
      // Ignore pure same-page hash jump links
      if (
        parsed.origin === window.location.origin &&
        parsed.pathname === window.location.pathname &&
        parsed.search === window.location.search &&
        parsed.hash
      ) {
        return null;
      }
      return parsed.href;
    } catch {
      return null;
    }
  }

  function positionTooltip(tip, anchor) {
    const rect = anchor ? anchor.getBoundingClientRect() : null;
    const margin = 10;
    const estWidth = 285;
    const estHeight = tip.offsetHeight || 86;

    let left = lastPointer.x ? lastPointer.x + 12 : (rect ? rect.left : 20);
    let top = rect ? rect.bottom + 8 : lastPointer.y + 16;

    if (left + estWidth + margin > window.innerWidth) {
      left = Math.max(margin, window.innerWidth - estWidth - margin);
    }
    if (top + estHeight + margin > window.innerHeight) {
      top = rect ? Math.max(margin, rect.top - estHeight - 8) : Math.max(margin, lastPointer.y - estHeight - 12);
    }

    tip.style.left = `${Math.round(left)}px`;
    tip.style.top = `${Math.round(top)}px`;
  }

  function escapeHtml(text) {
    return String(text || "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function renderLoading(url, anchor) {
    const tip = ensureTooltip();
    let domain = url;
    try {
      domain = new URL(url).hostname;
    } catch {
      // keep raw
    }
    tip.className = "tip visible";
    tip.innerHTML = `
      <div class="row">
        <span class="brand">SentinelAI Preview</span>
        <span class="badge LOADING">Checking...</span>
      </div>
      <div class="domain">${escapeHtml(domain)}</div>
    `;
    positionTooltip(tip, anchor);
  }

  function renderResult(url, data, anchor) {
    if (activeUrl !== url) return;
    if (!data || data.disabled) {
      hideTooltip();
      return;
    }
    const tip = ensureTooltip();
    const isUnavailable = data.status === "backend_unavailable";
    const statusClass = isUnavailable ? "UNAVAILABLE" : data.verdict || "INCONCLUSIVE";
    const icons = {
      SAFE: "&#10003;",
      SUSPICIOUS: "&#9888;",
      UNSAFE: "&#10005;",
      INCONCLUSIVE: "?",
      UNAVAILABLE: "!",
    };
    const labelMap = {
      en: { risk: "Risk", preclick: "Pre-click check" },
      hi: { risk: "जोखिम", preclick: "क्लिक-पूर्व जांच" },
      hinglish: { risk: "Risk", preclick: "Click se pehle check" },
    }[data.language || "en"] || { risk: "Risk", preclick: "Pre-click check" };
    const label = isUnavailable ? "UNAVAILABLE" : statusClass;
    const scoreText =
      !isUnavailable && data.risk_score !== null && data.risk_score !== undefined
        ? `${labelMap.risk} ${data.risk_score}/100`
        : labelMap.preclick;
    const domain = data.domain || (() => {
      try {
        return new URL(url).hostname;
      } catch {
        return url;
      }
    })();
    const reason = (data.reasons && data.reasons[0]) || "Hover preview complete.";

    tip.className = `tip ${statusClass} visible`;
    tip.innerHTML = `
      <div class="row">
        <span class="badge ${statusClass}">${icons[statusClass] || ""} ${escapeHtml(label)}</span>
        <span class="score">${escapeHtml(scoreText)}</span>
      </div>
      <div class="domain">${escapeHtml(domain)}</div>
      <div class="reason">${escapeHtml(reason)}</div>
    `;
    positionTooltip(tip, anchor);
  }

  function hideTooltip() {
    clearTimeout(hoverTimer);
    activeUrl = null;
    activeAnchor = null;
    if (tooltipEl) {
      tooltipEl.className = "tip";
    }
  }

  function savePageCache(url, data) {
    if (pageCache.size >= MAX_PAGE_CACHE) {
      const oldestKey = pageCache.keys().next().value;
      pageCache.delete(oldestKey);
    }
    pageCache.set(url, data);
  }

  async function inspectHoveredLink(url, anchor) {
    if (!chrome?.runtime?.id) return;
    if (pageCache.has(url)) {
      renderResult(url, pageCache.get(url), anchor);
      return;
    }

    const loadingTimer = setTimeout(() => {
      if (activeUrl === url) {
        renderLoading(url, anchor);
      }
    }, LOADING_FLASH_MS);

    try {
      const resp = await chrome.runtime.sendMessage({
        type: "CHECK_LINK_HOVER",
        url,
      });
      clearTimeout(loadingTimer);
      if (activeUrl !== url) return;
      if (resp && resp.state) {
        if (!resp.state.disabled && resp.state.status !== "backend_unavailable") {
          savePageCache(url, resp.state);
        }
        renderResult(url, resp.state, anchor);
      } else {
        hideTooltip();
      }
    } catch {
      clearTimeout(loadingTimer);
      hideTooltip();
    }
  }

  document.addEventListener(
    "mouseover",
    (event) => {
      const anchor = event.target && event.target.closest ? event.target.closest("a[href]") : null;
      if (!anchor) return;
      const targetUrl = isInspectableHref(anchor);
      if (!targetUrl) return;

      clearTimeout(hideTimer);
      clearTimeout(hoverTimer);
      activeUrl = targetUrl;
      activeAnchor = anchor;
      lastPointer = { x: event.clientX || 0, y: event.clientY || 0 };

      if (pageCache.has(targetUrl)) {
        renderResult(targetUrl, pageCache.get(targetUrl), anchor);
        return;
      }

      hoverTimer = setTimeout(() => {
        if (activeUrl === targetUrl) {
          inspectHoveredLink(targetUrl, anchor);
        }
      }, HOVER_DELAY_MS);
    },
    true
  );

  document.addEventListener(
    "mousemove",
    (event) => {
      lastPointer = { x: event.clientX || 0, y: event.clientY || 0 };
      if (tooltipEl && activeAnchor && tooltipEl.classList.contains("visible")) {
        positionTooltip(tooltipEl, activeAnchor);
      }
    },
    true
  );

  document.addEventListener(
    "mouseout",
    (event) => {
      if (!activeAnchor) return;
      const related = event.relatedTarget;
      if (related && activeAnchor.contains(related)) return;
      clearTimeout(hoverTimer);
      hideTimer = setTimeout(hideTooltip, HIDE_DELAY_MS);
    },
    true
  );

  window.addEventListener("scroll", hideTooltip, { passive: true });
})();
