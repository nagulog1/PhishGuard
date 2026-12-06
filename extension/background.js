// PhishGuard service worker.
// Checks a URL only when you navigate to it or hover a link; nothing else leaves the browser.

const DEFAULTS = { apiBase: "http://127.0.0.1:8000", hoverChecks: true, interstitial: true };
const CACHE_TTL_MS = 30 * 60 * 1000;
const CACHE_MAX = 2000;
const cache = new Map(); // url -> { at, result }
const tabResults = new Map(); // tabId -> result
const inflight = new Map(); // url -> Promise

const BADGE = {
  safe: { text: "OK", color: "#1e8e3e" },
  suspicious: { text: "!", color: "#f29900" },
  phishing: { text: "!!", color: "#d93025" },
  error: { text: "?", color: "#80868b" },
};

async function settings() {
  return { ...DEFAULTS, ...(await chrome.storage.sync.get(Object.keys(DEFAULTS))) };
}

export function isCheckable(url) {
  try {
    const u = new URL(url);
    if (!["http:", "https:"].includes(u.protocol)) return false;
    if (["localhost", "127.0.0.1", "[::1]"].includes(u.hostname)) return false;
    return true;
  } catch {
    return false;
  }
}

async function check(url) {
  const hit = cache.get(url);
  if (hit && Date.now() - hit.at < CACHE_TTL_MS) return { ...hit.result, fromCache: true };
  if (inflight.has(url)) return inflight.get(url);
  const p = (async () => {
    const { apiBase } = await settings();
    const ctrl = new AbortController();
    const timer = setTimeout(() => ctrl.abort(), 3000);
    try {
      const r = await fetch(`${apiBase}/check`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ url }),
        signal: ctrl.signal,
      });
      if (!r.ok) throw new Error(`API ${r.status}`);
      const result = await r.json();
      cache.set(url, { at: Date.now(), result });
      if (cache.size > CACHE_MAX) cache.delete(cache.keys().next().value);
      return result;
    } catch (e) {
      return { verdict: "error", score: null, reasons: [{ text: `PhishGuard API unreachable (${e.message})` }] };
    } finally {
      clearTimeout(timer);
      inflight.delete(url);
    }
  })();
  inflight.set(url, p);
  return p;
}

async function setBadge(tabId, result) {
  const b = BADGE[result.verdict] || BADGE.error;
  tabResults.set(tabId, result);
  try {
    await chrome.action.setBadgeText({ tabId, text: b.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: b.color });
    await chrome.action.setTitle({ tabId, title: `PhishGuard: ${result.verdict}` });
  } catch {
    /* tab closed */
  }
}

async function consumeAllowOnce(url) {
  const { allowOnce = {} } = await chrome.storage.session.get("allowOnce");
  if (allowOnce[url] && allowOnce[url] > Date.now()) {
    delete allowOnce[url];
    await chrome.storage.session.set({ allowOnce });
    return true;
  }
  return false;
}

const WARNING_PAGE = chrome.runtime.getURL("warning.html");

chrome.webNavigation.onBeforeNavigate.addListener(async (d) => {
  if (d.frameId !== 0 || !isCheckable(d.url)) return;
  const result = await check(d.url);
  await setBadge(d.tabId, result);
  const { interstitial } = await settings();
  if (interstitial && result.verdict === "phishing" && !(await consumeAllowOnce(d.url))) {
    const q = new URLSearchParams({ u: d.url });
    chrome.tabs.update(d.tabId, { url: `${WARNING_PAGE}?${q}` });
  }
});

// Chrome resets per-tab badges when a page commits, so re-apply the stored result.
chrome.webNavigation.onCommitted.addListener(async (d) => {
  if (d.frameId !== 0 || !isCheckable(d.url)) return;
  const result = await check(d.url);
  await setBadge(d.tabId, result);
});

chrome.tabs.onRemoved.addListener((tabId) => tabResults.delete(tabId));

chrome.runtime.onMessage.addListener((msg, sender, sendResponse) => {
  (async () => {
    if (msg.type === "check") {
      const { hoverChecks } = await settings();
      if (msg.source === "hover" && !hoverChecks) return sendResponse(null);
      if (!isCheckable(msg.url)) return sendResponse(null);
      return sendResponse(await check(msg.url));
    }
    if (msg.type === "allowOnce") {
      const { allowOnce = {} } = await chrome.storage.session.get("allowOnce");
      allowOnce[msg.url] = Date.now() + 60 * 1000; // must be used within a minute
      await chrome.storage.session.set({ allowOnce });
      return sendResponse({ ok: true });
    }
    if (msg.type === "tabResult") {
      return sendResponse(tabResults.get(msg.tabId) || null);
    }
    sendResponse(null);
  })();
  return true; // async response
});
