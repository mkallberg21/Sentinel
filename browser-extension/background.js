// Link Guard background worker. Each top-level page load is sent to the Sentinel app on
// this computer (native messaging); nothing goes to any server. A page that impersonates
// an institution is replaced by a warning before you can type into it.
import { HOST_NAME, Pending, action, cacheKey, shouldCheck } from "./policy.js";

const api = globalThis.browser ?? globalThis.chrome;
const WARNING = api.runtime.getURL("warning.html");
const cache = new Map(); // origin -> verdict, this session only
const allowOnce = new Set(); // origins the user chose to open anyway, this session only
const pending = new Pending();
let port = null;

function connect() {
  if (port) return port;
  if (!api.runtime.connectNative) return null; // Safari: one message at a time instead
  try {
    port = api.runtime.connectNative(HOST_NAME);
  } catch (e) {
    port = null;
    return null;
  }
  port.onMessage.addListener((m) => pending.settle(m));
  port.onDisconnect.addListener(() => {
    pending.failAll(api.runtime.lastError?.message || "disconnected");
    port = null;
  });
  return port;
}

function ask(url) {
  if (!api.runtime.connectNative) {
    // Safari (iOS and macOS): the containing app's extension handler answers each message
    return Promise.race([
      api.runtime.sendNativeMessage(HOST_NAME, { id: 0, type: "check-link", url }).catch((e) => ({ error: String(e) })),
      new Promise((r) => setTimeout(() => r({ error: "timeout" }), 3000)),
    ]);
  }
  return new Promise((resolve) => {
    const p = connect();
    if (!p) return resolve({ error: "not installed" });
    const id = pending.add(resolve);
    try {
      p.postMessage({ id, type: "check-link", url });
    } catch (e) {
      pending.settle({ id, error: String(e) });
    }
    setTimeout(() => pending.settle({ id, error: "timeout" }), 3000);
  });
}

async function badge(tabId, a) {
  try {
    await api.action.setBadgeText({ tabId, text: a.badge });
    await api.action.setBadgeBackgroundColor({ tabId, color: a.badge === "!" ? "#b42318" : a.badge === "ok" ? "#1f7a3a" : "#9a6700" });
    await api.action.setTitle({ tabId, title: a.title || "Sentinel Link Guard" });
  } catch {}
}

api.webNavigation.onBeforeNavigate.addListener(async (details) => {
  if (!shouldCheck(details, allowOnce)) return;
  const key = cacheKey(details.url);
  let v = cache.get(key);
  if (!v) {
    v = await ask(details.url);
    if (!v.error) cache.set(key, { level: v.level, headline: v.headline, institution: v.institution });
  }
  const a = action(v, details.url, WARNING);
  await badge(details.tabId, a);
  globalThis.lastDecision = { level: v.level, error: v.error, kind: a.kind }; // diagnostics, no address
  if (a.kind === "redirect") {
    // The site's own load is still in flight and can cancel our switch to the warning,
    // so the switch is repeated when that load commits or fails (see below).
    redirects.set(details.tabId, { from: details.url, to: a.to });
    await toWarning(details.tabId);
  }
});

const redirects = new Map(); // tabId -> { from, to } until the warning page is showing

async function toWarning(tabId) {
  const r = redirects.get(tabId);
  if (!r) return;
  try {
    await api.tabs.update(tabId, { url: r.to });
  } catch (e) {
    globalThis.lastDecision.updateError = String(e && e.message);
  }
}

function settled(details) {
  if (details.frameId !== 0) return;
  const r = redirects.get(details.tabId);
  if (!r) return;
  if (details.url.startsWith(WARNING)) {
    redirects.delete(details.tabId);
  } else if (details.url === r.from || details.url.startsWith("chrome-error:") || details.url.startsWith("about:")) {
    toWarning(details.tabId);
  } else {
    redirects.delete(details.tabId); // the user went somewhere else
  }
}
api.webNavigation.onCommitted.addListener(settled);
api.webNavigation.onErrorOccurred.addListener(settled);
api.tabs.onRemoved.addListener((tabId) => redirects.delete(tabId));

api.runtime.onMessage.addListener((m, sender, reply) => {
  if (m && m.type === "allow-once" && sender.url && sender.url.startsWith(WARNING)) {
    const k = cacheKey(m.url);
    if (k) allowOnce.add(k);
    reply({ ok: true });
  } else if (m && m.type === "status") {
    ask("https://sentinel.invalid/").then((v) => reply({ connected: !v.error }));
    return true;
  }
});
