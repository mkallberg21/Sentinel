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
    try {
      await api.tabs.update(details.tabId, { url: a.to });
    } catch (e) {
      globalThis.lastDecision.updateError = String(e && e.message);
    }
  }
});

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
