// Shop Check content script. Runs on every page but does nothing unless the page looks
// like a store (a cart or checkout control and prices). Then it sends the page's address,
// title, visible text (capped) and the hosts its checkout points to, to the Sentinel app on
// this computer. Nothing is sent to any server.
(() => {
  const api = globalThis.browser ?? globalThis.chrome;
  if (window.top !== window || !/^https?:/.test(location.protocol)) return;
  const MAX = 20000;

  function looksLikeStore() {
    const t = (document.body && document.body.innerText) || "";
    const cart = /\b(add to (cart|bag|basket)|checkout|buy now|shopping cart)\b/i.test(t);
    const price = /[$€£]\s?\d/.test(t) || /\bUSD\b/.test(t);
    return cart && price;
  }

  function checkoutHosts() {
    const out = new Set();
    const add = (u) => { try { const h = new URL(u, location.href); if (/^https?:$/.test(h.protocol) && h.host !== location.host) out.add(h.origin); } catch {} };
    for (const f of document.querySelectorAll("form[action]")) add(f.getAttribute("action"));
    for (const a of document.querySelectorAll("a[href]")) {
      const h = a.getAttribute("href") || "";
      if (/checkout|cart|pay|order/i.test(h + " " + (a.textContent || ""))) add(h);
    }
    return [...out].slice(0, 20);
  }

  function banner(v) {
    if (document.getElementById("sentinel-shop-banner")) return;
    const host = document.createElement("div");
    host.id = "sentinel-shop-banner";
    host.style.cssText = "position:fixed;z-index:2147483647;left:12px;right:12px;bottom:12px;";
    const root = host.attachShadow({ mode: "closed" });
    const box = document.createElement("div");
    box.style.cssText = "font:14px/1.4 system-ui,sans-serif;background:#fff7e6;color:#5c3d00;border:2px solid #9a6700;border-radius:10px;padding:12px 14px;box-shadow:0 4px 16px rgba(0,0,0,.25)";
    const h = document.createElement("b");
    h.textContent = "Sentinel: " + (v.headline || "Be careful buying here.");
    const ul = document.createElement("ul");
    ul.style.margin = "6px 0";
    for (const w of v.why || []) { const li = document.createElement("li"); li.textContent = w; ul.append(li); }
    const row = document.createElement("div");
    const btn = (label, fn) => { const b = document.createElement("button"); b.textContent = label; b.style.cssText = "margin-right:8px;padding:5px 10px;border-radius:6px;border:1px solid #9a6700;background:#fff;cursor:pointer"; b.onclick = fn; row.append(b); return b; };
    const rep = btn("Report scam store", async () => {
      const r = await api.runtime.sendMessage({ type: "report-shop", url: location.href });
      rep.textContent = r && r.reported ? "Reported. Thank you." : "Could not report: " + ((r && r.error) || "no answer");
      rep.disabled = true;
    });
    btn("Dismiss", () => host.remove());
    box.append(h, ul, row);
    root.append(box);
    document.documentElement.append(host);
  }

  async function run() {
    if (!looksLikeStore()) return;
    const text = (document.body.innerText || "").slice(0, MAX);
    const v = await api.runtime.sendMessage({
      type: "check-shop",
      page: { url: location.href, title: document.title.slice(0, 300), text, checkout_hosts: checkoutHosts() },
    });
    if (v && v.level === "caution") banner(v);
  }
  // after the page has rendered its products
  if (document.readyState === "complete") setTimeout(run, 800);
  else addEventListener("load", () => setTimeout(run, 800), { once: true });
})();
