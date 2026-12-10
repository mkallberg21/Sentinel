// Pure decisions for the Link Guard extension (no browser APIs), so they can be tested
// in Node: `node --test browser-extension/test/`.

export const HOST_NAME = "com.projectrobz.sentinel";

/** Only top-level page loads over http(s) are checked; never our own pages. */
export function shouldCheck(details, allowOnce) {
  if (details.frameId !== 0) return false;
  let u;
  try { u = new URL(details.url); } catch { return false; }
  if (u.protocol !== "http:" && u.protocol !== "https:") return false;
  if (allowOnce && allowOnce.has(u.origin)) return false;
  return true;
}

/** Cache verdicts per origin for the session (origin and verdict only, no paths). */
export function cacheKey(url) {
  try { return new URL(url).origin; } catch { return null; }
}

/**
 * What to do with a verdict from the app:
 *  danger  -> show the warning page instead of the site
 *  caution naming an institution (a site using a registered institution's name that is
 *          not one of its sites) -> show the warning page, softer wording
 *  other caution -> let it load, mark the toolbar icon
 *  ok / verified -> let it load
 * An error (app not installed or not answering) fails open: browsing is never blocked
 * because the checker is missing, and the icon says protection is off.
 */
export function action(verdict, url, warningPage) {
  if (!verdict || verdict.error) {
    return { kind: "allow", badge: "off", title: "Sentinel is not connected: links are not being checked" };
  }
  switch (verdict.level) {
    case "danger": {
      if (verdict.kind === "shop") {
        // Shop Check: a scam store. Reasons and the brand's real site go to the warning page.
        const q = new URLSearchParams({ u: url, h: verdict.headline || "This looks like a scam store", m: "shop" });
        if (Array.isArray(verdict.why)) q.set("w", verdict.why.slice(0, 8).join("\n"));
        if (verdict.brand_site) q.set("b", verdict.brand_site);
        return { kind: "redirect", to: `${warningPage}?${q}`, badge: "!", title: verdict.headline };
      }
      const q = new URLSearchParams({ u: url, h: verdict.headline || "This site is not who it claims to be" });
      return { kind: "redirect", to: `${warningPage}?${q}`, badge: "!", title: verdict.headline };
    }
    case "caution": {
      if (verdict.institution) {
        const q = new URLSearchParams({ u: url, h: verdict.headline || "", i: verdict.institution, m: "caution" });
        return { kind: "redirect", to: `${warningPage}?${q}`, badge: "?", title: verdict.headline };
      }
      return { kind: "allow", badge: "?", title: verdict.headline };
    }
    case "verified":
      return { kind: "allow", badge: "ok", title: verdict.headline };
    default:
      return { kind: "allow", badge: "", title: "Sentinel: no problems found" };
  }
}

/** Native messaging request/response matching by id. */
export class Pending {
  constructor() { this.next = 1; this.waiting = new Map(); }
  add(resolve) { const id = this.next++; this.waiting.set(id, resolve); return id; }
  settle(msg) {
    const r = this.waiting.get(msg && msg.id);
    if (!r) return false;
    this.waiting.delete(msg.id);
    r(msg);
    return true;
  }
  failAll(error) { for (const r of this.waiting.values()) r({ error }); this.waiting.clear(); }
}
