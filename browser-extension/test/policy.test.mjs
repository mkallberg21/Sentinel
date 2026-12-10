import { test } from "node:test";
import assert from "node:assert/strict";
import { Pending, action, cacheKey, shouldCheck } from "../policy.js";

test("only top-level http(s) loads are checked", () => {
  assert.equal(shouldCheck({ frameId: 0, url: "https://a.example/x" }), true);
  assert.equal(shouldCheck({ frameId: 3, url: "https://a.example/x" }), false);
  assert.equal(shouldCheck({ frameId: 0, url: "chrome://settings" }), false);
  assert.equal(shouldCheck({ frameId: 0, url: "chrome-extension://abc/warning.html" }), false);
  assert.equal(shouldCheck({ frameId: 0, url: "not a url" }), false);
  assert.equal(shouldCheck({ frameId: 0, url: "https://a.example/y" }, new Set(["https://a.example"])), false);
});

test("cache key is the origin only, never the path or query", () => {
  assert.equal(cacheKey("https://bank.example/login?acct=123"), "https://bank.example");
});

test("danger redirects to the warning page with the headline", () => {
  const a = action({ level: "danger", headline: "Blocked: this is not Harbor Financial" }, "https://h.example/x", "chrome-extension://id/warning.html");
  assert.equal(a.kind, "redirect");
  const u = new URL(a.to);
  assert.equal(u.searchParams.get("u"), "https://h.example/x");
  assert.equal(u.searchParams.get("h"), "Blocked: this is not Harbor Financial");
});

test("caution naming an institution shows the softer warning; other caution and ok load", () => {
  const a = action({ level: "caution", headline: "x", institution: "Harbor Financial" }, "https://a.example/", "chrome-extension://id/warning.html");
  assert.equal(a.kind, "redirect");
  assert.equal(new URL(a.to).searchParams.get("m"), "caution");
  assert.equal(action({ level: "caution", headline: "x", institution: null }, "https://a", "w").kind, "allow");
  assert.equal(action({ level: "ok" }, "https://a", "w").kind, "allow");
  const off = action({ error: "not installed" }, "https://a", "w");
  assert.equal(off.kind, "allow");
  assert.equal(off.badge, "off");
});

test("responses are matched by id; failures settle everything waiting", () => {
  const p = new Pending();
  const got = [];
  const a = p.add((m) => got.push(["a", m]));
  p.add((m) => got.push(["b", m]));
  assert.equal(p.settle({ id: 999 }), false);
  assert.equal(p.settle({ id: a, level: "ok" }), true);
  assert.equal(p.settle({ id: a, level: "ok" }), false, "settled once");
  p.failAll("gone");
  assert.deepEqual(got, [["a", { id: a, level: "ok" }], ["b", { error: "gone" }]]);
});

test("the extension id fixed by the manifest key matches the one the app registers", async () => {
  const { readFileSync } = await import("node:fs");
  const { createHash } = await import("node:crypto");
  const m = JSON.parse(readFileSync(new URL("../manifest.json", import.meta.url)));
  const hex = createHash("sha256").update(Buffer.from(m.key, "base64")).digest("hex").slice(0, 32);
  const id = [...hex].map((c) => String.fromCharCode(97 + parseInt(c, 16))).join("");
  const host = readFileSync(new URL("../../desktop/src/native_host.rs", import.meta.url), "utf8");
  assert.ok(host.includes(`CHROMIUM_EXTENSION_ID: &str = "${id}"`), `app registers a different id than ${id}`);
  assert.ok(host.includes(`"${m.browser_specific_settings.gecko.id}"`));
});

test("a scam store goes to the warning page with its reasons and the brand's real site", () => {
  const v = { level: "danger", kind: "shop", headline: "Not the real YETI store. Likely a scam shop.", why: ["uses a brand's name but is not the brand's website", "discounts of 70% or more"], brand_site: "https://www.yeti.com" };
  const a = action(v, "https://yeti-clearance.shop/p", "chrome-extension://id/warning.html");
  assert.equal(a.kind, "redirect");
  const q = new URL(a.to).searchParams;
  assert.equal(q.get("m"), "shop");
  assert.deepEqual(q.get("w").split("\n"), v.why);
  assert.equal(q.get("b"), "https://www.yeti.com");
  // a caution from Shop Check does not interrupt the page (the in-page banner shows it)
  assert.equal(action({ level: "caution", kind: "shop", headline: "Be careful" }, "https://s.example", "w").kind, "allow");
});
