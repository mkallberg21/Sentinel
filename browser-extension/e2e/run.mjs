// End-to-end test: a real Chromium loads the Link Guard extension, which talks to the
// real sentinel-desktop binary over native messaging.
//   node browser-extension/e2e/run.mjs <path-to-sentinel-desktop>
// Registers the native host for Chromium only (this user), opens an impersonating link
// and a harmless local page, and checks what the browser shows.
import { chromium } from "playwright";
import { mkdtempSync, mkdirSync, writeFileSync } from "node:fs";
import { createServer } from "node:http";
import { tmpdir, homedir } from "node:os";
import { join, resolve, dirname } from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const ext = resolve(here, "..");
const exe = resolve(process.argv[2] || "");
const HOST = "com.projectrobz.sentinel";
const ID = "pdodfgndkgpnamcplicmmiknebnhepig";
const profile = mkdtempSync(join(tmpdir(), "sentinel-e2e-"));
let failures = 0;
const check = (ok, what) => { console.log(`${ok ? "PASS" : "FAIL"} ${what}`); if (!ok) failures++; };

// register the host for Chromium
const manifest = { name: HOST, description: "Sentinel e2e", path: exe, type: "stdio", allowed_origins: [`chrome-extension://${ID}/`] };
const mfile = join(profile, `${HOST}.json`);
writeFileSync(mfile, JSON.stringify(manifest));
if (process.platform === "win32") {
  execFileSync("reg", ["add", `HKCU\\Software\\Chromium\\NativeMessagingHosts\\${HOST}`, "/ve", "/t", "REG_SZ", "/d", mfile, "/f"]);
} else {
  const dirs = process.platform === "darwin"
    ? ["Chromium", "Google/Chrome for Testing", "Google/Chrome"].map((b) => join(homedir(), "Library/Application Support", b, "NativeMessagingHosts"))
    : ["chromium", "google-chrome-for-testing", "google-chrome"].map((b) => join(homedir(), ".config", b, "NativeMessagingHosts"));
  dirs.push(join(profile, "NativeMessagingHosts"));
  for (const d of dirs) { mkdirSync(d, { recursive: true }); writeFileSync(join(d, `${HOST}.json`), JSON.stringify(manifest)); }
}

const STORES = {
  "/scam-store": "<title>Cozy Valley Boutique</title><h1>Cozy Valley Boutique</h1><p>After 23 years we are closing our store. Everything 80% off!</p><p>Sale ends in 02:14:55</p><p>Linen throw blanket $14.99 <button>Add to cart</button></p><p>Questions: cozyvalley.help@gmail.com</p>",
  "/real-store": "<title>Trail Supply</title><h1>Trail Supply</h1><p>Spring sale: 20% off select tents.</p><p>Camp stove $89.95 <button>Add to cart</button></p><p>We accept Visa, Mastercard and PayPal. Free returns within 30 days.</p>",
  "/iffy-store": "<title>Handmade Soap</title><p>Goat milk soap $8.00 <button>Add to cart</button></p><p>Today only! Contact thistlefarm.soap@gmail.com</p>",
  "/p": "<title>YETI clearance</title><p>Rambler tumbler $9.99 <button>Add to cart</button></p>",
};
const server = createServer((req, res) => {
  res.writeHead(200, { "content-type": "text/html" });
  res.end(STORES[req.url] || "<title>local</title><p>hello</p>");
});
await new Promise((r) => server.listen(0, "127.0.0.1", r));
const local = `http://127.0.0.1:${server.address().port}/`;

const ctx = await chromium.launchPersistentContext(profile, {
  channel: "chromium",
  headless: true,
  args: [`--disable-extensions-except=${ext}`, `--load-extension=${ext}`, "--host-resolver-rules=MAP yeti-clearance.shop 127.0.0.1"],
});
try {
  let [sw] = ctx.serviceWorkers();
  if (!sw) sw = await ctx.waitForEvent("serviceworker");
  check(sw.url().startsWith(`chrome-extension://${ID}/`), `extension loaded with the fixed id (${sw.url()})`);
  // the native host answers the extension directly (diagnoses registration problems)
  const ping = await sw.evaluate(async () => {
    try { return await chrome.runtime.sendNativeMessage("com.projectrobz.sentinel", { id: 1, type: "ping" }); }
    catch (e) { return { error: String(e && e.message) }; }
  });
  check(ping && ping.ok === true, `native host answers (${JSON.stringify(ping)})`);

  const page = await ctx.newPage();
  // 1. a harmless page loads normally
  await page.goto(local);
  await page.waitForTimeout(1500);
  check(page.url() === local && (await page.title()) === "local", `harmless page loads (${page.url()})`);

  // 2. a link impersonating Harbor Financial is replaced by the warning page. The page
  // follows the link itself, as when the user clicks it in a message.
  const bad = "https://harbor-secure-login.example/verify?acct=1";
  await page.evaluate((u) => { location.href = u; }, bad);
  // the browser's own view of the tab, polled from the extension
  const tabUrl = () => sw.evaluate(async () => (await chrome.tabs.query({})).map((t) => t.url).find((u) => u.includes("warning.html")) || "");
  let shown = "";
  for (let i = 0; i < 40 && !shown; i++) { await new Promise((r) => setTimeout(r, 250)); shown = await tabUrl(); }
  const onWarning = shown.startsWith(`chrome-extension://${ID}/warning.html`);
  check(onWarning, `impersonating link replaced by the warning page (${shown.slice(0, 80) || page.url().slice(0, 80)})`);
  if (!onWarning) {
    console.log("extension state:", JSON.stringify(await sw.evaluate(() => globalThis.lastDecision)));
    console.log("tabs:", JSON.stringify(await sw.evaluate(async () => (await chrome.tabs.query({})).map((t) => [t.url, t.pendingUrl, t.status]))));
  }
  const warn = ctx.pages().find((p) => p.url().includes("warning.html")) || page;
  await warn.waitForLoadState("domcontentloaded").catch(() => {});
  if (onWarning) {
    const h = await warn.textContent("#headline");
    const title = await warn.textContent("#title");
    check(/Harbor Financial/.test(title + h), `warning names the impersonated institution: "${title}" / "${h}"`);
    check(/\+1 800 555 0142/.test(h), "warning gives the institution's real number");
    check((await warn.textContent("#addr")) === bad, "warning shows the address that was stopped");
    if (process.env.SHOT) await warn.screenshot({ path: process.env.SHOT });
  }
  // control: Harbor's real domain is not stopped (it does not resolve here, so the
  // browser shows its own error page, but not Sentinel's warning)
  await page.goto("https://www.harborfinancial.example/login").catch(() => {});
  await page.waitForTimeout(2500);
  check(!page.url().includes("warning.html"), `the institution's real site is not stopped (${page.url().slice(0, 60)})`);
  // 4. Shop Check
  const port = server.address().port;
  const waitWarning = async (from) => {
    let u = "";
    for (let i = 0; i < 40 && !u; i++) {
      await new Promise((r) => setTimeout(r, 250));
      u = await sw.evaluate(async (f) => (await chrome.tabs.query({})).map((t) => t.url).find((x) => x.includes("warning.html") && x.includes(encodeURIComponent(f).slice(0, 20))) || "", from);
    }
    return u;
  };
  // 4a. a brand lookalike address is stopped before the page loads
  const look = `http://yeti-clearance.shop:${port}/p`;
  const shop = await ctx.newPage();
  await shop.goto(look).catch(() => {});
  let w = await waitWarning(look);
  check(w.includes("m=shop"), `YETI lookalike store replaced by the scam-store warning (${w.slice(0, 70)})`);
  if (w) {
    const wp = ctx.pages().find((p) => p.url() === w) || shop;
    await wp.waitForLoadState("domcontentloaded").catch(() => {});
    check(((await wp.getAttribute("#real", "href").catch(() => null)) || "") === "https://www.yeti.com", "warning links to the real YETI store");
    check(await wp.isVisible("#report").catch(() => false), "warning offers to report the store");
    if (process.env.SHOT_SHOP) await wp.screenshot({ path: process.env.SHOT_SHOP, fullPage: true });
  }
  // 4b. a store with no brand but the scam-store script is stopped after the page is read
  const scam = `http://127.0.0.1:${port}/scam-store`;
  const s2 = await ctx.newPage();
  await s2.goto(scam).catch(() => {});
  w = await waitWarning(scam);
  check(w.includes("m=shop") && /closing/.test(decodeURIComponent(w)), `scam-store page stopped with its reasons (${decodeURIComponent(w).slice(0, 90)})`);
  if (!w) console.log("shop state:", JSON.stringify(await sw.evaluate(() => globalThis.lastShop)));
  // 4c. a genuine store is left alone
  const real = `http://127.0.0.1:${port}/real-store`;
  const s3 = await ctx.newPage();
  await s3.goto(real);
  await s3.waitForTimeout(3000);
  check(s3.url() === real && (await s3.$("#sentinel-shop-banner")) === null, "a genuine store loads with no warning");
  // 4d. a store with weaker signs gets an in-page caution, not a block
  const iffy = `http://127.0.0.1:${port}/iffy-store`;
  const s4 = await ctx.newPage();
  await s4.goto(iffy);
  let b = null;
  for (let i = 0; i < 20 && !b; i++) { await s4.waitForTimeout(250); b = await s4.$("#sentinel-shop-banner"); }
  check(s4.url() === iffy && b !== null, "a store with weaker signs shows a caution banner and stays open");

  // 3. the app's verdict also marks the toolbar icon on the next harmless page
  await page.goto(local);
  await page.waitForTimeout(1000);
  check(page.url() === local, "browsing continues normally afterwards");
} finally {
  await ctx.close();
  server.close();
  if (process.platform === "win32") {
    try { execFileSync("reg", ["delete", `HKCU\\Software\\Chromium\\NativeMessagingHosts\\${HOST}`, "/f"]); } catch {}
  }
}
console.log(failures ? `${failures} check(s) failed` : "browser end-to-end passed");
process.exit(failures ? 1 : 0);
