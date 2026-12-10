const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

function show(el, v, url) {
  el.className = (el.id === "guard-banner" ? "banner " : "result ") + v.level;
  el.textContent = v.headline;
  if (v.kind === "shop" && v.level !== "ok") {
    const ul = document.createElement("ul");
    ul.className = "why";
    for (const w of v.why || []) { const li = document.createElement("li"); li.textContent = w; ul.append(li); }
    el.append(ul);
    if (v.brand_site) { const p = document.createElement("span"); p.className = "small"; p.textContent = "The real store: " + v.brand_site; el.append(p); }
    if (url) {
      const b = document.createElement("button");
      b.className = "secondary";
      b.textContent = "Report this scam store";
      b.onclick = async () => {
        try { await invoke("shop_report", { url }); b.textContent = "Reported. Thank you."; }
        catch (e) { b.textContent = "Could not report: " + e; }
        b.disabled = true;
      };
      el.append(b);
    }
  }
  const s = document.createElement("span");
  s.className = "small";
  s.textContent = v.erased ? "Checked on this computer; inspection memory erased and verified." : "Erasure not verified.";
  el.appendChild(s);
}

async function refresh() {
  const s = await invoke("status");
  $("lock").textContent = s.locked
    ? `Protected memory: locked in RAM (${s.arch}).`
    : `Protected memory: not locked (${s.lock_detail}).`;
  $("receipts").textContent = `${s.receipts.verified} of ${s.receipts.kept} checks have a verified erasure receipt.`;
  $("enrolled").textContent = s.enrolled.length ? `Enrolled with: ${s.enrolled.join(", ")}` : "Not enrolled with any institution yet.";
  $("guard").checked = s.guard;
  const ul = $("institutions");
  ul.replaceChildren(...(s.institutions || []).map((i) => {
    const li = document.createElement("li");
    li.textContent = i.safe_route && i.safe_route.phone ? `${i.name}: ${i.safe_route.phone}` : i.name;
    return li;
  }));
}

$("text").addEventListener("input", () => { $("check").disabled = !$("text").value.trim(); });
$("check").addEventListener("click", async () => {
  const t = $("text").value;
  $("text").value = "";
  $("check").disabled = true;
  try { show($("result"), await invoke("check", { text: t }), /^\s*https?:\/\/\S+\s*$/.test(t) ? t.trim() : null); }
  catch (e) { show($("result"), { level: "caution", headline: "Could not check: " + e, erased: false }); }
  refresh();
});
$("enroll").addEventListener("click", async () => {
  try { const id = await invoke("enroll", { uri: $("uri").value.trim() }); $("uri").value = ""; $("enrolled").textContent = "Enrolled with " + id; }
  catch (e) { $("enrolled").textContent = "That enrollment link was not accepted."; }
  refresh();
});
$("vc-go").addEventListener("click", async () => {
  const out = $("vc-out");
  out.className = "result";
  out.textContent = "Checking...";
  try {
    const r = await invoke("verify_caller", { number: $("vc-number").value, claimed: $("vc-name").value });
    out.className = "result " + ({ confirmed: "verified", "not-confirmed": "danger", "not-their-number": "danger" }[r.result] || "caution");
    out.textContent = r.headline;
  } catch (e) { out.className = "result caution"; out.textContent = String(e); }
});
$("guard").addEventListener("change", (e) => invoke("set_guard", { on: e.target.checked }));
$("mode").addEventListener("change", (e) => invoke("set_mode", { mode: e.target.value }));
$("demo").addEventListener("click", async () => {
  const r = await invoke("run_demo");
  $("demo-out").textContent = `${r.passed} of ${r.total} checks passed on this computer`;
});
async function browserStatus() {
  const b = await invoke("browser_protection");
  $("browser-out").textContent = b.installed ? "Connected. Install the Sentinel Link Guard extension in your browser." : "Not connected yet.";
}
$("browser").addEventListener("click", async () => {
  try { const done = await invoke("install_browser_protection"); $("browser-out").textContent = "Connected for " + done.join(", ") + ". Install the Sentinel Link Guard extension in your browser."; }
  catch (e) { $("browser-out").textContent = "Could not connect: " + e; }
});
browserStatus();
const LABEL = { danger: "Impostor", caution: "Caution", ok: "OK", verified: "Verified" };
$("m-scan").addEventListener("click", async () => {
  const host = $("m-host").value.trim(), user = $("m-user").value.trim(), password = $("m-pass").value;
  if (!host || !user || !password) { $("m-out").textContent = "Enter the server, your address and an app password."; return; }
  $("m-scan").disabled = true;
  $("m-out").textContent = "Checking...";
  try {
    const list = await invoke("mail_scan", { account: { host, user, password, port: 993 } });
    $("m-pass").value = "";
    const bad = list.filter((m) => m.level === "danger").length;
    $("m-out").textContent = `${list.length} checked, ${bad} impersonating`;
    $("m-list").replaceChildren(...list.map((m) => {
      const li = document.createElement("li");
      li.className = m.level;
      const tag = document.createElement("span"); tag.className = "tag"; tag.textContent = LABEL[m.level] || m.level;
      const who = document.createElement("span"); who.className = "who"; who.textContent = m.from || "(no sender)";
      const what = document.createElement("span"); what.className = "what";
      what.textContent = `${m.headline}${m.date ? " · " + new Date(m.date).toLocaleString() : ""}`;
      li.append(tag, who, what);
      return li;
    }));
  } catch (e) {
    $("m-out").textContent = "Could not check: " + e;
  } finally {
    $("m-scan").disabled = false;
    refresh();
  }
});
function alertItem(a) {
  const li = document.createElement("li");
  li.className = a.kind === "high-risk-chain" || a.kind === "action-held" ? "danger" : "";
  // the alert's own time, shown in this computer's time zone
  const when = a.minute ? new Date(a.minute * 1000).toLocaleString() + ": " : "";
  li.textContent = when + String(a.text || "").replace(/^At \d\d:\d\d UTC, /, "");
  return li;
}
async function guardianRefresh() {
  const g = await invoke("guardian_status");
  if (g.relay && !$("g-relay").value) $("g-relay").value = g.relay;
  $("g-protected-off").classList.toggle("hidden", !!g.protected);
  $("g-protected-on").classList.toggle("hidden", !g.protected);
  if (g.protected) {
    $("g-pcode").textContent = g.protected.code;
    if (g.protected.waiting) $("g-pout").textContent = `${g.protected.waiting} alert(s) waiting to reach the relay.`;
  }
  $("g-guardian-off").classList.toggle("hidden", !!g.guardian);
  $("g-guardian-on").classList.toggle("hidden", !g.guardian);
  if (g.guardian) {
    $("g-link").value = g.guardian.uri;
    $("g-gcode").textContent = g.guardian.code
      ? `Paired. Code: ${g.guardian.code} (it should match their screen).`
      : "Waiting for their device to pair. Press Check for alerts after they paste the link.";
    $("g-alerts").replaceChildren(...(g.shown || []).slice().reverse().map(alertItem));
  }
}
$("g-pair").addEventListener("click", async () => {
  try {
    const code = await invoke("guardian_pair", { uri: $("g-uri").value, relay: $("g-relay").value });
    $("g-uri").value = "";
    $("g-pout").textContent = `Paired. Check that your family member sees the code ${code}.`;
  } catch (e) { $("g-pout").textContent = String(e); }
  guardianRefresh();
});
$("g-create").addEventListener("click", async () => {
  try { await invoke("guardian_create", { relay: $("g-relay").value }); $("g-gout").textContent = ""; }
  catch (e) { $("g-gout").textContent = String(e); }
  guardianRefresh();
});
$("g-copy").addEventListener("click", () => navigator.clipboard.writeText($("g-link").value));
$("g-collect").addEventListener("click", async () => {
  try {
    const n = await invoke("guardian_collect");
    $("g-gout").textContent = n.length ? `${n.length} new` : "No new alerts.";
  } catch (e) { $("g-gout").textContent = String(e); }
  guardianRefresh();
});
$("g-summary").addEventListener("click", async () => {
  try { await invoke("guardian_summary"); $("g-pout").textContent = "Summary sent."; }
  catch (e) { $("g-pout").textContent = String(e); }
});
$("g-unpair-p").addEventListener("click", async () => { await invoke("guardian_unpair", { role: "protected" }); $("g-pout").textContent = ""; guardianRefresh(); });
$("g-unpair-g").addEventListener("click", async () => { await invoke("guardian_unpair", { role: "guardian" }); $("g-gout").textContent = ""; guardianRefresh(); });
guardianRefresh();
setInterval(() => { if (!$("g-guardian-on").classList.contains("hidden")) $("g-collect").click(); }, 60000);
listen("link-guard", (ev) => { show($("guard-banner"), ev.payload); refresh(); });
refresh();
