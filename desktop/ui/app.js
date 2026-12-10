const { invoke } = window.__TAURI__.core;
const { listen } = window.__TAURI__.event;
const $ = (id) => document.getElementById(id);

function show(el, v) {
  el.className = (el.id === "guard-banner" ? "banner " : "result ") + v.level;
  el.textContent = v.headline;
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
  try { show($("result"), await invoke("check", { text: t })); }
  catch (e) { show($("result"), { level: "caution", headline: "Could not check: " + e, erased: false }); }
  refresh();
});
$("enroll").addEventListener("click", async () => {
  try { const id = await invoke("enroll", { uri: $("uri").value.trim() }); $("uri").value = ""; $("enrolled").textContent = "Enrolled with " + id; }
  catch (e) { $("enrolled").textContent = "That enrollment link was not accepted."; }
  refresh();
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
listen("link-guard", (ev) => { show($("guard-banner"), ev.payload); refresh(); });
refresh();
