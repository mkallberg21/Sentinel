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
  const notice = $("registry-notice");
  notice.hidden = !(s.registry_notice || s.update_notice);
  notice.textContent = [s.registry_notice, s.update_notice].filter(Boolean).join(" ");
  $("lock").textContent = s.locked
    ? `Protected memory: locked in RAM (${s.arch}).`
    : `Protected memory: not locked (${s.lock_detail}).`;
  $("receipts").textContent = `${s.receipts.verified} of ${s.receipts.kept} checks have a verified erasure receipt.`;
  showEnrolled(s.enrolled);
  const names = Object.fromEntries((s.institutions || []).map((i) => [i.id, i.name]));
  const sel = $("sc-inst");
  const was = sel.value;
  sel.replaceChildren(...s.enrolled.map((id) => { const o = document.createElement("option"); o.value = id; o.textContent = names[id] || id; return o; }));
  if (s.enrolled.includes(was)) sel.value = was;
  $("sc-go").disabled = !s.enrolled.length;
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
function showEnrolled(ids) {
  const el = $("enrolled");
  el.textContent = ids.length ? "Enrolled with: " : "Not enrolled with any institution yet.";
  for (const id of ids) {
    const b = document.createElement("button");
    b.textContent = "Unenroll from " + id;
    b.addEventListener("click", async () => { await invoke("unenroll", { id }); refresh(); });
    el.append(" ", id, " ", b);
  }
}
$("enroll").addEventListener("click", async () => {
  try { await invoke("enroll", { uri: $("uri").value.trim() }); $("uri").value = ""; }
  catch (e) { const m = String(e); alert(m.startsWith("Enrolled with") ? m : "That enrollment link was not accepted."); }
  refresh();
});
const SHIELD_CLASS = { protected: "verified", check: "caution", at_risk: "danger", danger: "danger" };
const SHIELD_HEAD = {
  protected: "No problems found.",
  check: "A few things are worth fixing.",
  at_risk: "Something here is commonly used against people.",
  danger: "Act now.",
};
listen("shield-alert", (e) => {
  const b = $("guard-banner");
  const f = (e.payload.findings || [])[0];
  b.className = "banner danger";
  b.textContent = "Possible scam in progress. " + (f ? f.title + ". " + f.fix : "Hang up and call your bank on the number on your card.");
  window.scrollTo(0, 0);
});
$("shield-go").addEventListener("click", async () => {
  const out = $("shield-out");
  out.className = "result";
  out.textContent = "Scanning...";
  try {
    const r = await invoke("device_scan");
    out.className = "result " + (SHIELD_CLASS[r.level] || "caution");
    out.textContent = (r.scam_in_progress ? "Possible scam in progress. " : "") + SHIELD_HEAD[r.level] + " Safety score " + r.score + " of 100.";
    const ul = document.createElement("ul");
    ul.className = "why";
    for (const f of r.findings) {
      const li = document.createElement("li");
      const t = document.createElement("strong");
      t.textContent = f.title + ". ";
      li.append(t, f.why + " ", document.createElement("br"), "What to do: " + f.fix);
      ul.append(li);
    }
    if (r.findings.length) out.append(ul);
    if (r.not_checked.length) {
      const n = document.createElement("span");
      n.className = "small";
      n.textContent = "Could not check: " + r.not_checked.join(", ") + ".";
      out.append(n);
    }
  } catch (e) { out.className = "result caution"; out.textContent = String(e); }
});
$("pw-go").addEventListener("click", async () => {
  const out = $("pw-out");
  const pw = $("pw-in").value;
  $("pw-in").value = "";
  if (!pw) return;
  out.className = "result";
  out.textContent = "Checking...";
  try {
    const r = await invoke("password_check", { password: pw });
    out.className = "result " + (r.times > 0 ? "danger" : "verified");
    out.textContent = r.verdict;
  } catch (e) { out.className = "result caution"; out.textContent = String(e); }
});
// Account security check (change order 4): answers stay on this computer.
const ACCT_CHOICES = [["yes", "Yes"], ["no", "No"], ["not-sure", "Not sure"]];
function acctDraw(r) {
  const sum = $("acct-summary");
  sum.className = "result " + (r.urgent > 0 ? "danger" : r.done === r.total ? "verified" : "caution");
  sum.textContent = r.summary;
  const list = $("acct-list");
  list.replaceChildren();
  for (const l of r.lines) {
    const box = document.createElement("div");
    box.className = "acct-q";
    const q = document.createElement("p");
    q.textContent = l.question;
    const row = document.createElement("div");
    row.className = "row";
    for (const [value, label] of ACCT_CHOICES) {
      const b = document.createElement("button");
      b.textContent = label;
      b.className = l.answer === value ? "" : "secondary";
      b.addEventListener("click", async () => {
        try {
          acctDraw(await invoke("account_answer", { id: l.id, value }));
        } catch (e) { sum.className = "result caution"; sum.textContent = String(e); }
      });
      row.append(b);
    }
    box.append(q, row);
    if (l.status === "to-do" && l.fix) {
      const f = document.createElement("p");
      f.className = "small";
      f.textContent = l.why + " What to do: " + l.fix;
      box.append(f);
    }
    list.append(box);
  }
  const clear = document.createElement("button");
  clear.className = "secondary";
  clear.textContent = "Clear my answers";
  clear.addEventListener("click", async () => {
    try { acctDraw(await invoke("account_clear")); } catch (e) { sum.textContent = String(e); }
  });
  list.append(clear);
}
(async () => {
  try {
    acctDraw(await invoke("account_check"));
  } catch (e) { $("acct-summary").textContent = String(e); }
})();
$("acct-open").addEventListener("click", () => $("acct-list").classList.toggle("hidden"));
// Change order 3: shown only when this build switches it on.
(async () => {
  try {
    const f = await invoke("released_features");
    if (f.exposure_check) $("ex-box").classList.remove("hidden");
  } catch (e) { /* older build: leave hidden */ }
})();
$("ex-go").addEventListener("click", async () => {
  const out = $("ex-out");
  const v = $("ex-in").value.trim();
  if (!v) return;
  out.className = "result";
  out.textContent = "Checking...";
  try {
    const r = await invoke("exposure_check", { value: v });
    out.className = "result " + (r.breaches > 0 ? "danger" : "verified");
    out.textContent = r.verdict;
  } catch (e) { out.className = "result caution"; out.textContent = String(e); }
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
$("panic-go").addEventListener("click", async () => {
  const box = $("panic-out");
  box.classList.toggle("hidden");
  if (box.classList.contains("hidden")) return;
  const routes = await invoke("panic_routes");
  const alertOut = $("scammed-out");
  $("scammed-buttons").replaceChildren(...routes.filter((r) => r.enrolled).map((r) => {
    const b = document.createElement("button");
    b.className = "secondary";
    b.textContent = `I think I've been scammed: tell ${r.name}`;
    b.onclick = async () => {
      alertOut.className = "result";
      alertOut.textContent = "Sending...";
      const a = await invoke("member_alert", { institution: r.id, kind: "think-scammed" });
      alertOut.className = "result " + (a.sent ? "verified" : "caution");
      alertOut.textContent = a.headline;
    };
    return b;
  }));
  $("panic-routes").replaceChildren(...routes.filter((r, i) => r.enrolled || i < 3).map((r) => {
    const li = document.createElement("li");
    li.textContent = `${r.name}: ${r.phone}`;
    return li;
  }));
});
$("sc-go").addEventListener("click", async () => {
  const out = $("sc-out");
  out.className = "result";
  out.textContent = "Checking...";
  try {
    const r = await invoke("check_safe_code", { institution: $("sc-inst").value, code: $("sc-code").value });
    out.className = "result " + ({ match: "verified", "no-match": "danger" }[r.result] || "caution");
    out.textContent = r.headline;
  } catch (e) { out.className = "result caution"; out.textContent = String(e); }
});
$("sc-ask").addEventListener("click", async () => {
  const out = $("sc-ask-out");
  out.className = "result";
  out.textContent = "Sending...";
  const a = await invoke("member_alert", { institution: $("sc-inst").value, kind: "is-this-you" });
  out.className = "result " + (a.sent ? "verified" : "caution");
  out.textContent = a.headline;
});
let voiceOn = false;
function voiceShow(st) {
  const out = $("voice-out");
  if (st.warned) {
    out.className = "result danger";
    out.textContent = "This voice may be AI-generated. Do not send money or codes. Hang up and call back on a number you know.";
  } else {
    out.className = "result caution";
    out.textContent = `Listening to ${st.source}. ${st.windows} checks so far, no sign of an AI voice. This check can miss new voice generators.`;
  }
}
$("voice-go").addEventListener("click", async () => {
  voiceOn = await invoke("voice_listen", { on: !voiceOn });
  $("voice-go").textContent = voiceOn ? "Stop listening" : "Start listening";
  if (voiceOn) { const o = $("voice-out"); o.className = "result"; o.textContent = "Listening..."; }
});
let chalScores = null;
listen("voice", (ev) => {
  voiceShow(ev.payload);
  if (chalScores && ev.payload.last_score != null) chalScores.push(ev.payload.last_score);
});
$("voice-chal").addEventListener("click", async () => {
  const out = $("chal-out");
  const phrase = await invoke("voice_challenge");
  out.className = "result caution";
  if (!voiceOn) {
    out.textContent = `Ask them to repeat: "${phrase}". A recording cannot say it. Start listening first to have Sentinel check their voice while they answer.`;
    return;
  }
  chalScores = [];
  out.textContent = `Ask them to repeat: "${phrase}". Listening to their answer...`;
  setTimeout(async () => {
    const r = await invoke("voice_judge", { scores: chalScores });
    chalScores = null;
    out.className = "result " + ({ "sounded-synthetic": "danger", "no-sign-of-synthetic": "ok" }[r] || "caution");
    out.textContent = {
      "sounded-synthetic": "Their answer sounded AI-generated. Hang up and call back on a number you know.",
      "no-sign-of-synthetic": "No sign of an AI voice in their answer. This does not prove who they are: if they ask for money or codes, call back on a number you know.",
    }[r] || "Sentinel did not hear enough of their answer. Ask again, or hang up and call back.";
  }, 12000);
});
$("cw-save").addEventListener("click", async () => {
  const o = $("cw-out");
  try { await invoke("code_word_set", { word: $("cw-set").value }); $("cw-set").value = ""; o.className = "result ok"; o.textContent = "Code word saved."; }
  catch (e) { o.className = "result caution"; o.textContent = String(e); }
});
$("cw-check").addEventListener("click", async () => {
  const o = $("cw-out");
  const m = await invoke("code_word_check", { heard: $("cw-heard").value });
  $("cw-heard").value = "";
  o.className = "result " + (m === true ? "ok" : m === false ? "danger" : "caution");
  o.textContent = m === true ? "That matches the family code word." : m === false ? "That is not the family code word. Hang up and call them back on a number you know." : "No code word is set yet.";
});
listen("voice-stopped", (ev) => {
  voiceOn = false;
  $("voice-go").textContent = "Start listening";
  if (ev.payload) { const o = $("voice-out"); o.className = "result caution"; o.textContent = "Could not listen: " + ev.payload; }
});
$("vc-report").addEventListener("click", async () => {
  const out = $("vc-out");
  out.className = "result";
  try { await invoke("number_report", { number: $("vc-number").value }); out.textContent = "Reported. Thank you: once enough people report it, Sentinel warns everyone it calls."; }
  catch (e) { out.className = "result caution"; out.textContent = "Not reported: " + e; }
});
$("rs-go").addEventListener("click", async () => {
  const out = $("rs-out");
  out.className = "result";
  try { await invoke("sender_report", { channel: $("rs-channel").value, sender: $("rs-sender").value }); out.textContent = "Reported. Thank you: once enough people report this sender, Sentinel warns everyone it writes to."; }
  catch (e) { out.className = "result caution"; out.textContent = "Not reported: " + e; }
});
$("qr-go").addEventListener("click", async () => {
  const out = $("qr-out");
  out.textContent = "Looking for QR codes...";
  try {
    const r = await invoke("scan_screen_qr");
    out.textContent = r.length ? "" : "No QR code found on screen.";
    for (const v of r) {
      const d = document.createElement("div");
      d.className = "result " + v.level;
      d.textContent = `${v.target}: ${v.headline}`;
      out.append(d);
    }
  } catch (e) { out.textContent = "Could not read the screen: " + e; }
});
$("shot-go").addEventListener("click", async () => {
  const out = $("shot-out");
  out.className = "result";
  out.textContent = "Reading the picture...";
  try {
    const v = await invoke("check_screenshot");
    out.className = "result " + v.level;
    out.textContent = v.headline + (v.found_text && v.erased ? " Read and checked on this computer; the picture was erased." : "");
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
async function weeklyRefresh() {
  const s = await invoke("weekly_status");
  const w = s.week || {};
  const rows = [["Calls", "calls"], ["Texts", "texts"], ["Emails", "emails"], ["Chat apps", "chats"], ["Links and sites", "links"], ["Online stores", "shops"], ["AI voices", "voice"]];
  let caught = 0;
  const parts = [];
  for (const [label, k] of rows) {
    const c = w[k];
    if (!c || !c.checked) continue;
    caught += c.warned + c.stopped;
    parts.push(`${label}: ${c.checked} checked, ${c.warned + c.stopped} caught`);
  }
  $("w-week").textContent = parts.length ? `This week so far: ${caught} caught. ${parts.join("; ")}.` : "This week so far: nothing checked yet.";
  $("w-off").classList.toggle("hidden", !!s.email);
  $("w-on").classList.toggle("hidden", !s.email);
  $("w-addr").textContent = s.email ? `Weekly email to ${s.email}` : "";
}
$("w-sub").addEventListener("click", async () => {
  try { $("w-out").textContent = await invoke("weekly_subscribe", { email: $("w-email").value }); }
  catch (e) { $("w-out").textContent = String(e); }
  weeklyRefresh();
});
$("w-unsub").addEventListener("click", async () => { $("w-out").textContent = await invoke("weekly_unsubscribe"); weeklyRefresh(); });
weeklyRefresh();
setInterval(weeklyRefresh, 30000);
listen("link-guard", (ev) => { show($("guard-banner"), ev.payload); refresh(); weeklyRefresh(); });
refresh();
// New-mail watching: the app checks every two minutes and notifies on impersonations.
function mailItem(m) {
  const li = document.createElement("li");
  li.className = m.level;
  const tag = document.createElement("span"); tag.className = "tag"; tag.textContent = LABEL[m.level] || m.level;
  const who = document.createElement("span"); who.className = "who"; who.textContent = m.from || "(no sender)";
  const what = document.createElement("span"); what.className = "what";
  what.textContent = `${m.headline}${m.date ? " · " + new Date(m.date).toLocaleString() : ""}`;
  li.append(tag, who, what);
  return li;
}
function watchShow(s) {
  $("m-watch").textContent = s.watching ? "Stop watching" : "Watch for new mail";
  $("m-watch-out").textContent = s.watching
    ? `Watching ${s.user}: new mail is checked every 2 minutes; impersonations raise a notification. The password is kept in this computer's key store.`
    : "";
}
$("m-watch").addEventListener("click", async () => {
  const s = await invoke("mail_watch_status");
  if (s.watching) { watchShow(await invoke("mail_watch_stop")); return; }
  const host = $("m-host").value.trim(), user = $("m-user").value.trim(), pw = $("m-pass").value;
  if (!host || !user || !pw) { $("m-watch-out").textContent = "Enter the server, your address and an app password."; return; }
  $("m-watch").disabled = true;
  $("m-watch-out").textContent = "Signing in...";
  try { watchShow(await invoke("mail_watch_start", { host, user, password: pw })); $("m-pass").value = ""; }
  catch (e) { $("m-watch-out").textContent = "Could not start: " + e; }
  finally { $("m-watch").disabled = false; }
});

// OAuth sign-in for Gmail / Outlook (opens browser, exchanges code, stores token)
async function oauthConnect(provider) {
  const btn = $("m-oauth-" + provider);
  const out = $("m-oauth-out");
  if (!btn) return;
  btn.disabled = true;
  out.textContent = "Opening browser for " + (provider === "gmail" ? "Gmail" : "Outlook") + "…";
  try {
    const email = await invoke("mail_oauth_connect", { provider });
    out.textContent = "✓ Connected as " + email + ". You can now start inbox watching.";
    // Pre-fill the IMAP host
    if ($("m-host")) $("m-host").value = provider === "gmail" ? "imap.gmail.com" : "outlook.office365.com";
    if ($("m-user")) $("m-user").value = email;
  } catch (e) {
    out.textContent = e + "";
  } finally {
    btn.disabled = false;
  }
}
listen("mail-new", (ev) => {
  const list = ev.payload || [];
  $("m-list").prepend(...list.map(mailItem));
  const bad = list.filter((m) => m.level === "danger").length;
  $("m-out").textContent = `${list.length} new checked, ${bad} impersonating`;
  refresh(); weeklyRefresh();
});
listen("mail-watch-error", (ev) => { $("m-watch-out").textContent = "Last check failed: " + ev.payload; });
invoke("mail_watch_status").then(watchShow);

// Support details: shown first, copied only on the person's tap.
$("support-show").addEventListener("click", async () => {
  const pre = $("support-text");
  try {
    pre.textContent = await invoke("support_details");
  } catch (e) {
    pre.textContent = `Could not read the details: ${e}`;
  }
  pre.hidden = false;
  $("support-copy").hidden = false;
});
$("support-copy").addEventListener("click", async () => {
  await navigator.clipboard.writeText($("support-text").textContent);
  $("support-copy").textContent = "Copied";
});

// Open-source notices: loaded the first time the section is opened.
$("notices").addEventListener("toggle", async () => {
  const pre = $("notices-text");
  if ($("notices").open && !pre.textContent) pre.textContent = await invoke("notices");
});

// Billing (docs/BILLING.md): subscribe / status / manage via Stripe Checkout.
async function billingRefresh() {
  const s = await invoke("billing_status");
  const active = !!s.active;
  $("b-active").classList.toggle("hidden", !active);
  $("b-inactive").classList.toggle("hidden", active);
  $("b-status").textContent = s.note || (active ? "Sentinel+ is active." : "Subscribe to unlock all features.");
}
async function billingOpen(url) {
  // Open the Stripe URL in the default browser.
  await invoke("open_url", { url }).catch(() => {
    // Fallback: show the URL for manual opening.
    $("b-out").textContent = "Open this URL in your browser: " + url;
  });
}
$("b-monthly").addEventListener("click", async () => {
  $("b-out").textContent = "Opening checkout...";
  try { await billingOpen(await invoke("billing_checkout", { plan: "sentinel-monthly" })); $("b-out").textContent = ""; }
  catch (e) { $("b-out").textContent = String(e); }
  billingRefresh();
});
$("b-yearly").addEventListener("click", async () => {
  $("b-out").textContent = "Opening checkout...";
  try { await billingOpen(await invoke("billing_checkout", { plan: "sentinel-yearly" })); $("b-out").textContent = ""; }
  catch (e) { $("b-out").textContent = String(e); }
  billingRefresh();
});
$("b-manage").addEventListener("click", async () => {
  $("b-out").textContent = "Opening portal...";
  try { await billingOpen(await invoke("billing_portal")); $("b-out").textContent = ""; }
  catch (e) { $("b-out").textContent = String(e); }
});
billingRefresh();
