// Help desk page for the Sentinel staff service. No framework, no third-party code; served
// with a content security policy that allows only this script and calls to this service.
"use strict";
(function () {
  const $ = (id) => document.getElementById(id);
  const WORDS = {
    "no-enrolled-device": "This employee has no enrolled work phone. Verify another way: call them back on the number in the company directory.",
    "no-answer": "No answer before the code expired.",
    "declined": "The employee declined on their phone.",
    "someone-called-me": "The employee says someone called them and asked for this. Treat this caller as an attacker and report it to security.",
    "wrong-code": "The digits entered on the phone were not the ones you read out.",
    "wrong-employee": "The code was entered on another employee's phone. This caller is not who they say.",
    "device-at-risk": "The employee's phone reports remote access or screen sharing active. Do not proceed; report it to security.",
  };
  const key = () => sessionStorage.getItem("sentinel-helpdesk-key") || "";
  function show(el, cls, text) {
    el.hidden = false;
    el.className = "result " + cls;
    el.textContent = text;
  }
  async function call(method, path, body) {
    const r = await fetch(path, {
      method,
      headers: { "content-type": "application/json", authorization: "Bearer " + key() },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    if (r.status === 401) throw new Error("The API key was not accepted.");
    if (r.status === 403) throw new Error("This key may not do that.");
    if (r.status === 429) throw new Error("Too many checks for this employee or this key; wait and try again.");
    if (r.status === 400) throw new Error("That employee id is not in the expected form.");
    if (r.status === 404) throw new Error("Not found.");
    if (!r.ok) throw new Error("The service answered " + r.status + ".");
    return r.json();
  }
  function setMode() {
    const has = key() !== "";
    $("key-box").hidden = has;
    $("check-box").hidden = !has;
  }
  let timer = null;
  function poll(id, deadline) {
    clearTimeout(timer);
    timer = setTimeout(async () => {
      try {
        const c = await call("GET", "/v1/staff/challenge/" + encodeURIComponent(id));
        render(c, deadline);
      } catch (e) {
        show($("out"), "caution", String(e.message || e));
      }
    }, 2000);
  }
  function render(c, deadline) {
    const out = $("out");
    if (c.status === "pending") {
      const left = Math.max(0, Math.round(c.expires_at - Date.now() / 1000));
      show(out, "pending", "Read this to the caller: " + c.code.split("").join(" ") + "\nWaiting for the employee's phone (" + left + " s left).");
      // stop asking once the code has expired; the service has already decided by then
      if (Date.now() < deadline) poll(c.id, deadline);
    } else if (c.status === "verified") {
      show(out, "verified", "VERIFIED. The employee approved on their enrolled work phone.");
    } else {
      show(out, "danger", "NOT VERIFIED. " + (WORDS[c.reason] || c.reason || ""));
    }
  }
  $("key-save").addEventListener("click", () => {
    const k = $("api-key").value.trim();
    if (!k) return;
    sessionStorage.setItem("sentinel-helpdesk-key", k);
    $("api-key").value = "";
    setMode();
  });
  $("key-forget").addEventListener("click", () => {
    sessionStorage.removeItem("sentinel-helpdesk-key");
    clearTimeout(timer);
    setMode();
  });
  $("start").addEventListener("click", async () => {
    const user = $("user").value.trim();
    if (!user) return;
    show($("out"), "pending", "Starting...");
    try {
      const c = await call("POST", "/v1/staff/challenge", { user });
      render(c, Date.now() + 130000);
    } catch (e) {
      show($("out"), "caution", String(e.message || e));
    }
  });
  $("it-code").addEventListener("click", async () => {
    const user = $("user").value.trim();
    if (!user) return;
    try {
      const c = await call("POST", "/v1/staff/it-code", { user });
      show($("it-out"), "pending", "Enrollment code: " + c.code + " (valid 10 minutes, once). Give it to the employee in person or through a channel you already trust, never to a caller.");
    } catch (e) {
      show($("it-out"), "caution", String(e.message || e));
    }
  });
  $("revoke").addEventListener("click", async () => {
    const k = $("device-key").value.trim();
    if (!k) return;
    try {
      await call("POST", "/v1/staff/revoke", { device_key: k });
      show($("rv-out"), "verified", "Revoked. That phone can no longer approve checks.");
    } catch (e) {
      show($("rv-out"), "caution", String(e.message || e));
    }
  });
  setMode();
})();
