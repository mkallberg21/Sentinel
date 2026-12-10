const api = globalThis.browser ?? globalThis.chrome;
const q = new URLSearchParams(location.search);
const url = q.get("u") || "";
document.getElementById("headline").textContent = q.get("h") || "This page is not who it claims to be";
if (q.get("m") === "caution" && q.get("i")) {
  const t = `This site is not one of ${q.get("i")}'s sites`;
  document.title = t;
  document.getElementById("title").textContent = t;
  document.getElementById("why").textContent = `It uses ${q.get("i")}'s name, but ${q.get("i")} does not list it. Do not sign in or enter codes here unless you are sure.`;
}
document.getElementById("addr").textContent = url;
if (q.get("m") === "shop") {
  const t = "Sentinel stopped this store";
  document.title = t;
  document.getElementById("title").textContent = t;
  const why = document.getElementById("why");
  why.textContent = "Do not pay or enter card details here. What Sentinel found:";
  const ul = document.createElement("ul");
  for (const w of (q.get("w") || "").split("\n").filter(Boolean)) { const li = document.createElement("li"); li.textContent = w; ul.append(li); }
  why.after(ul);
  const b = q.get("b");
  if (b && /^https:\/\//.test(b)) {
    const p = document.createElement("p");
    const a = document.createElement("a");
    a.href = b; a.textContent = b; a.id = "real";
    p.append("The real store is ", a, ".");
    ul.after(p);
  }
  document.getElementById("shop").classList.remove("hidden");
}
document.getElementById("report")?.addEventListener("click", async (e) => {
  const r = await api.runtime.sendMessage({ type: "report-shop", url });
  e.target.textContent = r && r.reported ? "Reported. Thank you." : "Could not report: " + ((r && r.error) || "no answer");
  e.target.disabled = true;
});
document.getElementById("back").addEventListener("click", () => {
  if (history.length > 2) history.go(-2);
  else location.replace("about:blank");
});
document.getElementById("go").addEventListener("click", async () => {
  if (!/^https?:\/\//.test(url)) return;
  await api.runtime.sendMessage({ type: "allow-once", url });
  location.replace(url);
});
