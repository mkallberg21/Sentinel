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
document.getElementById("back").addEventListener("click", () => {
  if (history.length > 2) history.go(-2);
  else location.replace("about:blank");
});
document.getElementById("go").addEventListener("click", async () => {
  if (!/^https?:\/\//.test(url)) return;
  await api.runtime.sendMessage({ type: "allow-once", url });
  location.replace(url);
});
