const $ = s => document.querySelector(s);
let mode = "login";
async function init() {
  const a = await (await fetch("/api/auth", { cache: "no-store" })).json();
  if (a.authenticated || a.mode === "off") { location.replace("/"); return; }
  mode = a.mode;
  if (mode === "setup") {
    $("#title").textContent = "Set a dashboard password";
    $("#intro").innerHTML = "First visit. Enter the setup code from the container log " +
      "(<code>docker logs unraid-ops</code>) and choose a password of at least " + a.min_length + " characters.";
    $("#code-row").hidden = $("#pw2-row").hidden = false;
    $("#pw").autocomplete = "new-password";
    $("#go").textContent = "Set password";
  }
  (mode === "setup" ? $("#code") : $("#pw")).focus();
}
$("#f").addEventListener("submit", async e => {
  e.preventDefault(); $("#err").textContent = "";
  if (mode === "setup" && $("#pw").value !== $("#pw2").value) { $("#err").textContent = "Passwords don't match."; return; }
  const body = mode === "setup" ? { code: $("#code").value, password: $("#pw").value } : { password: $("#pw").value };
  $("#go").disabled = true;
  try {
    const r = await fetch(mode === "setup" ? "/api/setup" : "/api/login",
      { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
    const j = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(j.error || r.status);
    location.replace("/");
  } catch (err) { $("#err").textContent = err.message; $("#pw").select(); }
  finally { $("#go").disabled = false; }
});
init();
