const DEFAULTS = { apiBase: "http://127.0.0.1:8000", hoverChecks: true, interstitial: true };
const $ = (id) => document.getElementById(id);

chrome.storage.sync.get(Object.keys(DEFAULTS), (s) => {
  const v = { ...DEFAULTS, ...s };
  $("apiBase").value = v.apiBase;
  $("hoverChecks").checked = v.hoverChecks;
  $("interstitial").checked = v.interstitial;
});

$("save").addEventListener("click", async () => {
  const apiBase = $("apiBase").value.trim().replace(/\/+$/, "") || DEFAULTS.apiBase;
  let origin;
  try {
    origin = new URL(apiBase).origin;
  } catch {
    $("status").textContent = "That is not a valid URL.";
    return;
  }
  const local = /^http:\/\/(127\.0\.0\.1|localhost):8000$/.test(origin);
  if (!local) {
    const granted = await chrome.permissions.request({ origins: [`${origin}/*`] });
    if (!granted) {
      $("status").textContent = "Permission for that host was not granted.";
      return;
    }
  }
  await chrome.storage.sync.set({
    apiBase,
    hoverChecks: $("hoverChecks").checked,
    interstitial: $("interstitial").checked,
  });
  $("status").textContent = "Saved.";
});
