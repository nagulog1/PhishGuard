const LABEL = { safe: "Looks safe", suspicious: "Suspicious", phishing: "Likely phishing", error: "Not checked" };

function render(res, pillEl, listEl) {
  const v = res ? res.verdict : "error";
  pillEl.dataset.verdict = v;
  pillEl.textContent = LABEL[v] + (res && typeof res.score === "number" ? ` · ${Math.round(res.score * 100)}%` : "");
  listEl.textContent = "";
  for (const r of (res && res.reasons) || []) {
    const li = document.createElement("li");
    li.textContent = r.text;
    listEl.appendChild(li);
  }
}

chrome.tabs.query({ active: true, currentWindow: true }, ([tab]) => {
  if (!tab) return;
  document.getElementById("url").textContent = tab.url || "";
  chrome.runtime.sendMessage({ type: "check", url: tab.url, source: "popup" }, (res) => {
    if (!res) {
      document.getElementById("verdict").textContent = "This page is not checked";
      return;
    }
    render(res, document.getElementById("verdict"), document.getElementById("reasons"));
  });
});

document.getElementById("manual").addEventListener("submit", (e) => {
  e.preventDefault();
  let url = document.getElementById("manualUrl").value.trim();
  if (!url) return;
  if (!/^https?:\/\//i.test(url)) url = "http://" + url;
  chrome.runtime.sendMessage({ type: "check", url, source: "popup" }, (res) => {
    document.getElementById("manualResult").hidden = false;
    render(res, document.getElementById("mVerdict"), document.getElementById("mReasons"));
  });
});
