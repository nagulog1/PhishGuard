const target = new URLSearchParams(location.search).get("u") || "";
document.getElementById("url").textContent = target;

chrome.runtime.sendMessage({ type: "check", url: target, source: "warning" }, (res) => {
  const ul = document.getElementById("reasons");
  ul.textContent = "";
  if (!res) return;
  if (typeof res.score === "number") {
    document.getElementById("score").textContent = `Phishing score: ${Math.round(res.score * 100)}%`;
  }
  for (const r of res.reasons || []) {
    const li = document.createElement("li");
    li.textContent = r.text;
    ul.appendChild(li);
  }
});

document.getElementById("back").addEventListener("click", () => {
  if (history.length > 1) history.back();
  else chrome.tabs.getCurrent((tab) => chrome.tabs.update(tab.id, { url: "chrome://newtab" }));
});

document.getElementById("allow").addEventListener("click", () => {
  if (!/^https?:\/\//i.test(target)) return;
  chrome.runtime.sendMessage({ type: "allowOnce", url: target }, () => {
    location.replace(target);
  });
});
