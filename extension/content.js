// Hover a link for ~350 ms and PhishGuard shows a small verdict tooltip next to it.
(() => {
  const DELAY_MS = 350;
  let timer = null;
  let tip = null;
  let currentLink = null;

  const LABEL = { safe: "Looks safe", suspicious: "Suspicious link", phishing: "Likely phishing", error: "Not checked" };

  function ensureTip() {
    if (tip) return tip;
    tip = document.createElement("div");
    tip.className = "phishguard-tip";
    tip.setAttribute("role", "status");
    document.documentElement.appendChild(tip);
    return tip;
  }

  function hide() {
    clearTimeout(timer);
    currentLink = null;
    if (tip) tip.style.display = "none";
  }

  function show(link, result) {
    if (link !== currentLink || !result) return;
    const t = ensureTip();
    t.dataset.verdict = result.verdict;
    t.textContent = "";
    const head = document.createElement("strong");
    head.textContent = `${LABEL[result.verdict] || result.verdict}` +
      (typeof result.score === "number" ? ` · ${Math.round(result.score * 100)}%` : "");
    t.appendChild(head);
    if (result.verdict !== "safe") {
      const ul = document.createElement("ul");
      for (const r of (result.reasons || []).slice(0, 3)) {
        const li = document.createElement("li");
        li.textContent = r.text;
        ul.appendChild(li);
      }
      t.appendChild(ul);
    }
    const rect = link.getBoundingClientRect();
    t.style.display = "block";
    const top = rect.bottom + 6 + window.scrollY;
    const left = Math.min(rect.left + window.scrollX, window.scrollX + document.documentElement.clientWidth - 300);
    t.style.top = `${top}px`;
    t.style.left = `${Math.max(left, 4)}px`;
  }

  document.addEventListener("mouseover", (e) => {
    const link = e.target.closest && e.target.closest("a[href]");
    if (!link || link === currentLink) return;
    hide();
    if (!/^https?:/i.test(link.href)) return;
    currentLink = link;
    timer = setTimeout(() => {
      chrome.runtime.sendMessage({ type: "check", url: link.href, source: "hover" }, (res) => {
        if (chrome.runtime.lastError) return;
        show(link, res);
      });
    }, DELAY_MS);
  }, true);

  document.addEventListener("mouseout", (e) => {
    const link = e.target.closest && e.target.closest("a[href]");
    if (link && link === currentLink && !link.contains(e.relatedTarget)) hide();
  }, true);

  window.addEventListener("scroll", hide, { passive: true });
})();
