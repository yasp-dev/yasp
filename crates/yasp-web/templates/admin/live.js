// Keeps [data-live] regions of dashboard pages current: refetches the page every 10 s while
// the tab is visible and swaps each region by id. Skips a round while you are typing in or
// hovering over a region, so nothing moves under your hand.
(() => {
  document.documentElement.classList.add("js");
  const regions = () => [...document.querySelectorAll("[data-live][id]")];
  if (!regions().length) return;
  const busy = (el) => el.matches(":hover") && el.querySelector(".cols li:hover") || el.contains(document.activeElement) && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName);
  let inflight = false;
  const tick = async () => {
    if (document.hidden || inflight) return;
    inflight = true;
    try {
      const r = await fetch(location.href, { credentials: "same-origin", cache: "no-store", headers: { "X-Yasp-Live": "1" } });
      if (!r.ok || r.redirected) return;
      const doc = new DOMParser().parseFromString(await r.text(), "text/html");
      for (const el of regions()) {
        const next = doc.getElementById(el.id);
        if (next && !busy(el) && next.innerHTML !== el.innerHTML) el.innerHTML = next.innerHTML;
      }
    } catch (_) {
      // offline or restarting: try again next round
    } finally {
      inflight = false;
    }
  };
  setInterval(tick, 10000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
})();
