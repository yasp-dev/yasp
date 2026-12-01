// Status page enhancements; the page is complete without them. Shows times in the visitor's
// own timezone, and turns browser notifications on and off on /subscribe.
(() => {
  const fmt = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "short" });
  const times = () => {
    for (const t of document.querySelectorAll("time[data-local]")) {
      const d = new Date(t.getAttribute("datetime"));
      if (!isNaN(d)) { t.title = t.textContent; t.textContent = fmt.format(d); }
    }
  };

  const b64 = (s) => {
    const p = "=".repeat((4 - (s.length % 4)) % 4);
    const raw = atob((s + p).replace(/-/g, "+").replace(/_/g, "/"));
    return Uint8Array.from(raw, (c) => c.charCodeAt(0));
  };
  const post = (url, body) => fetch(url, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

  async function push() {
    const box = document.getElementById("push");
    if (!box) return;
    const btn = box.querySelector("[data-push]");
    const state = box.querySelector(".pstate");
    const ios = /iP(hone|ad|od)/.test(navigator.userAgent);
    const t = box.dataset;
    const root = t.root || "";
    const standalone = matchMedia("(display-mode: standalone)").matches || navigator.standalone;
    box.classList.add("ready");
    if (!("serviceWorker" in navigator) || !("PushManager" in window) || !("Notification" in window)) {
      btn.hidden = true;
      state.textContent = ios && !standalone
        ? t.tIos
        : t.tNone;
      return;
    }
    const reg = await navigator.serviceWorker.register(root + "/sw.js", { scope: root + "/" });
    await navigator.serviceWorker.ready;
    const show = async () => {
      const sub = await reg.pushManager.getSubscription();
      btn.textContent = sub ? t.tOff : t.tOn;
      btn.classList.toggle("alt", Boolean(sub));
      if (sub) btn.dataset.variant = "secondary"; else delete btn.dataset.variant;
      state.textContent = Notification.permission === "denied"
        ? t.tBlocked
        : sub ? t.tActive : "";
      return sub;
    };
    await show();
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      try {
        const current = await reg.pushManager.getSubscription();
        if (current) {
          await post(root + "/push/unsubscribe", { endpoint: current.endpoint });
          await current.unsubscribe();
        } else {
          if ((await Notification.requestPermission()) !== "granted") { await show(); return; }
          const sub = await reg.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: b64(box.dataset.key) });
          const r = await post(root + "/push/subscribe", { subscription: sub.toJSON() });
          if (!r.ok) { await sub.unsubscribe(); throw new Error(await r.text()); }
        }
      } catch (err) {
        state.textContent = t.tFailed.replace("{0}", err && err.message ? err.message : t.tRetry);
        btn.disabled = false;
        return;
      }
      btn.disabled = false;
      await show();
    });
  }


  // One shared tooltip for the bars. It follows the pointer only when the pointer moves,
  // so scrolling never makes it flicker: it stays on its bar and scrolls with the page,
  // glides to the next bar, and fades out a moment after the pointer leaves.
  function popovers(sel) {
    if (!document.querySelector(sel)) return;
    const html = document.documentElement;
    html.classList.add("pop-js");
    const pop = document.createElement("div");
    pop.className = "tip pop y-tooltip";
    pop.setAttribute("aria-hidden", "true");
    document.body.append(pop);
    let cur = null, shown = false, hideTimer = 0;
    const place = (li) => {
      const src = li.querySelector(".tip");
      if (!src) return;
      if (cur !== li) {
        if (cur) { cur.classList.remove("on"); if (cur.parentElement !== li.parentElement) cur.parentElement.classList.remove("active"); }
        li.classList.add("on");
        li.parentElement.classList.add("active");
        pop.innerHTML = src.innerHTML;
        cur = li;
      }
      const r = li.getBoundingClientRect();
      const w = pop.offsetWidth, h = pop.offsetHeight;
      const vw = html.clientWidth;
      const x = Math.max(8, Math.min(r.left + r.width / 2 - w / 2, vw - w - 8)) + scrollX;
      const y = r.top + scrollY - h - 10;
      if (!shown) pop.style.transition = "none";
      pop.style.transform = `translate(${Math.round(x)}px, ${Math.round(y)}px)`;
      if (!shown) {
        void pop.offsetWidth;
        pop.style.transition = "";
        pop.classList.add("show");
        shown = true;
      }
    };
    const hide = () => {
      pop.classList.remove("show");
      shown = false;
      if (cur) { cur.classList.remove("on"); cur.parentElement.classList.remove("active"); }
      cur = null;
    };
    document.addEventListener("pointermove", (e) => {
      if (e.pointerType === "touch") return;
      const li = e.target.closest && e.target.closest(sel);
      if (li && li.querySelector(".tip")) { clearTimeout(hideTimer); place(li); }
      else if (shown) { clearTimeout(hideTimer); hideTimer = setTimeout(hide, 160); }
    }, { passive: true });
    document.addEventListener("focusin", (e) => {
      const li = e.target.closest && e.target.closest(sel);
      if (li) place(li); else if (shown) hide();
    });
    addEventListener("resize", () => { if (shown) hide(); });
    return { hide };
  }

  document.addEventListener("DOMContentLoaded", () => { times(); push(); popovers(".bars li, .lcols li"); });
})();
