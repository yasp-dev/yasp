// Dashboard enhancements. Every page works without this script; with it you get:
// modals for quick forms (links marked data-modal), styled confirmations (forms marked
// data-confirm), toasts, a command palette (Ctrl/⌘ K or /), keyboard shortcuts (? lists
// them), copy buttons on code blocks, and live regions ([data-live][id]) that refresh every
// 10 s while the tab is visible.
(() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];
  const V = document.documentElement.dataset.v || "";
  const icon = (n) => `<svg class="i" aria-hidden="true"><use href="/static/i.svg?v=${V}#${n}"></use></svg>`;
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const typing = () => {
    const a = document.activeElement;
    return a && (/^(INPUT|SELECT|TEXTAREA)$/.test(a.tagName) || a.isContentEditable);
  };
  document.documentElement.classList.add("js");


  // ---------------------------------------------------------------- dialogs ---
  function modal({ title, body, wide = false, kind = "" }) {
    const d = document.createElement("dialog");
    d.className = `modal ${wide ? "wide" : ""} ${kind}`;
    d.innerHTML = `<div class="m-in"><header class="m-head"><h2>${esc(title)}</h2><button type="button" class="icon-btn m-x" aria-label="Close">${icon("x")}</button></header><div class="m-body"></div></div>`;
    const b = $(".m-body", d);
    if (typeof body === "string") b.innerHTML = body; else b.append(body);
    document.body.append(d);
    $(".m-x", d).addEventListener("click", () => d.close());
    d.addEventListener("click", (e) => { if (e.target === d) d.close(); });
    d.addEventListener("close", () => setTimeout(() => d.remove(), 200));
    d.showModal();
    const first = $("[autofocus], input:not([type=hidden]):not([disabled]), select, textarea", b);
    if (first) first.focus();
    return d;
  }

  function confirmBox(message, detail, label, danger) {
    return new Promise((resolve) => {
      const body = document.createElement("div");
      body.innerHTML = `${detail ? `<p>${esc(detail)}</p>` : ""}<div class="actions end"><button type="button" class="btn" data-no>Cancel</button><button type="button" class="btn ${danger ? "danger solid" : "primary"}" data-yes>${esc(label)}</button></div>`;
      const d = modal({ title: message, body, kind: danger ? "is-danger" : "" });
      let ok = false;
      $("[data-no]", d).addEventListener("click", () => d.close());
      $("[data-yes]", d).addEventListener("click", () => { ok = true; d.close(); });
      $("[data-yes]", d).focus();
      d.addEventListener("close", () => resolve(ok));
    });
  }

  document.addEventListener("submit", (e) => {
    const f = e.target;
    // the question comes from the button pressed (one form, several actions) or the form
    const ask = e.submitter && e.submitter.dataset.confirm ? e.submitter : f.matches("form[data-confirm]") ? f : null;
    if (ask && !f.dataset.confirmed) {
      e.preventDefault();
      const sub = e.submitter;
      const label = ask.dataset.confirmLabel || (sub && sub.textContent.trim()) || "Confirm";
      confirmBox(ask.dataset.confirm, ask.dataset.confirmDetail, label, f.matches(".is-danger, [data-danger]") || (sub && sub.matches(".danger"))).then((ok) => {
        if (!ok) return;
        f.dataset.confirmed = "1";
        f.requestSubmit(sub || undefined);
      });
      return;
    }
    // stop double submits and show progress; not for downloads, which never leave the page
    const sub = e.submitter;
    if (sub && !f.target && !sub.hasAttribute("data-download")) {
      sub.classList.add("busy");
      setTimeout(() => { sub.disabled = true; }, 0);
    }
  });
  // coming back with Back (bfcache): nothing is in flight any more
  window.addEventListener("pageshow", () => {
    document.querySelectorAll("button.busy").forEach((b) => { b.classList.remove("busy"); b.disabled = false; });
  });

  // a select that fills another field (e.g. a known status page's address); data-fill-label
  // also puts the option's label in a field, unless someone typed their own there
  document.addEventListener("change", (e) => {
    const sel = e.target.closest && e.target.closest("select[data-fill]");
    if (!sel || !sel.value) return;
    const put = (el, v) => { el.value = v; el.dispatchEvent(new Event("input", { bubbles: true })); };
    const target = document.getElementById(sel.dataset.fill);
    if (target) put(target, sel.value);
    const named = sel.dataset.fillLabel && document.getElementById(sel.dataset.fillLabel);
    const label = sel.selectedOptions[0].textContent.trim();
    if (named && (!named.value || named.value === named.dataset.filled)) { put(named, label); named.dataset.filled = label; }
  });

  // the theme picker: show the picked theme in the preview frame
  document.addEventListener("change", (e) => {
    if (!e.target.matches || !e.target.matches("input[name=theme]")) return;
    const f = e.target.form && e.target.form.querySelector("iframe[data-theme-preview]");
    if (f) f.src = f.dataset.themePreview + encodeURIComponent(e.target.value);
  });

  // links that open their page's form in a modal; inside a modal they load in place
  async function loadModal(href) {
    const r = await fetch(href, { credentials: "same-origin", headers: { "X-Yasp-Modal": "1" } });
    if (!r.ok || r.redirected) throw new Error();
    const doc = new DOMParser().parseFromString(await r.text(), "text/html");
    const body = doc.querySelector("[data-modal-body]") || doc.querySelector("main");
    const title = ((doc.querySelector("h1") || {}).textContent || "").trim();
    return { body: document.importNode(body, true), title };
  }
  document.addEventListener("click", async (e) => {
    const a = e.target.closest("a[data-modal]");
    if (!a || e.metaKey || e.ctrlKey || e.shiftKey || e.button) return;
    e.preventDefault();
    const open = a.closest("dialog.modal[open]");
    try {
      const { body, title } = await loadModal(a.href);
      if (open) {
        const b = $(".m-body", open);
        b.replaceChildren(body);
        if (title) $(".m-head h2", open).textContent = title;
        enhance(open);
        const first = $("[autofocus], input:not([type=hidden]):not([disabled]), select, textarea", b);
        if (first) first.focus();
      } else {
        const d = modal({ title: a.dataset.modal || title || a.textContent.trim(), body, wide: a.hasAttribute("data-wide") });
        enhance(d);
      }
    } catch (_) {
      location.href = a.href;
    }
  });

  // <button commandfor="id" command="show-modal|close"> for browsers without invoker commands
  if (!("commandForElement" in HTMLButtonElement.prototype)) {
    document.addEventListener("click", (e) => {
      const b = e.target.closest("button[commandfor]");
      if (!b) return;
      const t = document.getElementById(b.getAttribute("commandfor"));
      if (!t) return;
      const c = b.getAttribute("command");
      if (c === "show-modal" && t.showModal) t.showModal();
      else if (c === "close" && t.close) t.close();
    });
  }
  // light-dismiss for in-page dialogs
  document.addEventListener("click", (e) => { if (e.target.matches("dialog.modal[open]")) e.target.close(); });

  // ----------------------------------------------------------------- toasts ---
  function toastHost() {
    let h = $(".toasts");
    if (!h) { h = document.createElement("div"); h.className = "toasts"; document.body.append(h); }
    return h;
  }
  function dismiss(t) { t.classList.add("out"); setTimeout(() => t.remove(), 250); }
  function arm(t) {
    if (t.dataset.armed) return;
    t.dataset.armed = "1";
    if (!$(".t-x", t)) {
      const x = document.createElement("button");
      x.type = "button"; x.className = "icon-btn t-x"; x.setAttribute("aria-label", "Dismiss"); x.innerHTML = icon("x");
      t.append(x);
    }
    $(".t-x", t).addEventListener("click", () => dismiss(t));
    if (!t.hasAttribute("data-sticky")) {
      let timer = setTimeout(() => dismiss(t), 6000);
      t.addEventListener("mouseenter", () => clearTimeout(timer));
      t.addEventListener("mouseleave", () => { timer = setTimeout(() => dismiss(t), 2500); });
    }
  }
  window.yaspToast = (msg, kind = "ok") => {
    const t = document.createElement("output");
    t.className = `toast ${kind}`;
    t.innerHTML = `${icon(kind === "error" ? "alert" : "check")}<span>${esc(msg)}</span>`;
    toastHost().append(t);
    arm(t);
  };

  // a demo visitor's change was refused (see the dashboard's read-only demo)
  {
    const u = new URL(location.href);
    if (u.searchParams.get("demo") === "readonly") {
      u.searchParams.delete("demo");
      history.replaceState(null, "", u.pathname + u.search + u.hash);
      window.yaspToast("This is a read-only demo, so nothing was changed.", "error");
    }
  }

  // ------------------------------------------------------------ copy buttons ---
  function enhance(root) {
    for (const el of $$("[data-copy]", root)) {
      if (el.dataset.copyReady) continue;
      el.dataset.copyReady = "1";
      const b = document.createElement("button");
      b.type = "button"; b.className = "icon-btn copy"; b.setAttribute("aria-label", "Copy"); b.innerHTML = icon("copy");
      b.addEventListener("click", async () => {
        const text = el.dataset.copy || el.textContent.trim();
        try { await navigator.clipboard.writeText(text); b.innerHTML = icon("check"); b.classList.add("done"); setTimeout(() => { b.innerHTML = icon("copy"); b.classList.remove("done"); }, 1500); }
        catch (_) { window.yaspToast("Copy failed; select the text instead", "error"); }
      });
      el.append(b);
    }
    for (const t of $$(".toast", root)) arm(t);
    for (const t of $$("[data-until]", root)) {
      const out = $("[data-countdown]", t);
      const step = () => {
        const left = Math.ceil((+t.dataset.until - Date.now()) / 1000);
        if (left <= 0) { if (out) out.textContent = "now"; setTimeout(() => dismiss(t), 1500); return; }
        if (out) out.textContent = `in ${left} s`;
        setTimeout(step, 250);
      };
      step();
    }
    for (const sel of $$("[data-autosubmit]", root)) {
      if (sel.dataset.ready) continue;
      sel.dataset.ready = "1";
      sel.addEventListener("change", () => sel.form && sel.form.requestSubmit());
    }
    for (const inp of $$("[data-mirror]", root)) {
      if (inp.dataset.ready) continue;
      inp.dataset.ready = "1";
      inp.addEventListener("input", () => {
        for (const out of $$(`[data-mirror-of="${inp.dataset.mirror}"]`)) out.textContent = inp.value.trim() || out.dataset.fallback || "";
      });
    }
    for (const f of $$("input[data-filter]", root)) {
      if (f.dataset.ready) continue;
      f.dataset.ready = "1";
      f.addEventListener("input", () => {
        const q = f.value.trim().toLowerCase();
        let n = 0;
        for (const tr of $$(`${f.dataset.filter} tbody tr`)) { const hit = !q || tr.textContent.toLowerCase().includes(q); tr.hidden = !hit; n += hit; }
        const empty = $(`[data-filter-empty="${f.dataset.filter}"]`);
        if (empty) empty.hidden = n > 0;
      });
    }
    for (const i of $$("input[type=file]", root)) {
      if (i.dataset.ready) continue;
      i.dataset.ready = "1";
      i.addEventListener("change", () => { const n = i.closest(".drop"); if (n) n.dataset.file = i.files[0] ? i.files[0].name : ""; });
    }
  }

  // --------------------------------------------------------- command palette ---
  let items = null;
  async function loadItems() {
    if (items) return items;
    const nav = $$(".side nav a").map((a) => ({ t: a.textContent.trim(), h: a.getAttribute("href"), g: "Go to", i: a.dataset.icon || "right" }));
    let extra = [];
    try {
      const r = await fetch("/admin/palette.json", { credentials: "same-origin" });
      if (r.ok) extra = await r.json();
    } catch (_) { /* offline: nav only */ }
    items = [...extra.filter((x) => x.g === "Create"), ...nav, ...extra.filter((x) => x.g !== "Create")];
    return items;
  }
  const score = (q, s) => {
    if (!q) return 1;
    s = s.toLowerCase();
    const at = s.indexOf(q);
    if (at >= 0) return 100 - at;
    let i = 0, n = 0;
    for (const c of s) { if (c === q[i]) { i++; n++; } if (i === q.length) return 10 + n - s.length / 100; }
    return 0;
  };
  async function palette() {
    if ($("dialog.palette")) return;
    const body = document.createElement("div");
    body.innerHTML = `<label class="p-search">${icon("search")}<input type="search" placeholder="Search pages, monitors, components, actions" aria-label="Search" autocomplete="off" spellcheck="false"><kbd>esc</kbd></label><ul class="p-list" role="listbox"></ul><p class="p-foot"><span><kbd>↑</kbd><kbd>↓</kbd> move</span><span><kbd>↵</kbd> open</span><span><kbd>?</kbd> shortcuts</span></p>`;
    const d = modal({ title: "Command palette", body, kind: "palette" });
    const input = $("input", d), list = $(".p-list", d);
    let shown = [], sel = 0;
    const all = await loadItems();
    const render = () => {
      const q = input.value.trim().toLowerCase();
      shown = all.map((x) => ({ x, s: Math.max(score(q, x.t), score(q, (x.k || "") + " " + x.g) * 0.5) })).filter((r) => r.s > 0).sort((a, b) => (q ? b.s - a.s : 0)).slice(0, 40).map((r) => r.x);
      sel = Math.min(sel, Math.max(0, shown.length - 1));
      let g = "";
      list.innerHTML = shown.length ? shown.map((x, n) => {
        const head = x.g !== g ? `<li class="p-group" role="presentation">${esc((g = x.g))}</li>` : "";
        return `${head}<li role="option" id="p-${n}" aria-selected="${n === sel}" data-n="${n}">${icon(x.i || "right")}<span>${esc(x.t)}</span>${x.s ? `<small class="s ${esc(x.s)}">${esc((x.s.charAt(0).toUpperCase() + x.s.slice(1)).replace(/_/g, " "))}</small>` : ""}</li>`;
      }).join("") : `<li class="p-empty">Nothing matches “${esc(input.value)}”.</li>`;
      input.setAttribute("aria-activedescendant", `p-${sel}`);
      const cur = $(`[data-n="${sel}"]`, list);
      if (cur) cur.scrollIntoView({ block: "nearest" });
    };
    const go = (n) => { const x = shown[n]; if (x) location.href = x.h; };
    input.addEventListener("input", () => { sel = 0; render(); });
    input.addEventListener("keydown", (e) => {
      if (e.key === "ArrowDown") { sel = Math.min(sel + 1, shown.length - 1); render(); e.preventDefault(); }
      else if (e.key === "ArrowUp") { sel = Math.max(sel - 1, 0); render(); e.preventDefault(); }
      else if (e.key === "Enter") { go(sel); e.preventDefault(); }
    });
    list.addEventListener("click", (e) => { const li = e.target.closest("[data-n]"); if (li) go(+li.dataset.n); });
    list.addEventListener("mousemove", (e) => { const li = e.target.closest("[data-n]"); if (li && +li.dataset.n !== sel) { sel = +li.dataset.n; render(); } });
    render();
    input.focus();
  }

  const SHORTCUTS = [
    ["⌘ K / Ctrl K, /", "Command palette"], ["n", "New incident"], ["g o", "Overview"], ["g i", "Incidents"], ["g m", "Monitors"],
    ["g c", "Components"], ["g p", "Probes"], ["g s", "Subscribers"], ["g n", "Notifications"], ["g t", "Status page settings"], ["?", "This list"],
  ];
  const GO = { o: "/admin", i: "/admin/incidents", m: "/admin/monitors", c: "/admin/components", p: "/admin/probes", s: "/admin/subscribers", n: "/admin/notifications", t: "/admin/page" };
  let pendingG = 0;
  document.addEventListener("keydown", (e) => {
    if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") { e.preventDefault(); palette(); return; }
    if (e.metaKey || e.ctrlKey || e.altKey || typing() || $("dialog[open]")) return;
    if (pendingG && Date.now() - pendingG < 1200 && GO[e.key]) { pendingG = 0; location.href = GO[e.key]; return; }
    pendingG = 0;
    if (e.key === "/") { e.preventDefault(); palette(); }
    else if (e.key === "g") pendingG = Date.now();
    else if (e.key === "n" && $('a[href="/admin/incidents/new"]')) location.href = "/admin/incidents/new";
    else if (e.key === "?") modal({ title: "Keyboard shortcuts", body: `<table class="keys">${SHORTCUTS.map(([k, v]) => `<tr><td>${k.split(", ").map((x) => x.split(" ").map((y) => `<kbd>${esc(y)}</kbd>`).join(" ")).join(" or ")}</td><td>${esc(v)}</td></tr>`).join("")}</table>` });
  });
  document.addEventListener("click", (e) => { if (e.target.closest("[data-palette]")) { e.preventDefault(); palette(); } });
  document.addEventListener("click", (e) => { if (e.target.closest("[data-print]")) window.print(); });
  // "Test now": run the check once from the chosen probe and show what it saw
  document.addEventListener("click", async (e) => {
    const b = e.target.closest("[data-test-check]");
    if (!b || !b.form) return;
    e.preventDefault();
    const box = b.closest("[data-test-box]") || b.form;
    const out = $("[data-test-out]", box);
    const sel = $("select[name=test_probe]", box);
    const where = sel && sel.selectedOptions[0] ? sel.selectedOptions[0].textContent.trim() : "the probe";
    out.className = "testout running";
    out.textContent = "Testing from " + where + "…";
    b.disabled = true;
    try {
      const r = await fetch(b.formAction, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/x-www-form-urlencoded", "x-yasp-test": "1" }, body: new URLSearchParams(new FormData(b.form)) });
      out.className = "testout";
      out.innerHTML = r.ok ? await r.text() : "<p class=\"testres warn\">The test couldn't run (" + r.status + ").</p>";
    } catch (err) {
      out.className = "testout";
      out.textContent = "The test couldn't be sent: " + err.message;
    } finally {
      b.disabled = false;
    }
  });

  // One shared tooltip for the bars. It follows the pointer only when the pointer moves,
  // so scrolling never makes it flicker: it stays on its bar and scrolls with the page,
  // glides to the next bar, and fades out a moment after the pointer leaves.
  function popovers(sel) {
    if (!document.querySelector(sel)) return;
    const html = document.documentElement;
    html.classList.add("pop-js");
    const pop = document.createElement("div");
    pop.className = "tip pop";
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

  // ---------------------------------------------------------- drag-and-drop layout ---
  // Components page: ungrouped components and groups share one order. Drag rows (within a
  // group, between groups, or out to above, between or below them) and group headings; the
  // arrow keys on a handle move it too. Every change saves at once. Between every two groups,
  // and above and below them, there is a slot for ungrouped components; empty slots show
  // only while dragging.
  function layout() {
    const root = $("[data-layout]");
    if (!root) return;
    const csrf = ($('meta[name="csrf"]') || {}).content || "";
    let row = null, sec = null, before = "";
    const isLoose = (el) => el && el.matches && el.matches("table.loose");
    const slot = () => {
      const t = document.createElement("table");
      t.className = "hover lt loose";
      t.innerHTML = '<tbody data-group=""><tr class="drop-hint"><td colspan="4">Drop here to place it outside any group</td></tr></tbody>';
      return t;
    };
    // merge neighbouring runs of ungrouped components; keep one slot around every group
    const normalize = () => {
      let prev = null;
      for (const k of [...root.children]) {
        if (!isLoose(k)) { prev = null; continue; }
        if (!prev) { prev = k; continue; }
        const tb = $("tbody", prev);
        for (const r of $$("tr[data-comp]", k)) tb.insertBefore(r, $(".drop-hint", tb));
        k.remove();
      }
      for (const s of $$(":scope > .gsec", root)) if (!isLoose(s.previousElementSibling)) root.insertBefore(slot(), s);
      if (!isLoose(root.lastElementChild)) root.append(slot());
    };
    const items = () => [...root.children].flatMap((k) => isLoose(k)
      ? $$("tr[data-comp]", k).map((r) => ({ component: r.dataset.comp }))
      : k.matches(".gsec") ? [{ group: k.dataset.gid, components: $$("tr[data-comp]", k).map((r) => r.dataset.comp) }] : []);
    const snapshot = () => JSON.stringify(items());
    const save = async (moved) => {
      normalize();
      if (snapshot() === before) return;
      for (const s of $$(".gsec", root)) { const c = $(".count", s); if (c) c.textContent = $$("tr[data-comp]", s).length; }
      if (moved) { moved.classList.remove("moved"); void moved.offsetWidth; moved.classList.add("moved"); }
      try {
        const r = await fetch("/admin/layout" + location.search, { method: "POST", credentials: "same-origin", headers: { "content-type": "application/json", "x-csrf-token": csrf }, body: JSON.stringify({ items: items() }) });
        if (!r.ok) throw new Error(r.status);
        window.yaspToast("Order saved; the status page shows it now");
      } catch (_) {
        window.yaspToast("Couldn't save the new order; reload and try again", "error");
      }
    };
    normalize();
    root.addEventListener("dragstart", (e) => {
      before = snapshot();
      if (e.target.matches("tr[data-comp]")) { row = e.target; }
      else if (e.target.matches(".grouphead")) { sec = e.target.closest(".gsec"); }
      else return;
      (row || sec).classList.add("dragging");
      root.classList.add("is-dragging");
      e.dataTransfer.effectAllowed = "move";
      e.dataTransfer.setData("text/plain", "");
    });
    root.addEventListener("dragover", (e) => {
      if (row) {
        const tb = e.target.closest("tbody[data-group]");
        if (!tb) return;
        e.preventDefault();
        const over = e.target.closest("tr[data-comp]");
        if (over && over !== row) {
          const r = over.getBoundingClientRect();
          tb.insertBefore(row, e.clientY > r.top + r.height / 2 ? over.nextSibling : over);
        } else if (!over && row.parentNode !== tb) {
          tb.insertBefore(row, $(".drop-hint", tb));
        }
      } else if (sec) {
        // a group goes before or after another group, or a run of ungrouped components
        const over = e.target.closest(".gsec, table.loose");
        e.preventDefault();
        if (over && over !== sec && over.parentNode === root && !(isLoose(over) && !$("tr[data-comp]", over))) {
          const r = over.getBoundingClientRect();
          root.insertBefore(sec, e.clientY > r.top + r.height / 2 ? over.nextSibling : over);
        }
      }
    });
    root.addEventListener("drop", (e) => { if (row || sec) e.preventDefault(); });
    root.addEventListener("dragend", () => {
      const moved = row || sec;
      if (!moved) return;
      moved.classList.remove("dragging");
      root.classList.remove("is-dragging");
      row = sec = null;
      save(moved);
    });
    root.addEventListener("keydown", (e) => {
      const h = e.target.closest(".handle");
      if (!h || (e.key !== "ArrowUp" && e.key !== "ArrowDown")) return;
      e.preventDefault();
      before = snapshot();
      const up = e.key === "ArrowUp";
      const tr = h.closest("tr[data-comp]");
      if (tr) {
        const sib = up ? tr.previousElementSibling : tr.nextElementSibling;
        if (sib && sib.matches("tr[data-comp]")) tr.parentNode.insertBefore(tr, up ? sib : sib.nextSibling);
        else {
          // cross into the neighbouring list: a group, or the slot next to it
          const lists = $$("tbody[data-group]", root);
          const i = lists.indexOf(tr.parentNode) + (up ? -1 : 1);
          if (i < 0 || i >= lists.length) return;
          const target = lists[i];
          if (up) target.insertBefore(tr, $(".drop-hint", target)); else target.insertBefore(tr, target.firstElementChild);
        }
      } else {
        // a group swaps places with the neighbouring group or run of ungrouped components
        const s = h.closest(".gsec");
        let sib = up ? s.previousElementSibling : s.nextElementSibling;
        while (sib && isLoose(sib) && !$("tr[data-comp]", sib)) sib = up ? sib.previousElementSibling : sib.nextElementSibling;
        if (!sib) return;
        root.insertBefore(s, up ? sib : sib.nextSibling);
      }
      h.focus();
      save(tr || h.closest(".gsec"));
    });
  }

  // ------------------------------------------------------------ live regions ---
  const regions = () => $$("[data-live][id]");
  const busy = (el) => el.querySelector(".cols li.on") || (el.contains(document.activeElement) && /^(INPUT|SELECT|TEXTAREA)$/.test(document.activeElement.tagName));
  let inflight = false;
  const tick = async () => {
    if (document.hidden || inflight || !regions().length) return;
    inflight = true;
    try {
      const r = await fetch(location.href, { credentials: "same-origin", cache: "no-store", headers: { "X-Yasp-Live": "1" } });
      if (!r.ok || r.redirected) return;
      const doc = new DOMParser().parseFromString(await r.text(), "text/html");
      for (const el of regions()) {
        const next = doc.getElementById(el.id);
        if (next && !busy(el) && next.innerHTML !== el.innerHTML) { el.innerHTML = next.innerHTML; enhance(el); }
      }
    } catch (_) {
      // offline or restarting: try again next round
    } finally {
      inflight = false;
    }
  };

  document.addEventListener("DOMContentLoaded", () => {
    enhance(document);
    popovers(".cols li");
    layout();
    const target = location.hash && document.getElementById(location.hash.slice(1));
    if (target && target.matches("dialog") && target.showModal) target.showModal();
    if (regions().length) {
      setInterval(tick, 10000);
      document.addEventListener("visibilitychange", () => { if (!document.hidden) tick(); });
    }
  });
})();
