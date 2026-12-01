// yasp status notice. Include it on any site:
//   <script src="https://status.example.com/embed.js" async></script>
// While an incident or maintenance is under way it shows a small notice in a corner, linking
// to the status page; otherwise it shows nothing. Styles live in a shadow root, so the host
// site's CSS can't reach them and they can't leak out. A dismissed notice stays dismissed
// until that incident gets a new update.
(() => {
  const BASE = __YASP_BASE__;
  const L = __YASP_LABELS__;
  const script = document.currentScript;
  const side = (script && script.dataset.position) || "bottom-left";
  const KEY = "yasp-embed-dismissed";
  const seen = () => { try { return JSON.parse(localStorage.getItem(KEY) || "[]"); } catch (_) { return []; } };
  const dismiss = (id) => { try { localStorage.setItem(KEY, JSON.stringify(seen().concat(id).slice(-20))); } catch (_) {} };

  const pick = (s) => {
    const live = (s.incidents || []).filter((i) => i.status !== "resolved" && i.status !== "postmortem");
    const maint = (s.scheduled_maintenances || []).filter((m) => m.status === "in_progress" || m.status === "verifying");
    const rank = { critical: 4, major: 3, minor: 2, none: 1, maintenance: 0 };
    live.sort((a, b) => (rank[b.impact] || 0) - (rank[a.impact] || 0));
    const i = live[0] || maint[0];
    if (!i) return null;
    const u = (i.incident_updates || [])[0];
    return {
      id: i.id + ":" + (u ? u.id : i.updated_at),
      title: i.name,
      body: u ? u.body : "",
      url: i.shortlink || BASE + "/incidents/" + i.id,
      cls: live[0] ? ({ critical: "m", major: "m", minor: "d" }[i.impact] || "d") : "w",
      kicker: live[0] ? "" : L.maintenance,
    };
  };

  const show = (n) => {
    if (seen().includes(n.id)) return;
    const host = document.createElement("div");
    host.setAttribute("data-yasp-embed", "");
    const root = host.attachShadow({ mode: "closed" });
    const pos = { "bottom-left": "left:1rem;bottom:1rem", "bottom-right": "right:1rem;bottom:1rem", "top-left": "left:1rem;top:1rem", "top-right": "right:1rem;top:1rem" }[side] || "left:1rem;bottom:1rem";
    root.innerHTML = `<style>
      :host{all:initial}
      .n{position:fixed;${pos};z-index:2147483000;width:min(22rem,calc(100vw - 2rem));background:#fff;color:#161616;border:3px solid #161616;font:400 14px/1.45 system-ui,-apple-system,"Segoe UI",sans-serif;box-sizing:border-box}
      .h{display:flex;align-items:flex-start;gap:.6rem;padding:.7rem .8rem;background:#FFC400}
      .h.m{background:#FF3B1F}.h.w{background:#3D76FF}
      .h::before{content:"";flex:none;width:.85rem;height:.85rem;margin-top:.2rem;background:#161616}
      .t{flex:1;min-width:0;font-weight:700}
      .k{display:block;font:600 11px/1.3 ui-monospace,Menlo,monospace;text-transform:uppercase;letter-spacing:.05em}
      button{flex:none;all:unset;cursor:pointer;width:1.4rem;height:1.4rem;display:grid;place-items:center;font:700 18px/1 system-ui;color:#161616}
      button:focus-visible,a:focus-visible{outline:3px dashed #161616;outline-offset:2px}
      .b{padding:.6rem .8rem 0;display:-webkit-box;-webkit-line-clamp:3;-webkit-box-orient:vertical;overflow:hidden}
      a{display:inline-block;margin:.6rem .8rem .7rem;color:#161616;font:600 12px/1.3 ui-monospace,Menlo,monospace;text-transform:uppercase;letter-spacing:.04em;text-decoration:underline;text-decoration-thickness:2px;text-underline-offset:3px}
      @media(prefers-color-scheme:dark){.n{background:#1D1D1B;color:#F6F5F0;border-color:#F6F5F0}a{color:#F6F5F0}a:focus-visible{outline-color:#F6F5F0}}
    </style>
    <div class="n" role="status" aria-live="polite">
      <div class="h"><div class="t"></div><button type="button"></button></div>
      <div class="b"></div><a target="_blank" rel="noopener"></a>
    </div>`;
    const h = root.querySelector(".h");
    h.classList.add(n.cls);
    const t = root.querySelector(".t");
    if (n.kicker) { const k = document.createElement("span"); k.className = "k"; k.textContent = n.kicker; t.append(k); }
    t.append(document.createTextNode(n.title));
    const body = root.querySelector(".b");
    if (n.body) body.textContent = n.body; else body.remove();
    const a = root.querySelector("a");
    a.href = n.url; a.textContent = L.view + " →";
    const close = root.querySelector("button");
    close.textContent = "×"; close.setAttribute("aria-label", L.close);
    close.addEventListener("click", () => { dismiss(n.id); host.remove(); });
    document.body.append(host);
  };

  const run = () => fetch(BASE + "/api/v2/summary.json", { credentials: "omit" })
    .then((r) => (r.ok ? r.json() : null))
    .then((s) => { const n = s && pick(s); if (n) show(n); })
    .catch(() => {});
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", run); else run();
})();
