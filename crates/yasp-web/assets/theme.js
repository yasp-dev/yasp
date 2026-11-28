// Light/dark switch. Runs in <head> before the page paints, so there is no flash: it applies
// the saved choice ("light", "dark", or nothing for the system setting) to <html data-theme>.
// Buttons marked [data-theme-set] pick a theme; [data-theme-cycle] steps auto → light → dark.
// Without JavaScript the page follows the system setting and the switch stays hidden.
(() => {
  const root = document.documentElement;
  const KEY = "yasp-theme";
  const get = () => { try { return localStorage.getItem(KEY) || "auto"; } catch (_) { return "auto"; } };
  const apply = (t) => {
    if (t === "light" || t === "dark") root.dataset.theme = t; else delete root.dataset.theme;
    for (const b of document.querySelectorAll("[data-theme-set]")) b.setAttribute("aria-pressed", String(b.dataset.themeSet === t));
    for (const b of document.querySelectorAll("[data-theme-cycle]")) {
      b.dataset.state = t;
      const label = { auto: "Theme: follows your system", light: "Theme: light", dark: "Theme: dark" }[t];
      b.title = label; b.setAttribute("aria-label", label + ". Change theme");
    }
  };
  const set = (t) => { try { if (t === "auto") localStorage.removeItem(KEY); else localStorage.setItem(KEY, t); } catch (_) {} apply(t); };
  root.classList.add("js");
  apply(get());
  document.addEventListener("DOMContentLoaded", () => {
    apply(get());
    document.addEventListener("click", (e) => {
      const s = e.target.closest("[data-theme-set]");
      if (s) return set(s.dataset.themeSet);
      if (e.target.closest("[data-theme-cycle]")) set({ auto: "light", light: "dark", dark: "auto" }[get()]);
    });
  });
  addEventListener("storage", (e) => { if (e.key === KEY) apply(get()); });
})();
