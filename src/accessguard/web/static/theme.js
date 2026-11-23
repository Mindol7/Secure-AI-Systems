// Color theme: applied before first paint, toggled from the navigation bar.
// Loaded as a blocking script in <head> so the page never flashes the wrong
// theme. The preference is a display setting only and stays in this browser.
(() => {
  "use strict";

  const STORAGE_KEY = "accessguard-theme";
  const root = document.documentElement;

  function stored() {
    try {
      return window.localStorage.getItem(STORAGE_KEY);
    } catch (_) {
      return null;
    }
  }

  function apply(theme) {
    root.dataset.theme = theme === "light" ? "light" : "dark";
  }

  apply(stored());

  document.addEventListener("DOMContentLoaded", () => {
    const buttons = document.querySelectorAll("[data-theme-toggle]");
    const sync = () => {
      for (const button of buttons) {
        button.setAttribute("aria-pressed", String(root.dataset.theme === "light"));
      }
    };
    sync();
    for (const button of buttons) {
      button.addEventListener("click", () => {
        const next = root.dataset.theme === "light" ? "dark" : "light";
        const commit = () => {
          apply(next);
          sync();
        };
        const reduced = window.matchMedia("(prefers-reduced-motion: reduce)").matches;
        if (document.startViewTransition && !reduced) document.startViewTransition(commit);
        else commit();
        try {
          window.localStorage.setItem(STORAGE_KEY, next);
        } catch (_) {
          /* private mode: the choice simply does not persist */
        }
      });
    }
  });
})();
