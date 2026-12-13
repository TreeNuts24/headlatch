export const THEME_BOOT = `(function(){try{var k="headlatch.theme";var s=localStorage.getItem(k);var d=s==="light"||s==="dark"?s:(window.matchMedia("(prefers-color-scheme: dark)").matches?"dark":"light");document.documentElement.setAttribute("data-theme",d);}catch(e){}})();`;

export function readTheme(): "light" | "dark" {
  if (typeof document === "undefined") return "light";
  const current = document.documentElement.getAttribute("data-theme");
  return current === "dark" ? "dark" : "light";
}

export function applyTheme(theme: "light" | "dark") {
  document.documentElement.setAttribute("data-theme", theme);
  try {
    localStorage.setItem("headlatch.theme", theme);
  } catch {
    /* private mode */
  }
}
