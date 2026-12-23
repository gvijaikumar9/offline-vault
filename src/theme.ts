import type { Theme } from "./api";

const media = window.matchMedia("(prefers-color-scheme: dark)");
let current: Theme = "system";

function apply() {
  const dark = current === "dark" || (current === "system" && media.matches);
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

media.addEventListener("change", apply);
apply();

/** Switch between the system theme and a fixed light / dark theme. */
export function setTheme(t: Theme) {
  current = t;
  apply();
}
