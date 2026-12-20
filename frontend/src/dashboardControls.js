export const THEME_PREFERENCE_KEY = "cybershield360-theme";

export function readThemePreference(storage = globalThis.localStorage) {
  return storage.getItem(THEME_PREFERENCE_KEY) === "light" ? "light" : "dark";
}

export function writeThemePreference(theme, storage = globalThis.localStorage) {
  if (theme !== "light" && theme !== "dark") {
    throw new TypeError("Theme must be either light or dark.");
  }
  storage.setItem(THEME_PREFERENCE_KEY, theme);
}

export function filterDashboardTools(tools, query) {
  const search = String(query || "").trim().toLowerCase();
  if (!search) return tools;
  return tools.filter((tool) => String(tool.name || "").toLowerCase().includes(search));
}
