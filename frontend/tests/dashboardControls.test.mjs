import test from "node:test";
import assert from "node:assert/strict";
import {
  filterDashboardTools,
  readThemePreference,
  THEME_PREFERENCE_KEY,
  writeThemePreference,
} from "../src/dashboardControls.js";

function createStorage(initial = {}) {
  const values = new Map(Object.entries(initial));
  return {
    getItem(key) {
      return values.get(key) ?? null;
    },
    setItem(key, value) {
      values.set(key, String(value));
    },
  };
}

test("theme preference defaults to dark and restores a saved light choice", () => {
  const storage = createStorage();
  assert.equal(readThemePreference(storage), "dark");

  storage.setItem(THEME_PREFERENCE_KEY, "light");
  assert.equal(readThemePreference(storage), "light");
  storage.setItem(THEME_PREFERENCE_KEY, "invalid");
  assert.equal(readThemePreference(storage), "dark");
});

test("theme preference persists only valid theme names", () => {
  const storage = createStorage();
  writeThemePreference("light", storage);
  assert.equal(storage.getItem(THEME_PREFERENCE_KEY), "light");
  assert.throws(() => writeThemePreference("system", storage), /light or dark/);
});

test("dashboard search filters tool names case-insensitively and restores all on clear", () => {
  const tools = [
    { name: "Phishing Detector" },
    { name: "Password Analyzer" },
    { name: "Website Checker" },
  ];

  assert.deepEqual(filterDashboardTools(tools, "  password "), [tools[1]]);
  assert.deepEqual(filterDashboardTools(tools, "not a tool"), []);
  assert.deepEqual(filterDashboardTools(tools, ""), tools);
});
