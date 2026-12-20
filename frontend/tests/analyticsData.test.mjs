import test from "node:test";
import assert from "node:assert/strict";
import {
  ANALYTICS_TIMEZONES,
  ANALYTICS_TOOLS,
  lineChartPoints,
  normalizeAnalyticsData,
  riskDonutBackground,
} from "../src/analyticsData.js";

test("analytics timezone options preserve UTC and offer fixed-offset IST", () => {
  assert.deepEqual(ANALYTICS_TIMEZONES, [
    { value: "UTC", label: "UTC" },
    { value: "IST", label: "IST (UTC+05:30)" },
  ]);
});

test("normalizes all nine tool counts and severity categories", () => {
  const data = normalizeAnalyticsData({
    summary: { total_scans: "4", daily_scans: -1 },
    tool_wise_counts: [{ scan_type: "file", count: 2 }],
    risk_distribution: [{ level: "HIGH", count: 3 }],
  });

  assert.equal(ANALYTICS_TOOLS.length, 9);
  assert.equal(data.tool_wise_counts.length, 9);
  assert.equal(data.tool_wise_counts.find((tool) => tool.scan_type === "file").count, 2);
  assert.equal(data.tool_wise_counts.find((tool) => tool.scan_type === "ai").count, 0);
  assert.equal(data.risk_distribution.find((risk) => risk.level === "HIGH").count, 3);
  assert.equal(data.risk_distribution.find((risk) => risk.level === "CRITICAL").count, 0);
  assert.equal(data.summary.total_scans, 4);
  assert.equal(data.summary.daily_scans, 0);
});

test("charts handle empty and zero-risk data without invalid SVG or CSS values", () => {
  assert.deepEqual(lineChartPoints([]), []);
  assert.deepEqual(lineChartPoints([0, 0]), ["12.0,178.0", "708.0,178.0"]);
  assert.equal(
    riskDonutBackground([]),
    "conic-gradient(#1b2b3e 0deg 360deg)",
  );
  assert.doesNotMatch(
    riskDonutBackground([{ level: "HIGH", count: 2 }, { level: "LOW", count: 2 }]),
    /NaN|Infinity/,
  );
});
