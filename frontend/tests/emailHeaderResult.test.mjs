import test from "node:test";
import assert from "node:assert/strict";
import {
  normalizeEmailHeaderResult,
  normalizedAuthenticationStatus,
} from "../src/emailHeaderResult.js";

test("normalizes the real backend email header result", () => {
  const result = normalizeEmailHeaderResult({
    header_analysis: { from: ["sender@example.com"], to: [], subject: ["Example"] },
    sender_analysis: { sender: { email: "sender@example.com" } },
    authentication: {
      independent_verification: "NOT VERIFIED",
      spf: { status: "NONE", explanation: "No evidence" },
      dkim: { status: "NONE", explanation: "No evidence" },
      dmarc: { status: "NONE", explanation: "No evidence" },
    },
    ip_analysis: { received_hops: [], observed_ips: [] },
    risk_score: 0,
    risk_level: "LOW",
    findings: [],
    recommendations: [],
    summary: "Header-only result",
  });

  assert.equal(result.risk_score, 0);
  assert.equal(result.risk_level, "LOW");
  assert.deepEqual(result.findings, []);
  assert.deepEqual(result.recommendations, []);
  assert.equal(result.header_analysis.from[0], "sender@example.com");
});

test("handles missing optional sections and NOT VERIFIED statuses", () => {
  const result = normalizeEmailHeaderResult({
    risk_score: 0,
    risk_level: "LOW",
  });

  assert.deepEqual(result.header_analysis, {});
  assert.deepEqual(result.sender_analysis, {});
  assert.deepEqual(result.authentication, {});
  assert.deepEqual(result.ip_analysis, {});
  assert.equal(normalizedAuthenticationStatus({ status: "NOT VERIFIED" }), "NOT VERIFIED");
  assert.equal(normalizedAuthenticationStatus(undefined), "NONE");
});
