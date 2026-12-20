import assert from "node:assert/strict";
import test from "node:test";

import {
  getPortScanApiError,
  parsePortList,
  validatePortScanTarget,
} from "../src/portScanValidation.js";

test("validates IP addresses and allows loopback only when explicitly enabled", () => {
  assert.deepEqual(validatePortScanTarget("8.8.8.8"), { target: "8.8.8.8" });
  assert.match(validatePortScanTarget("999.1.1.1").error, /valid/);
  assert.match(validatePortScanTarget("127.0.0.1").error, /loopback/);
  assert.deepEqual(validatePortScanTarget("127.0.0.1", { allowLoopback: true }), {
    target: "127.0.0.1",
  });
  assert.match(validatePortScanTarget("http://127.0.0.1").error, /without a URL/);
});

test("expands valid port ranges and rejects invalid endpoints or oversized ranges", () => {
  assert.deepEqual(parsePortList("80, 443, 8000-8002"), [80, 443, 8000, 8001, 8002]);
  assert.throws(() => parsePortList("0"), /range endpoints/);
  assert.throws(() => parsePortList("65536"), /range endpoints/);
  assert.throws(() => parsePortList("100-99"), /start no greater than the end/);
  assert.throws(() => parsePortList("1-101"), /no more than 100 ports/);
  assert.throws(() => parsePortList("80-foo"), /not a valid port or range/);
});

test("formats FastAPI validation arrays as clear target and port errors", () => {
  const targetError = getPortScanApiError(
    {
      detail: [{
        loc: ["body", "target"],
        msg: "Value error, Enter a valid fully qualified hostname or IP address.",
      }],
    },
    422,
  );
  assert.equal(targetError, "Enter a valid fully qualified hostname or IP address.");

  const portError = getPortScanApiError(
    {
      detail: [{
        loc: ["body", "ports", 0],
        msg: "Input should be a valid integer",
      }],
    },
    422,
  );
  assert.equal(portError, "Enter ports as whole numbers from 1 to 65535.");
});
