import test from "node:test";
import assert from "node:assert/strict";

import { validatePhishingUrlInput } from "../src/phishingInput.js";

test("rejects unqualified URL text before analysis", () => {
  assert.match(validatePhishingUrlInput("not-a-url"), /fully qualified domain name/);
  assert.match(
    validatePhishingUrlInput("http://not-a-url"),
    /fully qualified domain name/,
  );
});

test("accepts supported domain, localhost, and IP URL forms", () => {
  assert.equal(validatePhishingUrlInput("example.com"), "");
  assert.equal(validatePhishingUrlInput("https://example.com/login"), "");
  assert.equal(validatePhishingUrlInput("localhost"), "");
  assert.equal(validatePhishingUrlInput("192.0.2.10"), "");
});

test("rejects empty, whitespace-containing, and unsupported-scheme input", () => {
  assert.equal(validatePhishingUrlInput("  "), "Enter a URL to analyze.");
  assert.match(validatePhishingUrlInput("https://example.com/path with space"), /whitespace/);
  assert.equal(validatePhishingUrlInput("ftp://example.com"), "URL scheme must be http or https.");
});
