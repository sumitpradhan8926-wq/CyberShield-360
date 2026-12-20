import test from "node:test";
import assert from "node:assert/strict";

import { createApiBase } from "../src/apiConfig.js";

test("production API configuration rejects non-loopback HTTP origins", () => {
  assert.throws(
    () => createApiBase({ PROD: true, VITE_API_BASE_URL: "http://api.example.test" }),
    /must use HTTPS/,
  );
  assert.throws(
    () => createApiBase({ PROD: true, VITE_API_BASE_URL: "//api.example.test" }),
    /root-relative path or an absolute URL/,
  );
});

test("production API configuration accepts HTTPS and root-relative URLs", () => {
  assert.equal(
    createApiBase({ PROD: true, VITE_API_BASE_URL: "https://api.example.test/v1/" }),
    "https://api.example.test/v1",
  );
  assert.equal(
    createApiBase({ PROD: true, VITE_API_BASE_URL: "/api/v1/" }),
    "/api/v1",
  );
});

test("loopback HTTP remains available for local demos", () => {
  assert.equal(
    createApiBase({ PROD: true, VITE_API_BASE_URL: "http://127.0.0.1:8001/api/v1" }),
    "http://127.0.0.1:8001/api/v1",
  );
});

test("development always uses the same-origin API proxy", () => {
  assert.equal(
    createApiBase({ DEV: true, VITE_API_BASE_URL: "http://api.example.test" }),
    "/api/v1",
  );
});
