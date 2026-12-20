import test from "node:test";
import assert from "node:assert/strict";
import {
  apiRequest,
  apiUpload,
  configureApiSession,
  logoutApiSession,
} from "../src/apiClient.js";

function jsonResponse(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function configure(access = "old-access", refresh = "old-refresh", onSessionExpired = () => {}) {
  configureApiSession({
    accessToken: access,
    refreshToken: refresh,
    onTokensUpdated: () => {},
    onSessionExpired,
  });
}

test("relative history requests use one API prefix and attach the access token", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let capturedRequest;
  globalThis.fetch = async (url, options) => {
    capturedRequest = { url: String(url), options };
    return jsonResponse({ success: true });
  };
  configure("test-access-token", "test-refresh-token");

  const response = await apiRequest("/history/record", { method: "POST" });

  assert.equal(response.status, 200);
  assert.equal(
    new URL(capturedRequest.url, "http://localhost").pathname,
    "/api/v1/history/record",
  );
  assert.equal(
    capturedRequest.options.headers.get("Authorization"),
    "Bearer test-access-token",
  );
});

test("a pending logout from an old session cannot clear a new session", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let finishLogout;
  globalThis.fetch = (url) => {
    if (String(url).endsWith("/auth/logout")) {
      return new Promise((resolve) => {
        finishLogout = resolve;
      });
    }
    return Promise.resolve(jsonResponse({ success: true }));
  };

  configure("old-access-token", "old-refresh-token");
  const logoutRequest = logoutApiSession();
  configure("new-access-token", "new-refresh-token");
  finishLogout(jsonResponse({ success: true }));
  await logoutRequest;

  let authorization;
  globalThis.fetch = async (_url, options) => {
    authorization = options.headers.get("Authorization");
    return jsonResponse({ success: true });
  };
  await apiRequest("/users/me");

  assert.equal(authorization, "Bearer new-access-token");
});

test("concurrent unauthorized requests share refresh and retry with rotated access token", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let refreshRequests = 0;
  const attempts = new Map();
  globalThis.fetch = async (url, options) => {
    if (String(url).endsWith("/auth/refresh")) {
      refreshRequests += 1;
      await new Promise((resolve) => setTimeout(resolve, 10));
      return jsonResponse({ access_token: "new-access", refresh_token: "new-refresh" });
    }
    const path = new URL(url, "http://localhost").pathname;
    const attempt = (attempts.get(path) || 0) + 1;
    attempts.set(path, attempt);
    if (attempt === 1) return jsonResponse({ detail: "expired" }, 401);
    assert.equal(options.headers.get("Authorization"), "Bearer new-access");
    return jsonResponse({ path });
  };
  configure();

  const [first, second] = await Promise.all([
    apiRequest("/resource/one"),
    apiRequest("/resource/two"),
  ]);

  assert.equal(refreshRequests, 1);
  assert.equal(first.status, 200);
  assert.equal(second.status, 200);
  assert.deepEqual([...attempts.values()], [2, 2]);
});

test("failed refresh clears the session and does not retry the protected request", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let resourceRequests = 0;
  let expiredCallbacks = 0;
  globalThis.fetch = async (url) => {
    if (String(url).endsWith("/auth/refresh")) {
      return jsonResponse({ detail: "revoked" }, 401);
    }
    resourceRequests += 1;
    return jsonResponse({ detail: "unauthorized" }, 401);
  };
  configure("old-access", "revoked-refresh", () => { expiredCallbacks += 1; });

  const response = await apiRequest("/private");

  assert.equal(response.status, 401);
  assert.equal(resourceRequests, 1);
  assert.equal(expiredCallbacks, 1);
});

test("missing refresh token clears an unauthorized session without refresh or retry", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let requests = 0;
  let expiredCallbacks = 0;
  globalThis.fetch = async () => {
    requests += 1;
    return jsonResponse({ detail: "unauthorized" }, 401);
  };
  configure("old-access", "", () => { expiredCallbacks += 1; });

  const response = await apiRequest("/private");

  assert.equal(response.status, 401);
  assert.equal(requests, 1);
  assert.equal(expiredCallbacks, 1);
});

test("a retried request that remains unauthorized is not refreshed again", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let refreshRequests = 0;
  let resourceRequests = 0;
  let expiredCallbacks = 0;
  globalThis.fetch = async (url) => {
    if (String(url).endsWith("/auth/refresh")) {
      refreshRequests += 1;
      return jsonResponse({ access_token: "new-access", refresh_token: "new-refresh" });
    }
    resourceRequests += 1;
    return jsonResponse({ detail: "still unauthorized" }, 401);
  };
  configure("old-access", "old-refresh", () => { expiredCallbacks += 1; });

  const response = await apiRequest("/private");

  assert.equal(response.status, 401);
  assert.equal(resourceRequests, 2);
  assert.equal(refreshRequests, 1);
  assert.equal(expiredCallbacks, 1);
});

test("a request from a previous login is never retried with the next user's token", async (t) => {
  const originalFetch = globalThis.fetch;
  t.after(() => {
    globalThis.fetch = originalFetch;
    configure("", "");
  });
  let releaseRequest;
  let resourceRequests = 0;
  let refreshRequests = 0;
  globalThis.fetch = async (url, options) => {
    if (String(url).endsWith("/auth/refresh")) {
      refreshRequests += 1;
      return jsonResponse({ access_token: "refreshed", refresh_token: "rotated" });
    }
    resourceRequests += 1;
    assert.equal(options.headers.get("Authorization"), "Bearer old-access");
    await new Promise((resolve) => { releaseRequest = resolve; });
    return jsonResponse({ detail: "unauthorized" }, 401);
  };
  configure();
  const pendingRequest = apiRequest("/private");
  await new Promise((resolve) => setTimeout(resolve, 0));
  configureApiSession({
    accessToken: "next-user-access",
    refreshToken: "next-user-refresh",
    onTokensUpdated: () => {},
    onSessionExpired: () => {},
  });
  releaseRequest();

  const response = await pendingRequest;

  assert.equal(response.status, 401);
  assert.equal(resourceRequests, 1);
  assert.equal(refreshRequests, 0);
});

test("XHR upload preserves progress and retries once after shared refresh", async (t) => {
  const originalFetch = globalThis.fetch;
  const originalXhr = globalThis.XMLHttpRequest;
  t.after(() => {
    globalThis.fetch = originalFetch;
    globalThis.XMLHttpRequest = originalXhr;
    configure("", "");
  });
  let refreshRequests = 0;
  globalThis.fetch = async (url) => {
    assert.ok(String(url).endsWith("/auth/refresh"));
    refreshRequests += 1;
    return jsonResponse({ access_token: "new-access", refresh_token: "new-refresh" });
  };

  const uploads = [];
  globalThis.XMLHttpRequest = class {
    constructor() {
      this.listeners = {};
      this.upload = { addEventListener: (name, callback) => { this.progress = callback; } };
      this.headers = {};
      uploads.push(this);
    }
    open(method, url) {
      this.method = method;
      this.url = url;
    }
    setRequestHeader(name, value) {
      this.headers[name] = value;
    }
    addEventListener(name, callback) {
      this.listeners[name] = callback;
    }
    getAllResponseHeaders() {
      return "content-type: application/json\r\n";
    }
    send() {
      queueMicrotask(() => {
        this.status = uploads.length === 1 ? 401 : 200;
        this.statusText = "OK";
        this.responseText = JSON.stringify({ success: true });
        this.listeners.load();
      });
    }
    abort() {
      this.listeners.abort?.();
    }
  };
  configure();
  const progress = [];

  const response = await apiUpload("/scans/file", new FormData(), {
    onProgress: (value) => progress.push(value),
    timeout: 120000,
  });

  assert.equal(response.status, 200);
  assert.equal(refreshRequests, 1);
  assert.equal(uploads.length, 2);
  assert.equal(uploads[0].headers.Authorization, "Bearer old-access");
  assert.equal(uploads[1].headers.Authorization, "Bearer new-access");
  assert.deepEqual(progress, [0]);
});
