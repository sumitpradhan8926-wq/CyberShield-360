import { apiUrl } from "./apiConfig.js";

const REFRESH_TIMEOUT_MS = 10_000;

let accessToken = "";
let refreshToken = "";
let sessionVersion = 0;
let refreshInFlight = null;
let sessionExpiredNotified = false;
let onTokensUpdated = () => {};
let onSessionExpired = () => {};

export function configureApiSession({
  accessToken: nextAccessToken = "",
  refreshToken: nextRefreshToken = "",
  onTokensUpdated: tokensUpdated,
  onSessionExpired: sessionExpired,
} = {}) {
  const nextAccess = typeof nextAccessToken === "string" ? nextAccessToken : "";
  const nextRefresh = typeof nextRefreshToken === "string" ? nextRefreshToken : "";
  if (nextAccess !== accessToken || nextRefresh !== refreshToken) {
    sessionVersion += 1;
    accessToken = nextAccess;
    refreshToken = nextRefresh;
    if (accessToken || refreshToken) sessionExpiredNotified = false;
  }
  if (typeof tokensUpdated === "function") onTokensUpdated = tokensUpdated;
  if (typeof sessionExpired === "function") onSessionExpired = sessionExpired;
}

export function clearApiSession() {
  sessionVersion += 1;
  accessToken = "";
  refreshToken = "";
}

function expireSession(version) {
  if (version !== sessionVersion) return;
  const hadCredentials = Boolean(accessToken || refreshToken);
  accessToken = "";
  refreshToken = "";
  sessionVersion += 1;
  if (hadCredentials && !sessionExpiredNotified) {
    sessionExpiredNotified = true;
    onSessionExpired();
  }
}

async function refreshSession() {
  const version = sessionVersion;
  if (refreshInFlight?.version === version) return refreshInFlight.promise;
  if (!refreshToken) {
    expireSession(version);
    return false;
  }

  const tokenToRefresh = refreshToken;
  let promise;
  promise = (async () => {
    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), REFRESH_TIMEOUT_MS);
    try {
      const response = await fetch(apiUrl("/auth/refresh"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: tokenToRefresh }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => ({}));
      if (version !== sessionVersion) return false;
      if (
        !response.ok ||
        typeof data.access_token !== "string" ||
        !data.access_token ||
        typeof data.refresh_token !== "string" ||
        !data.refresh_token
      ) {
        expireSession(version);
        return false;
      }

      accessToken = data.access_token;
      refreshToken = data.refresh_token;
      sessionExpiredNotified = false;
      onTokensUpdated({ accessToken, refreshToken });
      return true;
    } catch {
      expireSession(version);
      return false;
    } finally {
      clearTimeout(timeoutId);
      if (refreshInFlight?.promise === promise) refreshInFlight = null;
    }
  })();
  refreshInFlight = { version, promise };
  return promise;
}

function requestUrl(path) {
  const value = String(path);
  return /^https?:\/\//i.test(value) ? value : apiUrl(value);
}

function withAuthorization(options, token) {
  const headers = new Headers(options.headers || {});
  if (token) {
    headers.set("Authorization", `Bearer ${token}`);
  } else {
    headers.delete("Authorization");
  }
  return { ...options, headers };
}

async function requestWithRefresh(sendRequest, onRetry) {
  const requestVersion = sessionVersion;
  const tokenAtStart = accessToken;
  const firstResponse = await sendRequest(tokenAtStart);
  if (firstResponse.status !== 401) return firstResponse;
  if (requestVersion !== sessionVersion) return firstResponse;

  if (accessToken && accessToken !== tokenAtStart) {
    onRetry();
    const retryResponse = await sendRequest(accessToken);
    if (retryResponse.status === 401) expireSession(requestVersion);
    return retryResponse;
  }
  if (!(await refreshSession())) return firstResponse;
  if (requestVersion !== sessionVersion) return firstResponse;

  onRetry();
  const retryResponse = await sendRequest(accessToken);
  if (retryResponse.status === 401) expireSession(requestVersion);
  return retryResponse;
}

export function apiRequest(path, options = {}) {
  const url = requestUrl(path);
  return requestWithRefresh(
    (token) => fetch(url, withAuthorization(options, token)),
    () => {},
  );
}

function xhrRequest(url, body, token, options) {
  return new Promise((resolve, reject) => {
    const request = new XMLHttpRequest();
    request.open(options.method || "POST", url);
    if (options.timeout) request.timeout = options.timeout;

    const headers = new Headers(options.headers || {});
    for (const [name, value] of headers) {
      if (name.toLowerCase() !== "authorization") {
        request.setRequestHeader(name, value);
      }
    }
    if (token) request.setRequestHeader("Authorization", `Bearer ${token}`);

    if (options.onProgress && request.upload) {
      request.upload.addEventListener("progress", (event) => {
        if (event.lengthComputable) {
          options.onProgress(Math.round((event.loaded / event.total) * 100));
        }
      });
    }

    let abortFromSignal;
    if (options.signal) {
      if (options.signal.aborted) {
        reject(new DOMException("The request was aborted.", "AbortError"));
        return;
      }
      abortFromSignal = () => request.abort();
      options.signal.addEventListener("abort", abortFromSignal, { once: true });
    }

    const cleanup = () => {
      if (abortFromSignal) {
        options.signal.removeEventListener("abort", abortFromSignal);
      }
    };
    request.addEventListener("load", () => {
      cleanup();
      const responseHeaders = new Headers();
      for (const line of request.getAllResponseHeaders().trim().split(/[\r\n]+/)) {
        if (!line) continue;
        const separator = line.indexOf(":");
        if (separator > 0) {
          responseHeaders.append(
            line.slice(0, separator).trim(),
            line.slice(separator + 1).trim(),
          );
        }
      }
      resolve(
        new Response(request.responseText, {
          status: request.status,
          statusText: request.statusText,
          headers: responseHeaders,
        }),
      );
    });
    request.addEventListener("error", () => {
      cleanup();
      reject(new TypeError("Could not connect to the API."));
    });
    request.addEventListener("timeout", () => {
      cleanup();
      reject(new Error("The request exceeded its time limit."));
    });
    request.addEventListener("abort", () => {
      cleanup();
      reject(new DOMException("The request was aborted.", "AbortError"));
    });
    request.send(body);
  });
}

export function apiUpload(path, body, options = {}) {
  const url = requestUrl(path);
  return requestWithRefresh(
    (token) => xhrRequest(url, body, token, options),
    () => {
      if (options.onProgress) options.onProgress(0);
    },
  );
}

export async function logoutApiSession() {
  const version = sessionVersion;
  const tokenAtStart = refreshToken;
  const pendingRefresh =
    refreshInFlight?.version === version ? refreshInFlight.promise : null;
  if (pendingRefresh) await pendingRefresh;

  const token = version === sessionVersion ? refreshToken : tokenAtStart;
  try {
    if (token) {
      await fetch(apiUrl("/auth/logout"), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ refresh_token: token }),
      });
    }
  } catch {
    // Local credentials must be cleared even if the API is unreachable.
  } finally {
    if (version === sessionVersion) clearApiSession();
  }
}
