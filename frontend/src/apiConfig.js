const environment = import.meta.env || {};

export function createApiBase(config = {}) {
  const configuredBase = config.VITE_API_BASE_URL?.trim();
  const rootRelative = configuredBase?.startsWith("/")
    && !configuredBase.startsWith("//");
  if (!config.DEV && configuredBase && !rootRelative) {
    let parsed;
    try {
      parsed = new URL(configuredBase);
    } catch {
      throw new Error("VITE_API_BASE_URL must be a root-relative path or an absolute URL.");
    }
    if (parsed.username || parsed.password) {
      throw new Error("VITE_API_BASE_URL must not contain credentials.");
    }
    const localHosts = new Set(["localhost", "127.0.0.1", "[::1]", "::1"]);
    if (parsed.protocol !== "https:" && !localHosts.has(parsed.hostname)) {
      throw new Error("VITE_API_BASE_URL must use HTTPS outside local development.");
    }
  }

  return (
    config.DEV
      ? "/api/v1"
      : (configuredBase || "/api/v1")
  ).replace(/\/+$/, "");
}

export const API_BASE = createApiBase(environment);

export function apiUrl(path) {
  return `${API_BASE}/${String(path).replace(/^\/+/, "")}`;
}
