const URL_SCHEME_PATTERN = /^[a-z][a-z0-9+.-]*:\/\//i;

export function validatePhishingUrlInput(value) {
  const candidate = typeof value === "string" ? value.trim() : "";
  if (!candidate) return "Enter a URL to analyze.";
  if (candidate.length > 2048) return "URL must be 2048 characters or fewer.";
  if (/\s/.test(candidate)) return "URL must not contain unescaped whitespace.";
  if (/^https?:\/(?!\/)/i.test(candidate)) {
    return "URL scheme must be followed by '://'.";
  }

  const normalized = URL_SCHEME_PATTERN.test(candidate)
    ? candidate
    : `http://${candidate}`;
  let parsed;
  try {
    parsed = new URL(normalized);
  } catch {
    return "Enter a valid URL with a domain name, IP address, or localhost.";
  }

  if (!["http:", "https:"].includes(parsed.protocol)) {
    return "URL scheme must be http or https.";
  }

  const hostname = parsed.hostname.toLowerCase().replace(/\.$/, "");
  const isIpv6Literal = hostname.startsWith("[") && hostname.endsWith("]");
  if (
    !hostname ||
    (!hostname.includes(".") && hostname !== "localhost" && !isIpv6Literal)
  ) {
    return "URL host must be a fully qualified domain name, an IP address, or localhost.";
  }

  return "";
}
