const MAX_PORTS = 100;

function parseIPv4(value) {
  const parts = value.split(".");
  if (parts.length !== 4 || parts.some((part) => !/^\d{1,3}$/.test(part))) {
    return null;
  }
  const octets = parts.map(Number);
  if (
    octets.some((octet, index) => octet > 255 || (parts[index].length > 1 && parts[index].startsWith("0")))
  ) {
    return null;
  }
  return octets;
}

function isBlockedIPv4([first, second, third]) {
  return (
    first === 0 ||
    first === 10 ||
    first === 127 ||
    (first === 100 && second >= 64 && second <= 127) ||
    (first === 169 && second === 254) ||
    (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 &&
      ((second === 0 && (third === 0 || third === 2)) || second === 168)) ||
    (first === 192 && second === 88 && third === 99) ||
    (first === 198 && (second === 18 || second === 19 || (second === 51 && third === 100))) ||
    (first === 203 && second === 0 && third === 113) ||
    first >= 224
  );
}

export function validatePortScanTarget(value, { allowLoopback = false } = {}) {
  const target = value.trim().toLowerCase().replace(/\.$/, "");
  if (!target) return { error: "Enter a hostname or IP address." };
  if (
    target.length > 253 ||
    /[\s/?#@\\%[\]]/.test(target) ||
    target === "localhost" ||
    target.endsWith(".localhost") ||
    target === "localhost.localdomain"
  ) {
    return {
      error: "Enter a configured public hostname or IP address without a URL, port, or path.",
    };
  }

  const ipv4 = parseIPv4(target);
  if (ipv4) {
    if (allowLoopback && target === "127.0.0.1") {
      return { target };
    }
    if (isBlockedIPv4(ipv4)) {
      return { error: "Private, loopback, reserved, and metadata IP addresses are not allowed." };
    }
    return { target };
  }
  if (/^\d+(?:\.\d+){3}$/.test(target)) {
    return { error: "Enter a valid IPv4 address." };
  }

  if (target.includes(":")) {
    try {
      const parsed = new URL(`http://[${target}]/`);
      const address = parsed.hostname.slice(1, -1);
      if (allowLoopback && address === "::1") {
        return { target: address };
      }
      if (
        address === "::" ||
        address === "::1" ||
        address.startsWith("fc") ||
        address.startsWith("fd") ||
        /^fe[89ab]/.test(address) ||
        address.startsWith("ff") ||
        address.startsWith("2001:db8:")
      ) {
        return { error: "Private, loopback, reserved, and metadata IP addresses are not allowed." };
      }
      return { target };
    } catch {
      return { error: "Enter a valid hostname or plain IPv4/IPv6 address." };
    }
  }

  const labels = target.split(".");
  const validHostname =
    labels.length >= 2 &&
    labels.every((label) => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label));
  if (!validHostname) {
    return { error: "Enter a valid fully qualified hostname or IP address." };
  }
  return { target };
}

export function parsePortList(value) {
  const tokens = value.split(/[,\s]+/).filter(Boolean);
  if (!tokens.length) throw new Error("Enter at least one port or range.");

  const ports = new Set();
  for (const token of tokens) {
    const match = /^(\d+)(?:-(\d+))?$/.exec(token);
    if (!match) {
      throw new Error(`“${token}” is not a valid port or range.`);
    }

    const start = Number(match[1]);
    const end = match[2] === undefined ? start : Number(match[2]);
    if (
      !Number.isSafeInteger(start) ||
      !Number.isSafeInteger(end) ||
      start < 1 ||
      end > 65535 ||
      end < start
    ) {
      throw new Error("Ports and range endpoints must be from 1 to 65535, with the start no greater than the end.");
    }
    if (end - start + 1 > MAX_PORTS) {
      throw new Error(`A request may contain no more than ${MAX_PORTS} ports.`);
    }
    for (let port = start; port <= end; port += 1) {
      ports.add(port);
      if (ports.size > MAX_PORTS) {
        throw new Error(`A request may contain no more than ${MAX_PORTS} ports.`);
      }
    }
  }
  return [...ports];
}

function formatValidationDetail(detail) {
  if (typeof detail === "string") return detail;
  if (!Array.isArray(detail)) return "";

  return detail
    .map((issue) => {
      const field = Array.isArray(issue?.loc)
        ? issue.loc.find((part) => part !== "body")
        : "";
      const message = typeof issue?.msg === "string" ? issue.msg : "";
      if (field === "target") {
        return message === "Value error, Enter a valid fully qualified hostname or IP address."
          ? "Enter a valid fully qualified hostname or IP address."
          : message.replace(/^Value error,\s*/, "") || "Enter a valid hostname or IP address.";
      }
      if (field === "ports") {
        if (/integer|list/i.test(message)) {
          return "Enter ports as whole numbers from 1 to 65535.";
        }
        return message.replace(/^Value error,\s*/, "") || "Enter valid ports and ranges.";
      }
      if (field === "timeout") {
        return "The port timeout must be greater than 0 and no more than 2.5 seconds.";
      }
      return "";
    })
    .filter(Boolean)
    .join(" ");
}

export function getPortScanApiError(data, status) {
  if (status === 401) return "Your session expired. Sign in again before scanning.";
  if (status === 429 || status === 503) {
    return data?.error || "The scanner is busy or rate-limited. Try again shortly.";
  }
  if (status === 504) return "The scan exceeded its time limit. Reduce the port count and retry.";
  if (status === 422) {
    return (
      formatValidationDetail(data?.detail) ||
      data?.error ||
      "Check the target IP address and port range, then try again."
    );
  }
  return data?.error || formatValidationDetail(data?.detail) || `Port scan failed (HTTP ${status}).`;
}
