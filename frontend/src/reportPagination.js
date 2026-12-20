export function reportsPageUrl(offset, limit) {
  const params = new URLSearchParams({
    offset: String(offset),
    limit: String(limit),
  });
  return `/reports?${params}`;
}

export function reportsPageRange(offset, limit, total) {
  if (total <= 0) return "0 reports";
  return `${offset + 1}-${Math.min(offset + limit, total)} of ${total}`;
}

export function createPageRequestCoordinator() {
  let latestRequestId = 0;
  const inFlight = new Map();

  return {
    request(key, operation) {
      const existing = inFlight.get(key);
      if (existing) {
        latestRequestId = existing.requestId;
        return existing;
      }

      const requestId = ++latestRequestId;
      const promise = Promise.resolve()
        .then(operation)
        .then((value) => ({ requestId, value }))
        .finally(() => {
          if (inFlight.get(key)?.requestId === requestId) {
            inFlight.delete(key);
          }
        });
      const request = { requestId, promise };
      inFlight.set(key, request);
      return request;
    },
    isLatest(requestId) {
      return requestId === latestRequestId;
    },
  };
}
