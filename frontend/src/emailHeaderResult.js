export function normalizeEmailHeaderResult(result) {
  if (!result || typeof result !== "object") return null;
  return {
    ...result,
    header_analysis:
      result.header_analysis && typeof result.header_analysis === "object"
        ? result.header_analysis
        : {},
    sender_analysis:
      result.sender_analysis && typeof result.sender_analysis === "object"
        ? result.sender_analysis
        : {},
    authentication:
      result.authentication && typeof result.authentication === "object"
        ? result.authentication
        : {},
    ip_analysis:
      result.ip_analysis && typeof result.ip_analysis === "object"
        ? result.ip_analysis
        : {},
    findings: Array.isArray(result.findings) ? result.findings : [],
    recommendations: Array.isArray(result.recommendations)
      ? result.recommendations
      : [],
  };
}

export function normalizedAuthenticationStatus(result) {
  return String(result?.status || "NONE").toUpperCase();
}
