export const ANALYTICS_TOOLS = [
  { scanType: "phishing", label: "Phishing Detector" },
  { scanType: "website", label: "Website Security Checker" },
  { scanType: "file", label: "File Security" },
  { scanType: "ip_dns", label: "IP/DNS Scanner" },
  { scanType: "qr", label: "QR Scanner" },
  { scanType: "email_header", label: "Email Header Analyzer" },
  { scanType: "password", label: "Password Analyzer" },
  { scanType: "port", label: "Port Scanner" },
  { scanType: "ai", label: "AI Security Assistant" },
];

export const RISK_LEVELS = [
  { level: "CRITICAL", label: "Critical", color: "#bf4160" },
  { level: "HIGH", label: "High", color: "#ff5361" },
  { level: "MEDIUM", label: "Medium", color: "#ffae18" },
  { level: "LOW", label: "Low", color: "#16c784" },
];

export const ANALYTICS_TIMEZONES = [
  { value: "UTC", label: "UTC" },
  { value: "IST", label: "IST (UTC+05:30)" },
];

const SUMMARY_KEYS = [
  "total_scans",
  "total_threats",
  "risky_scans",
  "safe_scans",
  "successful_scans",
  "failed_scans",
  "in_progress_scans",
  "daily_scans",
  "weekly_scans",
  "monthly_scans",
];

function safeCount(value) {
  const count = Number(value);
  return Number.isFinite(count) && count > 0 ? Math.floor(count) : 0;
}

export function normalizeAnalyticsData(payload) {
  const input = payload && typeof payload === "object" ? payload : {};
  const sourceSummary = input.summary && typeof input.summary === "object"
    ? input.summary
    : {};
  const countsByTool = new Map(
    (Array.isArray(input.tool_wise_counts) ? input.tool_wise_counts : [])
      .map((item) => [item?.scan_type, item]),
  );
  const countsByRisk = new Map(
    (Array.isArray(input.risk_distribution) ? input.risk_distribution : [])
      .map((item) => [String(item?.level || "").toUpperCase(), item]),
  );

  return {
    ...input,
    summary: Object.fromEntries(
      SUMMARY_KEYS.map((key) => [key, safeCount(sourceSummary[key])]),
    ),
    risk_distribution: RISK_LEVELS.map(({ level, label, color }) => ({
      level,
      label,
      color,
      count: safeCount(countsByRisk.get(level)?.count),
    })),
    tool_wise_counts: ANALYTICS_TOOLS.map(({ scanType, label }) => ({
      scan_type: scanType,
      tool_name: label,
      count: safeCount(countsByTool.get(scanType)?.count),
    })),
    scan_activity: Array.isArray(input.scan_activity) ? input.scan_activity : [],
    monthly_threat_trends: Array.isArray(input.monthly_threat_trends)
      ? input.monthly_threat_trends
      : [],
    top_threats: Array.isArray(input.top_threats) ? input.top_threats : [],
    recent_scans: Array.isArray(input.recent_scans) ? input.recent_scans : [],
    latest_alerts: Array.isArray(input.latest_alerts) ? input.latest_alerts : [],
  };
}

export function riskDonutBackground(riskDistribution) {
  const values = RISK_LEVELS.map(({ level, color }) => ({
    color,
    count: safeCount(
      riskDistribution.find((item) => item.level === level)?.count,
    ),
  }));
  const total = values.reduce((sum, item) => sum + item.count, 0);
  if (!total) return "conic-gradient(#1b2b3e 0deg 360deg)";

  let angle = 0;
  const segments = values.map(({ color, count }) => {
    const nextAngle = angle + (count / total) * 360;
    const segment = `${color} ${angle.toFixed(2)}deg ${nextAngle.toFixed(2)}deg`;
    angle = nextAngle;
    return segment;
  });
  return `conic-gradient(${segments.join(", ")})`;
}

export function lineChartPoints(values, width = 720, height = 190) {
  if (!Array.isArray(values) || values.length === 0) return [];
  const padding = 12;
  const maxValue = Math.max(1, ...values.map(safeCount));
  return values.map((value, index) => {
    const x = values.length === 1
      ? width / 2
      : padding + (index / (values.length - 1)) * (width - padding * 2);
    const y = height - padding - (safeCount(value) / maxValue) * (height - padding * 2);
    return `${x.toFixed(1)},${y.toFixed(1)}`;
  });
}
