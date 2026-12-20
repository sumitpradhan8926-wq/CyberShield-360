import { useCallback, useEffect, useMemo, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDownToLine,
  BarChart3,
  CalendarDays,
  CheckCircle2,
  Clock3,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  TrendingUp,
  XCircle,
} from "lucide-react";
import { apiRequest } from "./apiClient";
import {
  ANALYTICS_TIMEZONES,
  lineChartPoints,
  normalizeAnalyticsData,
  riskDonutBackground,
} from "./analyticsData";
import "./AnalyticsDashboard.css";

const PERIOD_OPTIONS = [
  { value: "7d", label: "Last 7 days" },
  { value: "30d", label: "Last 30 days" },
  { value: "90d", label: "Last 90 days" },
  { value: "all", label: "All time" },
];

function formatNumber(value) {
  return new Intl.NumberFormat().format(value);
}

function formatDay(value) {
  const date = new Date(`${value}T00:00:00Z`);
  return Number.isNaN(date.getTime())
    ? value
    : date.toLocaleDateString(undefined, {
      month: "short",
      day: "numeric",
      timeZone: "UTC",
    });
}

function formatChartDate(value) {
  return /^\d{4}-\d{2}-\d{2}$/.test(value) ? formatDay(value) : value;
}

function LineChart({ items, valueKey, dateKey, label, emptyMessage }) {
  const values = items.map((item) => Number(item[valueKey]) || 0);
  const points = lineChartPoints(values);
  const coordinates = points.map((point) => point.split(",").map(Number));
  const areaPoints = coordinates.length
    ? `12,178 ${points.join(" ")} 708,178`
    : "";
  const hasData = values.some((value) => value > 0);

  if (!items.length || !hasData) {
    return <div className="analytics-chart-empty">{emptyMessage}</div>;
  }

  return (
    <figure className="analytics-line-chart" aria-label={label}>
      <svg viewBox="0 0 720 190" role="img" aria-label={label}>
        <title>{label}</title>
        {[35, 75, 115, 155].map((y) => (
          <line
            key={y}
            x1="12"
            x2="708"
            y1={y}
            y2={y}
            className="analytics-chart-gridline"
          />
        ))}
        <polygon points={areaPoints} className="analytics-chart-area" />
        <polyline points={points.join(" ")} className="analytics-chart-line" />
        {coordinates.map(([x, y], index) => (
          <circle
            key={`${items[index][dateKey]}-${index}`}
            cx={x}
            cy={y}
            r="3.5"
            className="analytics-chart-point"
          >
            <title>
              {items[index][dateKey]}: {formatNumber(values[index])}
            </title>
          </circle>
        ))}
      </svg>
      <figcaption className="analytics-chart-labels">
        <span>{formatChartDate(items[0][dateKey])}</span>
        {items.length > 2 && (
          <span>{formatChartDate(items[Math.floor(items.length / 2)][dateKey])}</span>
        )}
        <span>{formatChartDate(items[items.length - 1][dateKey])}</span>
      </figcaption>
    </figure>
  );
}

function AnalyticsDashboard({ onOpenHistory, onOpenAlerts }) {
  const [period, setPeriod] = useState("30d");
  const [timezone, setTimezone] = useState("UTC");
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [refreshKey, setRefreshKey] = useState(0);
  const [exporting, setExporting] = useState("");
  const [exportError, setExportError] = useState("");

  const loadAnalytics = useCallback(async (signal) => {
    const response = await apiRequest(
      `/dashboard/analytics?period=${encodeURIComponent(period)}&timezone=${timezone}`,
      { signal },
    );
    const payload = await response.json().catch(() => ({}));
    if (!response.ok) {
      throw new Error(payload.detail || payload.error || "Could not load security analytics.");
    }
    return normalizeAnalyticsData(payload);
  }, [period, timezone]);

  useEffect(() => {
    const controller = new AbortController();
    let active = true;
    loadAnalytics(controller.signal)
      .then((result) => {
        if (active) setData(result);
      })
      .catch((requestError) => {
        if (active && requestError.name !== "AbortError") {
          setError(requestError instanceof Error
            ? requestError.message
            : "Could not load security analytics.");
        }
      })
      .finally(() => {
        if (active) setLoading(false);
      });
    return () => {
      active = false;
      controller.abort();
    };
  }, [loadAnalytics, refreshKey]);

  const exportAnalytics = async (format) => {
    if (exporting) return;
    setExporting(format);
    setExportError("");
    try {
      const response = await apiRequest(
        `/dashboard/analytics/export?period=${encodeURIComponent(period)}&timezone=${timezone}&format=${format}`,
      );
      if (!response.ok) {
        const payload = await response.json().catch(() => ({}));
        throw new Error(payload.detail || "Could not export analytics.");
      }
      const file = await response.blob();
      const url = window.URL.createObjectURL(file);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cybershield360-analytics-${period}-${timezone.toLowerCase()}.${format}`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => window.URL.revokeObjectURL(url), 0);
    } catch (requestError) {
      setExportError(
        requestError instanceof Error ? requestError.message : "Could not export analytics.",
      );
    } finally {
      setExporting("");
    }
  };

  const summary = data?.summary;
  const maxToolCount = Math.max(
    1,
    ...(data?.tool_wise_counts || []).map((tool) => tool.count),
  );
  const maxMonthThreats = Math.max(
    0,
    ...(data?.monthly_threat_trends || []).map((item) => item.count),
  );
  const riskBackground = useMemo(
    () => riskDonutBackground(data?.risk_distribution || []),
    [data?.risk_distribution],
  );

  return (
    <section className="security-analytics" aria-labelledby="analytics-title">
      <header className="analytics-heading">
        <div>
          <span className="analytics-kicker"><Activity size={14} /> SECURITY OPERATIONS</span>
          <h2 id="analytics-title">Security Analytics</h2>
          <p>Scan activity, findings, and risk trends across your security tools.</p>
        </div>
        <div className="analytics-controls">
          <label>
            <span>Time range</span>
            <select
              aria-label="Analytics time range"
              value={period}
              onChange={(event) => {
                setData(null);
                setLoading(true);
                setError("");
                setPeriod(event.target.value);
              }}
            >
              {PERIOD_OPTIONS.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </label>
          <label>
            <span>Timezone</span>
            <select
              aria-label="Analytics timezone"
              value={timezone}
              onChange={(event) => {
                setData(null);
                setLoading(true);
                setError("");
                setTimezone(event.target.value);
              }}
            >
              {ANALYTICS_TIMEZONES.map((option) => (
                <option key={option.value} value={option.value}>{option.label}</option>
              ))}
            </select>
          </label>
          <button
            className="analytics-action"
            type="button"
            onClick={() => {
              setLoading(true);
              setError("");
              setRefreshKey((key) => key + 1);
            }}
            disabled={loading}
          >
            <RefreshCw size={15} className={loading ? "spinning" : ""} />
            Refresh
          </button>
          <button
            className="analytics-action"
            type="button"
            onClick={() => exportAnalytics("csv")}
            disabled={Boolean(exporting)}
          >
            <ArrowDownToLine size={15} />
            {exporting === "csv" ? "Exporting..." : "CSV"}
          </button>
          <button
            className="analytics-action analytics-action-primary"
            type="button"
            onClick={() => exportAnalytics("pdf")}
            disabled={Boolean(exporting)}
          >
            <ArrowDownToLine size={15} />
            {exporting === "pdf" ? "Exporting..." : "PDF"}
          </button>
        </div>
      </header>

      {error && (
        <div className="analytics-error" role="alert">
          <AlertTriangle size={17} />
          <span>{error}</span>
          <button
            type="button"
            onClick={() => {
              setLoading(true);
              setError("");
              setRefreshKey((key) => key + 1);
            }}
          >
            Retry
          </button>
        </div>
      )}
      {exportError && <p className="analytics-export-error" role="alert">{exportError}</p>}

      {loading && !data ? (
        <div className="analytics-state" role="status">
          <span className="analytics-spinner" />
          <strong>Loading analytics</strong>
          <small>Preparing your scan and threat summaries.</small>
        </div>
      ) : !data ? (
        <div className="analytics-state analytics-state-error">
          <ShieldAlert size={25} />
          <strong>Analytics are unavailable</strong>
          <small>Try again after the dashboard service is available.</small>
        </div>
      ) : (
        <>
          <div className="analytics-metric-grid">
            <article className="analytics-metric-card">
              <span className="analytics-metric-icon blue"><Activity size={18} /></span>
              <span>Total scans</span>
              <strong>{formatNumber(summary.total_scans)}</strong>
              <small>Across the selected time range</small>
            </article>
            <article className="analytics-metric-card">
              <span className="analytics-metric-icon red"><ShieldAlert size={18} /></span>
              <span>Threats detected</span>
              <strong>{formatNumber(summary.total_threats)}</strong>
              <small>Non-informational scanner findings</small>
            </article>
            <article className="analytics-metric-card">
              <span className="analytics-metric-icon orange"><AlertTriangle size={18} /></span>
              <span>Risky scans</span>
              <strong>{formatNumber(summary.risky_scans)}</strong>
              <small>Medium severity and above</small>
            </article>
            <article className="analytics-metric-card">
              <span className="analytics-metric-icon green"><ShieldCheck size={18} /></span>
              <span>Safe scans</span>
              <strong>{formatNumber(summary.safe_scans)}</strong>
              <small>Low-risk or informational results</small>
            </article>
          </div>

          <div className="analytics-period-grid">
            <article>
              <span><Clock3 size={15} /> Daily scans</span>
              <strong>{formatNumber(summary.daily_scans)}</strong>
              <small>{data.metric_definitions.daily_scans}</small>
            </article>
            <article>
              <span><Activity size={15} /> Weekly scans</span>
              <strong>{formatNumber(summary.weekly_scans)}</strong>
              <small>{data.metric_definitions.weekly_scans}</small>
            </article>
            <article>
              <span><CalendarDays size={15} /> Monthly scans</span>
              <strong>{formatNumber(summary.monthly_scans)}</strong>
              <small>{data.metric_definitions.monthly_scans}</small>
            </article>
            <article><span><CheckCircle2 size={15} /> Successful</span><strong>{formatNumber(summary.successful_scans)}</strong><small>completed</small></article>
            <article><span><XCircle size={15} /> Failed</span><strong>{formatNumber(summary.failed_scans)}</strong><small>{formatNumber(summary.in_progress_scans)} in progress</small></article>
          </div>

          <div className="analytics-chart-grid">
            <article className="analytics-panel analytics-activity-panel">
              <div className="analytics-panel-header">
                <div><h3>Daily scan activity</h3><p>Scans created per day · {data.timezone_label}</p></div>
                <Activity size={18} />
              </div>
              <LineChart
                items={data.scan_activity}
                valueKey="count"
                dateKey="date"
                label="Daily scan activity line chart"
                emptyMessage="No scan activity in this time range."
              />
              {data.series_note && <small className="analytics-series-note">{data.series_note}</small>}
            </article>

            <article className="analytics-panel">
              <div className="analytics-panel-header">
                <div><h3>Risk distribution</h3><p>Severity across your scans</p></div>
                <ShieldAlert size={18} />
              </div>
              <div className="analytics-risk-content">
                <div
                  className="analytics-donut"
                  style={{ background: riskBackground }}
                  role="img"
                  aria-label={`${formatNumber(summary.risky_scans)} risky scans out of ${formatNumber(summary.total_scans)}`}
                >
                  <div><strong>{formatNumber(summary.risky_scans)}</strong><span>risky</span></div>
                </div>
                <div className="analytics-risk-legend">
                  {data.risk_distribution.map((item) => (
                    <div key={item.level}>
                      <span style={{ background: item.color }} />
                      <span>{item.label}</span>
                      <strong>{formatNumber(item.count)}</strong>
                    </div>
                  ))}
                </div>
              </div>
            </article>

            <article className="analytics-panel">
              <div className="analytics-panel-header">
                <div><h3>Tool-wise scan volume</h3><p>All nine security tools</p></div>
                <BarChart3 size={18} />
              </div>
              <div className="analytics-tool-bars">
                {data.tool_wise_counts.map((tool) => (
                  <div className="analytics-tool-row" key={tool.scan_type}>
                    <span title={tool.tool_name}>{tool.tool_name}</span>
                    <div className="analytics-bar-track">
                      <i style={{ width: `${(tool.count / maxToolCount) * 100}%` }} />
                    </div>
                    <strong>{formatNumber(tool.count)}</strong>
                  </div>
                ))}
              </div>
            </article>

            <article className="analytics-panel">
              <div className="analytics-panel-header">
                <div><h3>Monthly threat trends</h3><p>Detected findings per month</p></div>
                <TrendingUp size={18} />
              </div>
              <LineChart
                items={data.monthly_threat_trends}
                valueKey="count"
                dateKey="month"
                label="Monthly threat trends line chart"
                emptyMessage="No threat trend data is available."
              />
              {maxMonthThreats > 0 && (
                <span className="analytics-chart-footnote">
                  Peak month: {formatNumber(maxMonthThreats)} finding{maxMonthThreats === 1 ? "" : "s"}
                </span>
              )}
            </article>
          </div>

          <div className="analytics-bottom-grid">
            <article className="analytics-panel">
              <div className="analytics-panel-header">
                <div><h3>Most frequent findings</h3><p>Repeated scanner observations</p></div>
                <button type="button" onClick={onOpenHistory}>Scan history</button>
              </div>
              {data.top_threats.length === 0 ? (
                <div className="analytics-inline-empty">No threat findings in this time range.</div>
              ) : (
                <ol className="analytics-threat-list">
                  {data.top_threats.map((finding) => (
                    <li key={finding.name}>
                      <span>{finding.name}</span>
                      <strong>{formatNumber(finding.count)}</strong>
                    </li>
                  ))}
                </ol>
              )}
            </article>
            <article className="analytics-panel">
              <div className="analytics-panel-header">
                <div><h3>Recent alerts</h3><p>From your existing alert center</p></div>
                <button type="button" onClick={onOpenAlerts}>View alerts</button>
              </div>
              {data.latest_alerts.length === 0 ? (
                <div className="analytics-inline-empty">No alerts in this time range.</div>
              ) : (
                <div className="analytics-alert-list">
                  {data.latest_alerts.map((alert) => (
                    <div className="analytics-alert-row" key={alert.id}>
                      <span className={`analytics-alert-dot severity-${String(alert.severity).toLowerCase()}`} />
                      <div><strong>{alert.title}</strong><small>{alert.target}</small></div>
                      <span>{alert.severity}</span>
                    </div>
                  ))}
                </div>
              )}
            </article>
          </div>
          {loading && <div className="analytics-refreshing" role="status">Refreshing analytics…</div>}
        </>
      )}
    </section>
  );
}

export default AnalyticsDashboard;
