import { useCallback, useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle2,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { apiRequest } from "./apiClient";

const severityOptions = ["", "Critical", "High", "Medium", "Low", "Info"];
const statusOptions = ["", "Unread", "Read", "Resolved"];

function Alerts({ onBack, onAlertsChanged, initialAlertId }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [offset, setOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const [severity, setSeverity] = useState("");
  const [status, setStatus] = useState("");
  const limit = 12;

  const loadAlerts = useCallback(async (nextOffset = 0) => {
    setLoading(true);
    setError("");
    try {
      const params = new URLSearchParams({
        offset: String(nextOffset),
        limit: String(limit),
      });
      if (severity) params.set("severity", severity);
      if (status) params.set("status", status);
      const response = await apiRequest(`/alerts?${params}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.error || "Could not load alerts.");
      setItems(Array.isArray(data.items) ? data.items : []);
      setTotal(Number(data.total) || 0);
      setOffset(nextOffset);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not load alerts.");
    } finally {
      setLoading(false);
    }
  }, [limit, severity, status]);

  useEffect(() => {
    const timeoutId = window.setTimeout(() => loadAlerts(0), 0);
    return () => window.clearTimeout(timeoutId);
  }, [severity, status, loadAlerts]);

  useEffect(() => {
    if (!initialAlertId || loading) return;
    const timeoutId = window.setTimeout(() => {
      document.getElementById(`alert-card-${initialAlertId}`)?.scrollIntoView({
        behavior: "smooth",
        block: "center",
      });
    }, 0);
    return () => window.clearTimeout(timeoutId);
  }, [initialAlertId, loading, items]);

  const action = async (alertId, operation) => {
    setError("");
    setSuccess("");
    try {
      const response = await apiRequest(`/alerts/${alertId}/${operation}`, {
        method: operation === "delete" ? "DELETE" : "PATCH",
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) throw new Error(data.detail || data.error || "Could not update alert.");
      setSuccess(operation === "delete" ? "Alert deleted." : operation === "resolve" ? "Alert resolved." : "Alert marked as read.");
      await loadAlerts(offset);
      onAlertsChanged?.();
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not update alert.");
    }
  };

  const criticalCount = items.filter((item) => item.severity === "Critical").length;
  const highCount = items.filter((item) => item.severity === "High").length;
  const unreadCount = items.filter((item) => item.status === "Unread").length;

  return (
    <section className="scanner-page alerts-page">
      <div className="scanner-title">
        <button className="scanner-back" type="button" onClick={onBack} aria-label="Back">
          <ArrowLeft size={18} />
        </button>
        <div>
          <h1>Security Alerts</h1>
          <p>Review and manage security findings.</p>
        </div>
        <button className="scan-button" type="button" onClick={() => loadAlerts(offset)} disabled={loading}>
          <RefreshCw size={16} className={loading ? "spinning" : ""} />
          Refresh
        </button>
      </div>

      {error && <div className="email-error" role="alert"><AlertTriangle size={17} />{error}</div>}
      {success && <div className="auth-message" role="status">{success}</div>}

      <div className="alert-stats-grid">
        <article><p>Total Alerts</p><strong>{total}</strong></article>
        <article><p>Critical on this page</p><strong>{criticalCount}</strong></article>
        <article><p>High-risk on this page</p><strong>{highCount}</strong></article>
        <article><p>Unread on this page</p><strong>{unreadCount}</strong></article>
      </div>

      <div className="alert-filters">
        <label>
          Severity
          <select value={severity} onChange={(event) => setSeverity(event.target.value)}>
            {severityOptions.map((option) => <option value={option} key={option || "all"}>{option || "All severities"}</option>)}
          </select>
        </label>
        <label>
          Status
          <select value={status} onChange={(event) => setStatus(event.target.value)}>
            {statusOptions.map((option) => <option value={option} key={option || "all"}>{option || "All statuses"}</option>)}
          </select>
        </label>
      </div>

      {loading ? (
        <div className="email-loading" role="status"><div className="email-loading-spinner" /><h3>Loading alerts</h3></div>
      ) : items.length === 0 ? (
        <div className="email-no-data">
          <CheckCircle2 size={30} />
          <h3>No alerts found</h3>
          <p>No security alerts match the selected filters.</p>
        </div>
      ) : (
        <div className="alerts-list">
          {items.map((item) => (
            <article
              id={`alert-card-${item.id}`}
              className={`alert-card alert-${item.severity.toLowerCase()}${initialAlertId === item.id ? " alert-selected" : ""}`}
              key={item.id}
            >
              <div className="alert-card-main">
                <div className="alert-card-heading">
                  <span className={`severity-badge severity-${item.severity.toLowerCase()}`}>{item.severity}</span>
                  <span className={`status-badge status-${item.status.toLowerCase()}`}>{item.status}</span>
                </div>
                <h3>{item.title}</h3>
                <p>{item.description}</p>
                <div className="alert-card-meta">
                  <span><strong>Tool:</strong> {item.source_tool.replaceAll("_", " ")}</span>
                  <span><strong>Target:</strong> {item.target}</span>
                  <span>{item.created_at ? new Date(item.created_at).toLocaleString() : "Unknown time"}</span>
                </div>
              </div>
              <div className="alert-card-actions">
                {item.status === "Unread" && (
                  <button type="button" onClick={() => action(item.id, "read")}>Mark as Read</button>
                )}
                {item.status !== "Resolved" && (
                  <button type="button" className="resolve-action" onClick={() => action(item.id, "resolve")}>
                    <CheckCircle2 size={15} /> Resolve
                  </button>
                )}
                <button type="button" className="delete-action" aria-label="Delete alert" onClick={() => action(item.id, "delete")}>
                  <Trash2 size={16} />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      <div className="history-pagination">
        <button type="button" disabled={offset === 0 || loading} onClick={() => loadAlerts(Math.max(0, offset - limit))}>Previous</button>
        <span>{total ? `${offset + 1}-${Math.min(offset + limit, total)} of ${total}` : "0 alerts"}</span>
        <button type="button" disabled={offset + limit >= total || loading} onClick={() => loadAlerts(offset + limit)}>Next</button>
      </div>
    </section>
  );
}

export default Alerts;
