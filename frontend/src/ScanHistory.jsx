import { useEffect, useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { apiRequest } from "./apiClient";

function responseErrorMessage(data, fallback) {
  if (typeof data.error === "string") return data.error;
  if (typeof data.error?.message === "string") return data.error.message;
  if (typeof data.detail === "string") return data.detail;
  if (typeof data.detail?.message === "string") return data.detail.message;
  return fallback;
}

function ScanHistory({ onBack, accessToken }) {
  const [items, setItems] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [offset, setOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const limit = 20;

  const loadHistory = async (nextOffset = offset) => {
    setLoading(true);
    setError("");
    setSuccess("");
    try {
      const response = await apiRequest(`/history?offset=${nextOffset}&limit=${limit}`);
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(responseErrorMessage(data, "Could not load scan history."));
      }
      setItems(Array.isArray(data.items) ? data.items : []);
      setTotal(Number(data.total) || 0);
      setOffset(Number.isFinite(nextOffset) ? nextOffset : 0);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not load scan history.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    if (!accessToken) return undefined;
    let active = true;
    const fetchInitialHistory = async () => {
      try {
        const response = await apiRequest(`/history?offset=0&limit=${limit}`);
        const data = await response.json().catch(() => ({}));
        if (!active) return;
        if (!response.ok) {
          throw new Error(responseErrorMessage(data, "Could not load scan history."));
        }
        setItems(Array.isArray(data.items) ? data.items : []);
        setTotal(Number(data.total) || 0);
        setOffset(0);
      } catch (requestError) {
        if (active) {
          setError(requestError instanceof Error ? requestError.message : "Could not load scan history.");
        }
      } finally {
        if (active) setLoading(false);
      }
    };
    fetchInitialHistory();
    return () => {
      active = false;
    };
  }, [accessToken]);

  const deleteRecord = async (scanId, confirmedRelated = false) => {
    setError("");
    setSuccess("");
    try {
      const deleteUrl = `/history/${scanId}${confirmedRelated ? "?delete_related=true" : ""}`;
      const response = await apiRequest(deleteUrl, {
        method: "DELETE",
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = data.error && typeof data.error === "object" ? data.error : data.detail;
        if (
          response.status === 409
          && detail?.code === "related_records_require_confirmation"
          && !confirmedRelated
        ) {
          const linkedRecords = [
            `${detail.related_alerts || 0} alert${detail.related_alerts === 1 ? "" : "s"}`,
            `${detail.related_reports || 0} report${detail.related_reports === 1 ? "" : "s"}`,
          ].join(" and ");
          if (window.confirm(`${detail.message} This will also permanently delete ${linkedRecords}. Continue?`)) {
            await deleteRecord(scanId, true);
          }
          return;
        }
        throw new Error(responseErrorMessage(data, "Could not delete scan history."));
      }
      const deletedRelated = (Number(data.deleted_alerts) || 0) + (Number(data.deleted_reports) || 0);
      await loadHistory(offset);
      setSuccess(
        deletedRelated
          ? `Scan history and ${deletedRelated} linked record${deletedRelated === 1 ? "" : "s"} deleted.`
          : "Scan history record deleted.",
      );
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not delete scan history.");
    }
  };

  return (
    <section className="scanner-page">
      <div className="scanner-title">
        <button className="scanner-back" type="button" onClick={onBack} aria-label="Back">
          <ArrowLeft size={18} />
        </button>
        <div>
          <h1>Scan History</h1>
          <p>Your saved security scan records.</p>
        </div>
        <button className="scan-button" type="button" onClick={() => loadHistory(offset)} disabled={loading}>
          <RefreshCw size={16} />
          Refresh
        </button>
      </div>

      {error && <div className="email-error" role="alert"><AlertTriangle size={17} />{error}</div>}
      {success && <div className="auth-message" role="status">{success}</div>}
      {loading ? (
        <div className="email-loading" role="status"><div className="email-loading-spinner" /><h3>Loading history</h3></div>
      ) : items.length === 0 ? (
        <div className="email-no-data">No scan history records yet.</div>
      ) : (
        <div className="history-list">
          {items.map((item) => (
            <article className="history-record" key={item.id}>
              <div>
                <strong>{item.scan_type.replaceAll("_", " ").toUpperCase()}</strong>
                <span>{item.target}</span>
                <small>{item.created_at ? new Date(item.created_at).toLocaleString() : "Unknown time"}</small>
              </div>
              <div>
                {item.risk_score !== null && item.risk_score !== undefined && (
                  <span className="history-risk">{item.risk_score}/100 {item.risk_level || ""}</span>
                )}
                <button type="button" onClick={() => deleteRecord(item.id)} aria-label="Delete history record">
                  <Trash2 size={16} />
                </button>
              </div>
            </article>
          ))}
        </div>
      )}

      <div className="history-pagination">
        <button type="button" disabled={offset === 0 || loading} onClick={() => loadHistory(Math.max(0, offset - limit))}>
          Previous
        </button>
        <span>{total ? `${offset + 1}-${Math.min(offset + limit, total)} of ${total}` : "0 records"}</span>
        <button type="button" disabled={offset + limit >= total || loading} onClick={() => loadHistory(offset + limit)}>
          Next
        </button>
      </div>
    </section>
  );
}

export default ScanHistory;
