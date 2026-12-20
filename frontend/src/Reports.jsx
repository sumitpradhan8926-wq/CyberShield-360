import { useCallback, useEffect, useRef, useState } from "react";
import { AlertTriangle, ArrowLeft, Download, FileText, RefreshCw } from "lucide-react";
import { apiRequest } from "./apiClient";
import {
  createPageRequestCoordinator,
  reportsPageRange,
  reportsPageUrl,
} from "./reportPagination.js";

const REPORTS_PAGE_SIZE = 12;

function responseErrorMessage(data, fallback) {
  if (typeof data.error === "string") return data.error;
  if (typeof data.error?.message === "string") return data.error.message;
  if (typeof data.detail === "string") return data.detail;
  if (typeof data.detail?.message === "string") return data.detail.message;
  return fallback;
}

function Reports({ onBack }) {
  const [reports, setReports] = useState([]);
  const [knownReportsByScan, setKnownReportsByScan] = useState({});
  const [scans, setScans] = useState([]);
  const [offset, setOffset] = useState(0);
  const [total, setTotal] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [success, setSuccess] = useState("");
  const [generatingId, setGeneratingId] = useState(null);
  const [downloadingId, setDownloadingId] = useState(null);
  const [requestCoordinator] = useState(() => createPageRequestCoordinator());
  const historyRequestRef = useRef(null);

  const loadReports = useCallback(async (nextOffset = 0, refreshHistory = false) => {
    const pageOffset = Math.max(0, Math.floor(Number(nextOffset) || 0));
    if (refreshHistory) historyRequestRef.current = null;
    const request = requestCoordinator.request(pageOffset, async () => {
      if (!historyRequestRef.current) {
        const historyRequest = apiRequest("/history?offset=0&limit=100").then(
          async (response) => {
            const data = await response.json().catch(() => ({}));
            if (!response.ok) {
              throw new Error(responseErrorMessage(data, "Could not load scan history."));
            }
            return Array.isArray(data.items) ? data.items : [];
          },
        );
        let trackedHistoryRequest;
        trackedHistoryRequest = historyRequest.catch((requestError) => {
          if (historyRequestRef.current === trackedHistoryRequest) {
            historyRequestRef.current = null;
          }
          throw requestError;
        });
        historyRequestRef.current = trackedHistoryRequest;
      }
      const [reportResponse, historyItems] = await Promise.all([
        apiRequest(reportsPageUrl(pageOffset, REPORTS_PAGE_SIZE)),
        historyRequestRef.current,
      ]);
      const reportData = await reportResponse.json().catch(() => ({}));
      if (!reportResponse.ok) {
        throw new Error(responseErrorMessage(reportData, "Could not load reports."));
      }
      const reportTotal = Number(reportData.total);
      if (!Number.isSafeInteger(reportTotal) || reportTotal < 0) {
        throw new Error("The reports response did not include a valid total count.");
      }
      return {
        reports: Array.isArray(reportData.items) ? reportData.items : [],
        scans: historyItems,
        total: reportTotal,
      };
    });

    setLoading(true);
    setError("");
    try {
      const { requestId, value } = await request.promise;
      if (!requestCoordinator.isLatest(requestId)) return;
      setReports(value.reports);
      setScans(value.scans);
      setTotal(value.total);
      setOffset(pageOffset);
      setKnownReportsByScan((previous) => {
        const scanIds = new Set(value.scans.map((scan) => String(scan.id)));
        const known = Object.fromEntries(
          Object.entries(previous).filter(([scanId]) => scanIds.has(scanId)),
        );
        for (const report of value.reports) {
          const scanId = String(report.scan_history_id);
          if (scanIds.has(scanId)) known[scanId] = report;
        }
        return known;
      });
    } catch (requestError) {
      if (requestCoordinator.isLatest(request.requestId)) {
        setError(requestError instanceof Error ? requestError.message : "Could not load reports.");
      }
    } finally {
      if (requestCoordinator.isLatest(request.requestId)) setLoading(false);
    }
  }, [requestCoordinator]);

  useEffect(() => {
    const timeoutId = window.setTimeout(() => loadReports(0), 0);
    return () => window.clearTimeout(timeoutId);
  }, [loadReports]);

  const generateReport = async (scanId) => {
    if (generatingId !== null) return;
    setGeneratingId(scanId);
    setError("");
    setSuccess("");
    try {
      const response = await apiRequest(`/reports/generate/${scanId}`, {
        method: "POST",
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(responseErrorMessage(data, "Could not generate the report."));
      }
      if (data.item) {
        setKnownReportsByScan((previous) => ({
          ...previous,
          [String(data.item.scan_history_id)]: data.item,
        }));
      }
      setSuccess(data.created ? "PDF report generated." : "Report already exists.");
      await loadReports(offset);
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not generate the report.");
    } finally {
      setGeneratingId(null);
    }
  };

  const downloadReport = async (report) => {
    if (downloadingId !== null) return;
    setDownloadingId(report.id);
    setError("");
    setSuccess("");
    try {
      const response = await apiRequest(`/reports/${report.id}/download`);
      if (!response.ok) {
        const data = await response.json().catch(() => ({}));
        throw new Error(responseErrorMessage(data, "Could not download the report."));
      }
      const blob = await response.blob();
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `cybershield360-report-${report.id}.pdf`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.URL.revokeObjectURL(url);
      setSuccess("PDF report downloaded.");
    } catch (requestError) {
      setError(requestError instanceof Error ? requestError.message : "Could not download the report.");
    } finally {
      setDownloadingId(null);
    }
  };

  const reportByScan = new Map(
    Object.values(knownReportsByScan).map((report) => [report.scan_history_id, report]),
  );
  for (const report of reports) reportByScan.set(report.scan_history_id, report);
  const completedScans = scans.filter(
    (scan) => String(scan.status).toLowerCase() === "completed",
  );

  return (
    <section className="scanner-page reports-page">
      <div className="scanner-title">
        <button className="scanner-back" type="button" onClick={onBack} aria-label="Back">
          <ArrowLeft size={18} />
        </button>
        <div>
          <h1>Security Reports</h1>
          <p>Generate and download professional PDF scan reports.</p>
        </div>
        <button className="scan-button" type="button" onClick={() => loadReports(offset, true)} disabled={loading}>
          <RefreshCw size={16} className={loading ? "spinning" : ""} />
          Refresh
        </button>
      </div>

      {error && <div className="email-error" role="alert"><AlertTriangle size={17} />{error}</div>}
      {success && <div className="auth-message" role="status">{success}</div>}

      {loading ? (
        <div className="email-loading" role="status">
          <div className="email-loading-spinner" />
          <h3>Loading security reports</h3>
        </div>
      ) : (
        <>
          <div className="reports-stats">
            <article><p>Total Reports</p><strong>{total}</strong></article>
            <article><p>Completed Scans (latest 100)</p><strong>{completedScans.length}</strong></article>
          </div>

          <div className="reports-grid">
            <div className="panel reports-panel">
              <div className="panel-header">
                <div><h3>Generate from Scan History</h3><p>Your completed security scans</p></div>
              </div>
              {completedScans.length === 0 ? (
                <div className="panel-empty">No completed scans are available in the latest 100 history records.</div>
              ) : (
                <div className="report-scan-list">
                  {completedScans.map((scan) => {
                    const report = reportByScan.get(scan.id);
                    return (
                      <article className="report-scan-row" key={scan.id}>
                        <div>
                          <strong>{scan.scan_type.replaceAll("_", " ").replace(/\b\w/g, (letter) => letter.toUpperCase())}</strong>
                          <span>{scan.target}</span>
                          <small>{scan.created_at ? new Date(scan.created_at).toLocaleString() : "Unknown time"}</small>
                        </div>
                        <div>
                          {report ? (
                            <button type="button" className="report-download" onClick={() => downloadReport(report)} disabled={downloadingId !== null}>
                              <Download size={15} /> Download PDF
                            </button>
                          ) : (
                            <button type="button" onClick={() => generateReport(scan.id)} disabled={generatingId !== null}>
                              <FileText size={15} />
                              {generatingId === scan.id ? "Generating..." : "Generate PDF"}
                            </button>
                          )}
                        </div>
                      </article>
                    );
                  })}
                </div>
              )}
            </div>

            <div className="panel reports-panel">
              <div className="panel-header">
                <div><h3>Report History</h3><p>Previously generated PDFs</p></div>
              </div>
              {reports.length === 0 ? (
                <div className="panel-empty">
                  {error ? "Reports could not be loaded." : "No PDF reports generated yet."}
                </div>
              ) : (
                <div className="report-history-list">
                  {reports.map((report) => (
                    <article className="report-history-row" key={report.id}>
                      <div className="report-history-icon"><FileText size={18} /></div>
                      <div>
                        <strong>CS360-R-{String(report.id).padStart(8, "0")}</strong>
                        <span>{report.scan_type.replaceAll("_", " ")}</span>
                        <small>{report.created_at ? new Date(report.created_at).toLocaleString() : "Unknown time"}</small>
                      </div>
                      <div className="report-history-actions">
                        <span className="badge low">{report.status}</span>
                        <button type="button" onClick={() => downloadReport(report)} disabled={downloadingId !== null} aria-label="Download PDF report">
                          <Download size={15} />
                        </button>
                      </div>
                    </article>
                  ))}
                </div>
              )}
              <div className="history-pagination">
                <button
                  type="button"
                  disabled={offset === 0 || loading}
                  onClick={() => loadReports(Math.max(0, offset - REPORTS_PAGE_SIZE))}
                >
                  Previous
                </button>
                <span>{reportsPageRange(offset, REPORTS_PAGE_SIZE, total)}</span>
                <button
                  type="button"
                  disabled={offset + REPORTS_PAGE_SIZE >= total || loading}
                  onClick={() => loadReports(offset + REPORTS_PAGE_SIZE)}
                >
                  Next
                </button>
              </div>
            </div>
          </div>
        </>
      )}
    </section>
  );
}

export default Reports;
