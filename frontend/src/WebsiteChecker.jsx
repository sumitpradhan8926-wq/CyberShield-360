import { useRef, useState } from "react";
import { apiRequest } from "./apiClient";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle,
  ExternalLink,
  Globe,
  Lock,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import "./WebsiteChecker.css";


function WebsiteChecker({ onBack }) {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const scanInProgress = useRef(false);
  const scanController = useRef(null);

  const handleScan = async () => {
    if (scanInProgress.current) return;
    const submittedUrl = url.trim();
    if (!submittedUrl) {
      setError("Enter a website URL to analyze.");
      setResult(null);
      return;
    }

    scanInProgress.current = true;
    setScanning(true);
    setResult(null);
    setError("");
    if (scanController.current) {
      scanController.current.abort();
    }
    const controller = new AbortController();
    scanController.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), 20_000);

    try {
      const response = await apiRequest("/scans/website", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: submittedUrl }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = data && (
          (typeof data.detail === "object" && data.detail !== null
            ? data.detail
            : data.message)
          || data.detail
          || data.error
        );
        const message = typeof detail === "object" && detail !== null && typeof detail.message === "string"
          ? detail.message
          : Array.isArray(detail)
          ? detail.map((item) => item.msg).filter(Boolean).join(" ")
          : detail;
        throw new Error(
          typeof message === "string" && message
            ? message
            : "Website analysis could not be completed.",
        );
      }

      const analysis = data && data.result;
      if (
        !analysis ||
        !Number.isInteger(analysis.security_analysis?.risk_score) ||
        analysis.security_analysis.risk_score < 0 ||
        analysis.security_analysis.risk_score > 100 ||
        !["Low", "Medium", "High"].includes(
          analysis.security_analysis.risk_level,
        ) ||
        !analysis.ssl ||
        !analysis.security_headers ||
        !analysis.server ||
        !Array.isArray(analysis.security_analysis.findings) ||
        !Array.isArray(analysis.redirects)
      ) {
        throw new Error("The website analysis service returned an invalid response.");
      }
      setResult(analysis);
    } catch (requestError) {
      setError(
        requestError instanceof DOMException && requestError.name === "AbortError"
          ? "The website analysis timed out. The destination did not respond within the scan deadline."
          : requestError instanceof Error
            ? requestError.message
            : "Unable to connect to the website analysis service.",
      );
    } finally {
      window.clearTimeout(timeoutId);
      scanController.current = null;
      scanInProgress.current = false;
      setScanning(false);
    }
  };

  const resetScan = () => {
    setResult(null);
    setError("");
  };

  const riskScore = result?.security_analysis?.risk_score ?? 0;
  const riskLevel = result?.security_analysis?.risk_level ?? "";
  const riskClass = riskLevel.toLowerCase();

  return (
    <main className="website-checker-page">
      <button className="website-back-btn" onClick={onBack} type="button">
        <ArrowLeft size={18} />
        Back to Dashboard
      </button>

      <header className="website-title">
        <div className="website-title-icon"><Globe size={27} /></div>
        <div>
          <h1>Website Security Checker</h1>
          <p>Check HTTPS, TLS certificates, response headers, server details, and redirects.</p>
        </div>
      </header>

      {!result && (
        <section className="website-search-card" aria-label="Website scan">
          <label htmlFor="website-url">Website URL</label>
          <div className="website-input-wrapper">
            <Globe size={19} aria-hidden="true" />
            <input
              id="website-url"
              type="text"
              maxLength={2048}
              value={url}
              placeholder="https://example.com"
              aria-invalid={Boolean(error)}
              onChange={(event) => setUrl(event.target.value)}
              onKeyDown={(event) => {
                if (event.key === "Enter" && !scanning) handleScan();
              }}
            />
            <button
              className="website-scan-btn"
              type="button"
              disabled={scanning}
              aria-busy={scanning}
              onClick={handleScan}
            >
              <Search size={17} />
              {scanning ? "Checking..." : "Check Website"}
            </button>
          </div>
          <p className="website-input-help">
            Requests are limited to public hosts on standard HTTP/HTTPS ports. Response bodies are not read.
          </p>
        </section>
      )}

      {error && <p className="website-error" role="alert">{error}</p>}

      {scanning && (
        <div className="website-loading" role="status" aria-live="polite">
          <span className="website-spinner" />
          <strong>Checking website security...</strong>
          <span>Verifying the destination and inspecting response headers.</span>
        </div>
      )}

      {result && (
        <section className="website-results" aria-live="polite">
          <div className="website-result-header">
            <div className="website-result-title">
              <Globe size={21} />
              <div>
                <h2>Website Security Analysis</h2>
                <p>{result.final_url}</p>
              </div>
            </div>
            <span className={`website-risk-badge ${riskClass}`}>{riskLevel} Risk</span>
          </div>

          <div className="website-overview-grid">
            <article className="website-panel website-score-panel">
              <div
                className={`website-score-circle ${riskClass}`}
                style={{
                  background: `conic-gradient(
                    ${riskScore >= 60 ? "#ff5967" : riskScore >= 30 ? "#ffb72b" : "#1ddd91"}
                    ${riskScore * 3.6}deg,
                    #1a293a ${riskScore * 3.6}deg 360deg
                  )`,
                }}
                aria-label={`Risk score ${riskScore} out of 100`}
              >
                <strong>{riskScore}</strong>
                <span>/100</span>
              </div>
              <h3>Risk Score</h3>
              <p>Heuristic assessment</p>
            </article>

            <article className="website-panel">
              <div className="website-section-title">
                <ShieldCheck size={19} />
                <h3>Response Summary</h3>
              </div>
              <dl className="website-summary-grid">
                <div><dt>Status</dt><dd>{result.status || "Unavailable"}</dd></div>
                <div><dt>HTTP status</dt><dd>{result.status_code ?? "Unavailable"}</dd></div>
                <div><dt>Hostname</dt><dd>{result.hostname || "Unavailable"}</dd></div>
                <div><dt>Resolved IP</dt><dd>{result.ip_address || "Unavailable"}</dd></div>
                <div><dt>Response time</dt><dd>{`${result.response_time ?? 0} sec`}</dd></div>
              </dl>
            </article>
          </div>

          <article className="website-panel">
            <div className="website-section-title">
              <Lock size={19} />
              <h3>HTTPS and TLS Certificate</h3>
            </div>
            <dl className="website-summary-grid">
              <div>
                <dt>HTTPS availability</dt>
                <dd>{result.https_available ? "Available" : "Unavailable"}</dd>
              </div>
              <div>
                <dt>Certificate validation</dt>
                <dd>{result.ssl.valid ? "Valid" : result.ssl.enabled ? "Invalid" : "Unavailable"}</dd>
              </div>
              <div><dt>Hostname checked</dt><dd>{result.ssl.hostname || result.hostname}</dd></div>
              <div><dt>Issuer</dt><dd>{result.ssl.issuer || "Unavailable"}</dd></div>
              <div><dt>Expires</dt><dd>{result.ssl.expires || "Unavailable"}</dd></div>
              <div><dt>Days remaining</dt><dd>{result.ssl.days_remaining ?? "Unavailable"}</dd></div>
            </dl>
            {result.ssl.error && <p className="website-detail-note">{result.ssl.error}</p>}
          </article>

          <article className="website-panel">
            <div className="website-section-title">
              <ShieldCheck size={19} />
              <h3>HTTP Security Headers</h3>
            </div>
            <div className="website-header-list">
              {Object.entries(result.security_headers).map(([name, header]) => (
                <div
                  className={`website-header-row ${
                    header.present && header.applicable ? "present" : "missing"
                  }`}
                  key={name}
                >
                  {header.present && header.applicable ? (
                    <CheckCircle size={18} />
                  ) : (
                    <AlertTriangle size={18} />
                  )}
                  <div>
                    <strong>{name}</strong>
                    <span>{header.applicable ? header.value || header.explanation : header.explanation}</span>
                  </div>
                  <b className={header.present && header.applicable ? "present" : "missing"}>
                    {!header.applicable ? "NOT EVALUATED" : header.present ? "PRESENT" : "MISSING"}
                  </b>
                </div>
              ))}
            </div>
          </article>

          <article className="website-panel">
            <div className="website-section-title">
              <Server size={19} />
              <h3>Server Response Information</h3>
            </div>
            <dl className="website-summary-grid">
              <div><dt>Server</dt><dd>{result.server.server || "Not disclosed"}</dd></div>
              <div><dt>Powered by</dt><dd>{result.server.powered_by || "Not disclosed"}</dd></div>
              <div><dt>Content type</dt><dd>{result.server.content_type || "Unavailable"}</dd></div>
              <div><dt>Content length</dt><dd>{result.server.content_length || "Not disclosed"}</dd></div>
              <div><dt>HTTP version</dt><dd>{result.server.http_version || "Unavailable"}</dd></div>
            </dl>
            <p className="website-detail-note">
              The response body was not read; response headers are capped at {result.server.max_response_header_bytes} bytes.
            </p>
          </article>

          <article className="website-panel">
            <div className="website-section-title">
              <ExternalLink size={19} />
              <h3>Redirects</h3>
            </div>
            {result.redirects.length ? (
              <ol className="website-redirect-list">
                {result.redirects.map((redirect, index) => (
                  <li key={`${redirect.from}-${index}`}>
                    <span>{redirect.status_code}</span>
                    <div><strong>{redirect.from}</strong><span>to {redirect.to}</span></div>
                  </li>
                ))}
              </ol>
            ) : (
              <p className="website-detail-note">No redirects were followed.</p>
            )}
            {result.redirect_blocked && (
              <p className="website-blocked-redirect" role="status">
                Redirect to {result.redirect_blocked.url} was blocked: {result.redirect_blocked.reason}
              </p>
            )}
            <p className="website-detail-note">
              HTTP to HTTPS redirect: {result.https_redirect.enabled ? "observed" : "not observed"}.
            </p>
          </article>

          <article className="website-panel">
            <div className="website-section-title">
              <ShieldAlert size={19} />
              <h3>Findings and Recommendations</h3>
            </div>
            {result.security_analysis.findings.length ? (
              <div className="website-findings">
                {result.security_analysis.findings.map((finding, index) => (
                  <div className={`website-finding ${finding.severity}`} key={`${finding.issue}-${index}`}>
                    <AlertTriangle size={18} />
                    <div>
                      <strong>{finding.issue}</strong>
                      <span>{finding.explanation}</span>
                      <span>Recommendation: {finding.recommendation}</span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <p className="website-safe-message">
                <CheckCircle size={18} />
                No configured checks produced a security finding.
              </p>
            )}
            <p className="website-detail-note">
              These are technical checks of the HTTP/TLS response, not a guarantee that the site is safe.
            </p>
          </article>

          <button className="website-new-scan-btn" onClick={resetScan} type="button">
            <Search size={17} />
            Scan Another Website
          </button>
        </section>
      )}
    </main>
  );
}

export default WebsiteChecker;
