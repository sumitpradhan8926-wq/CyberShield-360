import React, { useEffect, useRef, useState } from "react";
import { API_BASE } from "./apiConfig";
import { apiRequest } from "./apiClient";
import {
  normalizeEmailHeaderResult,
  normalizedAuthenticationStatus,
} from "./emailHeaderResult";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle,
  Globe,
  KeyRound,
  Mail,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  User,
  XCircle,
} from "lucide-react";

const MAX_HEADER_LENGTH = 20_000;
const REQUEST_TIMEOUT_MS = 20_000;

function getErrorMessage(data, status) {
  const detail = data?.error || data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) {
    const missingRawHeader = detail.some((item) =>
      Array.isArray(item?.loc) && item.loc.at(-1) === "raw_header"
    );
    return missingRawHeader
      ? "The request is missing the required raw_header field."
      : "The header request is invalid. Check the raw_header field format and length.";
  }
  if (Array.isArray(data?.details)) {
    const fields = data.details
      .map((item) => item.field || item.location)
      .filter(Boolean);
    if (fields.includes("raw_header")) {
      return "The raw_header field is missing or must be a text string.";
    }
  }
  if (status === 401) return "Your session expired. Sign in again before analyzing headers.";
  if (status === 429) return "Too many analyses. Wait a minute and try again.";
  return "Email header analysis could not be completed.";
}

function formatValue(value) {
  if (value === null || value === undefined || value === "") return "Not provided";
  if (Array.isArray(value)) return value.length ? value.join(", ") : "Not provided";
  if (typeof value === "object") return JSON.stringify(value);
  return String(value);
}

function riskClassFor(level) {
  const normalized = String(level || "").toLowerCase();
  return ["low", "medium", "high"].includes(normalized) ? normalized : "unknown";
}

function AuthenticationItem({ name, result }) {
  const normalizedStatus = normalizedAuthenticationStatus(result);
  const className =
    normalizedStatus === "PASS"
      ? "safe"
      : normalizedStatus === "FAIL" || normalizedStatus === "INVALID"
        ? "danger"
        : "unknown";
  const Icon =
    normalizedStatus === "PASS"
      ? CheckCircle
      : normalizedStatus === "FAIL" || normalizedStatus === "INVALID"
        ? XCircle
        : AlertTriangle;

  return (
    <div className={`email-auth-item ${className}`}>
      <div className="email-auth-icon">
        <Icon size={20} />
      </div>
      <div>
        <strong>{name}: {normalizedStatus}</strong>
        <span>{result?.explanation || "No authentication evidence was provided."}</span>
      </div>
    </div>
  );
}

function InfoRows({ values }) {
  return (
    <div className="email-info-list">
      {Object.entries(values).map(([label, value]) => (
        <div className="email-info-row" key={label}>
          <span>{label}</span>
          <strong>{formatValue(value)}</strong>
        </div>
      ))}
    </div>
  );
}

function EmailAnalyzer({ onBack, accessToken }) {
  const [rawHeader, setRawHeader] = useState("");
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const requestRef = useRef(null);
  const timeoutRef = useRef(null);
  const abortReasonRef = useRef("");

  useEffect(() => () => {
    const activeRequest = requestRef.current;
    requestRef.current = null;
    if (timeoutRef.current) window.clearTimeout(timeoutRef.current);
    activeRequest?.abort();
  }, []);

  const cancelAnalysis = () => {
    abortReasonRef.current = "cancelled";
    requestRef.current?.abort();
  };

  const analyzeEmail = async () => {
    if (loading) return;
    if (!accessToken) {
      setError("Sign in before analyzing email headers.");
      return;
    }

    const headerLength = Array.from(rawHeader).length;
    if (!rawHeader.trim()) {
      setError("Paste an email header before analyzing.");
      return;
    }
    if (headerLength > MAX_HEADER_LENGTH) {
      setError(`Email headers must be ${MAX_HEADER_LENGTH.toLocaleString()} characters or fewer.`);
      return;
    }

    const controller = new AbortController();
    requestRef.current = controller;
    abortReasonRef.current = "";
    setError("");
    setResult(null);
    setLoading(true);
    timeoutRef.current = window.setTimeout(() => {
      abortReasonRef.current = "timeout";
      controller.abort();
    }, REQUEST_TIMEOUT_MS);

    try {
      const response = await apiRequest("/scans/email/header", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ raw_header: rawHeader }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(getErrorMessage(data, response.status));
      }
      const normalizedResult = normalizeEmailHeaderResult(data?.result);
      if (!data?.success || !normalizedResult) {
        throw new Error("The backend returned an incomplete email header analysis.");
      }
      if (requestRef.current === controller) {
        setResult(normalizedResult);
      }
    } catch (requestError) {
      if (requestRef.current === controller) {
        setError(
          requestError.name === "AbortError"
            ? abortReasonRef.current === "timeout"
              ? "Email header analysis timed out. Please try again."
              : "Email header analysis was cancelled."
            : requestError instanceof TypeError
              ? `Could not reach ${API_BASE}/scans/email/header. Start the backend on 127.0.0.1:8001 and the frontend on 127.0.0.1:5173.`
              : requestError.message || "Email header analysis could not be completed."
        );
      }
    } finally {
      if (timeoutRef.current) window.clearTimeout(timeoutRef.current);
      if (requestRef.current === controller) {
        requestRef.current = null;
        timeoutRef.current = null;
        setLoading(false);
      }
    }
  };

  const resetAnalyzer = () => {
    setRawHeader("");
    setResult(null);
    setError("");
  };

  const riskClass = riskClassFor(result?.risk_level);
  const sender = result?.sender_analysis || {};
  const primarySender =
    sender.sender && typeof sender.sender === "object" ? sender.sender : {};
  const replyTo = Array.isArray(sender.reply_to) ? sender.reply_to : [];
  const returnPath = Array.isArray(sender.return_path) ? sender.return_path : [];
  const authentication = result?.authentication || {};
  const headerAnalysis = result?.header_analysis || {};
  const ipAnalysis = result?.ip_analysis || {};
  const receivedHops = Array.isArray(ipAnalysis.received_hops) ? ipAnalysis.received_hops : [];
  const observedIps = Array.isArray(ipAnalysis.observed_ips) ? ipAnalysis.observed_ips : [];
  const findings = Array.isArray(result?.findings) ? result.findings : [];

  return (
    <div className="email-analyzer-page">
      <div className="email-header">
        <button className="email-back-btn" onClick={onBack} aria-label="Back to dashboard">
          <ArrowLeft size={18} />
        </button>
        <div className="email-header-text">
          <h1>Email Header Analyzer</h1>
          <p>Inspect header evidence and possible sender/authentication inconsistencies.</p>
        </div>
      </div>

      {!result && (
        <div className="email-input-card">
          <div className="email-input-title">
            <Mail size={20} />
            <div>
              <h2>Analyze Email Header</h2>
              <p>Paste header fields only. Message body content is not accepted.</p>
            </div>
          </div>
          <textarea
            className="email-header-input"
            value={rawHeader}
            disabled={loading}
            onChange={(event) => {
              setRawHeader(event.target.value);
              setError("");
            }}
            placeholder={"From: sender@example.com\nTo: recipient@example.net\nSubject: Example\nReceived: from relay.example.net (8.8.8.8) by mx.example.net\nAuthentication-Results: mx.example.net; spf=pass; dkim=pass; dmarc=pass"}
            aria-label="Raw email header"
          />
          <div className="email-info-row">
            <span>Header length</span>
            <strong>{Array.from(rawHeader).length.toLocaleString()} / {MAX_HEADER_LENGTH.toLocaleString()}</strong>
          </div>
          {error && (
            <div className="email-error" role="alert">
              <AlertTriangle size={17} />
              <span>{error}</span>
            </div>
          )}
          <div className="email-input-actions">
            <button
              className="email-analyze-btn"
              onClick={analyzeEmail}
              disabled={loading || !rawHeader.trim()}
            >
              {loading ? (
                <>
                  <RefreshCw size={17} className="email-spin" />
                  Analyzing...
                </>
              ) : (
                <>
                  <Search size={17} />
                  Analyze Email
                </>
              )}
            </button>
            {loading ? (
              <button className="email-clear-btn" onClick={cancelAnalysis}>
                Cancel
              </button>
            ) : (
              <button className="email-clear-btn" onClick={() => setRawHeader("")}>
                Clear
              </button>
            )}
          </div>
          {loading && (
            <div className="email-loading" role="status">
              <div className="email-loading-spinner" />
              <h3>Analyzing Email Header</h3>
              <p>Header analysis is local to the backend; no email is sent and no mail server is contacted.</p>
            </div>
          )}
        </div>
      )}

      {result && (
        <div className="email-results">
          <div className="email-result-header">
            <div>
              <h2>Email Header Analysis</h2>
              <p>Completed. Results are limited to the evidence in the submitted headers.</p>
            </div>
            <div className={`email-risk-badge ${riskClass}`}>{result.risk_level}</div>
          </div>

          <div className="email-overview">
            <div className="email-score-card">
              <h3>Heuristic Risk Score</h3>
              <div
                className={`email-score-circle ${riskClass}`}
                style={{ "--score-angle": `${Math.min(Math.max(Number(result.risk_score) || 0, 0), 100) * 3.6}deg` }}
              >
                <div className="email-score-inner">
                  <strong>{result.risk_score}</strong>
                  <span>/100</span>
                </div>
              </div>
              <div className={`email-score-status ${riskClass}`}>{result.risk_level}</div>
            </div>
            <div className="email-summary-card">
              <div className="email-card-heading">
                <User size={19} />
                <h3>Sender Analysis</h3>
              </div>
              <InfoRows
                values={{
                  Sender: primarySender.email,
                  "Display name": primarySender.name,
                  Domain: primarySender.domain,
                  "Reply-To": replyTo.map((item) => item?.email).filter(Boolean),
                  "Return-Path": returnPath.map((item) => item?.email).filter(Boolean),
                }}
              />
            </div>
          </div>

          <div className="email-result-card">
            <div className="email-card-heading">
              <ShieldCheck size={20} />
              <h3>SPF, DKIM &amp; DMARC</h3>
            </div>
            <p className="email-no-data">
              Reported authentication results are not independently verified. DKIM cryptographic
              verification requires message-body and signature evidence.
              {String(authentication.independent_verification || "").toUpperCase() === "NOT VERIFIED"
                ? " Independent verification: NOT VERIFIED."
                : ""}
            </p>
            <div className="email-auth-grid">
              <AuthenticationItem name="SPF" result={authentication.spf} />
              <AuthenticationItem name="DKIM" result={authentication.dkim} />
              <AuthenticationItem name="DMARC" result={authentication.dmarc} />
            </div>
          </div>

          <div className="email-result-card">
            <div className="email-card-heading">
              <Mail size={20} />
              <h3>Header Fields</h3>
            </div>
            <InfoRows
              values={{
                From: headerAnalysis.from,
                To: headerAnalysis.to,
                Subject: headerAnalysis.subject,
                "Reply-To": headerAnalysis.reply_to,
                "Return-Path": headerAnalysis.return_path,
                "Message-ID": headerAnalysis.message_id,
              }}
            />
          </div>

          <div className="email-result-card">
            <div className="email-card-heading">
              <Globe size={20} />
              <h3>Observed IP Addresses</h3>
            </div>
            <p className="email-no-data">{ipAnalysis.trust_boundary}</p>
            {observedIps.length ? (
              <InfoRows
                values={{
                  ...Object.fromEntries(
                    observedIps.map((item, index) => [
                      `Observed IP ${index + 1} (${item.classification}, IPv${item.version})`,
                      item.address,
                    ])
                  ),
                  "Candidate sender IPs (unverified)": (ipAnalysis.sender_ip_candidates || []).map(
                    (item) => item.address
                  ),
                }}
              />
            ) : (
              <div className="email-no-data">No valid IP addresses were found in Received fields.</div>
            )}
            <div className="email-card-heading">
              <Server size={19} />
              <h3>Received Chain</h3>
            </div>
            {receivedHops.length ? (
              <div className="email-findings">
                {receivedHops.map((hop) => (
                  <div className="email-finding" key={hop.hop_index}>
                    <div className="email-finding-icon"><Server size={17} /></div>
                    <div className="email-finding-content">
                      <strong>Hop {hop.hop_index}</strong>
                      <span>{hop.header}</span>
                      <span>
                        Observed IPs: {formatValue((hop.observed_ips || []).map((item) => `${item.address} (${item.classification})`))}
                      </span>
                    </div>
                  </div>
                ))}
              </div>
            ) : (
              <div className="email-no-data">No Received fields were provided.</div>
            )}
          </div>

          <div className="email-result-card">
            <div className="email-card-heading">
              <ShieldAlert size={20} />
              <h3>Findings</h3>
            </div>
            <div className="email-findings">
              {findings.length ? (
                findings.map((finding, index) => (
                  <div className="email-finding" key={finding?.code || `finding-${index}`}>
                    <div className="email-finding-icon"><AlertTriangle size={17} /></div>
                    <div className="email-finding-content">
                      <strong>{finding?.title || "Security finding"}</strong>
                      <span>{finding?.explanation || "No additional explanation was provided."}</span>
                    </div>
                  </div>
                ))
              ) : (
                <div className="email-no-data">No security findings were reported.</div>
              )}
            </div>
          </div>

          <div className="email-result-card">
            <div className="email-card-heading">
              <KeyRound size={20} />
              <h3>Recommendations</h3>
            </div>
            <div className="email-findings">
              {Array.isArray(result.recommendations) && result.recommendations.length ? (
                result.recommendations.map((recommendation, index) => (
                  <div className="email-finding" key={index}>
                    <div className="email-finding-icon"><CheckCircle size={17} /></div>
                    <div className="email-finding-content">
                      <span>{recommendation || "No recommendation was provided."}</span>
                    </div>
                  </div>
                ))
              ) : (
                <div className="email-no-data">No recommendations were provided.</div>
              )}
            </div>
            <p className="email-no-data">
              {result.summary || "This is a header-only heuristic assessment, not proof of authenticity or safety."}
            </p>
          </div>

          {error && (
            <div className="email-error" role="alert">
              <AlertTriangle size={17} />
              <span>{error}</span>
            </div>
          )}
          <div className="email-new-scan">
            <button className="email-new-scan-btn" onClick={resetAnalyzer}>
              <RefreshCw size={16} />
              Analyze Another Email
            </button>
          </div>
        </div>
      )}
    </div>
  );
}

export default EmailAnalyzer;
