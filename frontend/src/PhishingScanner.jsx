import { useState } from "react";
import { apiRequest } from "./apiClient";
import {
  ArrowLeft,
  Fish,
  AlertTriangle,
  Search,
} from "lucide-react";
import { validatePhishingUrlInput } from "./phishingInput";


function PhishingScanner({ onBack }) {
  const [url, setUrl] = useState("");
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");

  const handleScan = async () => {
    const submittedUrl = url.trim();
    const validationError = validatePhishingUrlInput(submittedUrl);
    if (validationError) {
      setError(validationError);
      setResult(null);
      return;
    }

    setScanning(true);
    setResult(null);
    setError("");

    try {
      const response = await apiRequest("/scans/phishing", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: submittedUrl }),
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = data && (data.detail || data.error || data.message);
        const message = Array.isArray(detail)
          ? detail.map((item) => item.msg).filter(Boolean).join(" ")
          : detail;
        throw new Error(
          typeof message === "string" && message
            ? message
            : "The phishing analysis request could not be completed.",
        );
      }
      const analysis = data && data.result;
      if (
        !analysis ||
        !Number.isInteger(analysis.risk_score) ||
        analysis.risk_score < 0 ||
        analysis.risk_score > 100 ||
        !["Safe", "Suspicious", "High Risk"].includes(analysis.risk_level) ||
        typeof analysis.message !== "string" ||
        !Array.isArray(analysis.indicators) ||
        analysis.indicators.some(
          (indicator) =>
            !indicator ||
            typeof indicator.type !== "string" ||
            typeof indicator.reason !== "string",
        )
      ) {
        throw new Error("The phishing service returned an invalid response.");
      }
      setResult(analysis);
    } catch (requestError) {
      setError(
        requestError instanceof Error
          ? requestError.message
          : "Unable to connect to the phishing analysis service.",
      );
    } finally {
      setScanning(false);
    }
  };

  const riskClass = result
    ? result.risk_level === "High Risk"
      ? "high"
      : result.risk_level === "Suspicious"
        ? "medium"
        : "low"
    : "";

  return (
    <div className="scanner-page">

      <button className="back-button" onClick={onBack}>
        <ArrowLeft size={18} />
        Back to Dashboard
      </button>

      <div className="scanner-title">
        <div className="scanner-main-icon">
          <Fish size={30} />
        </div>

        <div>
          <h1>Phishing URL Detector</h1>
          <p>
            Analyze a URL and identify possible phishing indicators.
          </p>
        </div>
      </div>

      <div className="scanner-card">

        <label htmlFor="phishing-url">Enter Website URL</label>

        <div className="url-input">
          <input
            id="phishing-url"
            type="text"
            value={url}
            maxLength={2048}
            onChange={(e) => setUrl(e.target.value)}
            placeholder="https://example.com"
            aria-describedby="phishing-url-help"
            aria-invalid={Boolean(error)}
            onKeyDown={(e) => {
              if (e.key === "Enter") {
                handleScan();
              }
            }}
          />

          <button
            type="button"
            className="scan-button"
            onClick={handleScan}
            disabled={scanning}
            aria-busy={scanning}
          >
            <Search size={18} />

            {scanning ? "Scanning..." : "Scan URL"}
          </button>
        </div>

        <p id="phishing-url-help" className="input-help">
          URL-pattern heuristics only. The submitted URL is not visited.
        </p>

        {error && <p className="auth-error" role="alert">{error}</p>}
      </div>


      {result && (
        <div className="result-section">

          <div className="result-header">
            <div>
              <h2>Security Analysis Result</h2>
              <p>{result.url}</p>
            </div>

            <div className={`risk-result ${riskClass}`} aria-label={`Assessment: ${result.risk_level}`}>
              {result.risk_level}
            </div>
          </div>


          <div className="result-grid">

            <div
              className="score-circle"
              style={{
                background: `conic-gradient(
                  #18c978 ${result.risk_score * 3.6}deg,
                  #1a293a ${result.risk_score * 3.6}deg 360deg
                )`,
              }}
              aria-label={`Heuristic risk score ${result.risk_score} out of 100`}
            >
              <strong>{result.risk_score}</strong>
              <span>/100</span>
            </div>


            <div className="checks">
              {result.indicators.length > 0 ? (
                result.indicators.map((indicator) => (
                  <div className="check-item" key={indicator.type}>
                    <AlertTriangle size={20} />
                    <div>
                      <strong>{indicator.type.replace(/_/g, " ")}</strong>
                      <span>{indicator.reason}</span>
                    </div>
                    <b className="warning">DETECTED</b>
                  </div>
                ))
              ) : (
                <div className="check-item">
                  <AlertTriangle size={20} />
                  <div>
                    <strong>No configured indicators detected</strong>
                    <span>No configured URL-pattern indicators were detected.</span>
                  </div>
                  <b className="pass">CLEAR</b>
                </div>
              )}

            </div>

          </div>


          <div className="ai-recommendation">

            <div className="ai-small-icon">
              🤖
            </div>

            <div>
              <h3>Heuristic assessment</h3>
              <p>{result.message}</p>
            </div>

          </div>

        </div>
      )}

    </div>
  );
}

export default PhishingScanner;