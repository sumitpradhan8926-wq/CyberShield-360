import { useEffect, useRef, useState } from "react";
import { apiUrl } from "./apiConfig";
import { apiRequest } from "./apiClient";
import {
  getPortScanApiError,
  parsePortList,
  validatePortScanTarget,
} from "./portScanValidation";
import {
  AlertTriangle,
  ArrowLeft,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  X,
} from "lucide-react";

const DEFAULT_PORTS = [22, 80, 443, 3306, 8080, 8443];
const MAX_PORTS = 100;
const MAX_PORT_INPUT_LENGTH = 1024;
const REQUEST_TIMEOUT_MS = 15_000;

function getPortScannerUrl() {
  const endpoint = new URL(apiUrl("/scans/port"), window.location.origin);
  const localDevelopmentHttp =
    import.meta.env.DEV &&
    endpoint.protocol === "http:" &&
    ["localhost", "127.0.0.1", "[::1]"].includes(endpoint.hostname);

  if (endpoint.protocol !== "https:" && !localDevelopmentHttp) {
    throw new Error("Port scanning requires HTTPS outside local development.");
  }
  return endpoint.toString();
}

function isScanResponse(data) {
  return (
    data?.success === true &&
    typeof data.target === "string" &&
    ["requested_ports", "open_ports", "closed_ports", "blocked_ports", "unknown_ports", "results"]
      .every((key) => Array.isArray(data[key]))
  );
}

function PortScanner({ onBack, accessToken }) {
  const [target, setTarget] = useState("");
  const [ports, setPorts] = useState(DEFAULT_PORTS.join(", "));
  const [scanning, setScanning] = useState(false);
  const [result, setResult] = useState(null);
  const [error, setError] = useState("");
  const controllerRef = useRef(null);
  const timeoutRef = useRef(null);
  const abortReasonRef = useRef("");

  useEffect(
    () => () => {
      if (timeoutRef.current) window.clearTimeout(timeoutRef.current);
      controllerRef.current?.abort();
    },
    []
  );

  const cancelScan = () => {
    abortReasonRef.current = "cancelled";
    controllerRef.current?.abort();
  };

  const clearScan = () => {
    if (timeoutRef.current) window.clearTimeout(timeoutRef.current);
    timeoutRef.current = null;
    abortReasonRef.current = "cancelled";
    controllerRef.current?.abort();
    controllerRef.current = null;
    setTarget("");
    setPorts(DEFAULT_PORTS.join(", "));
    setResult(null);
    setError("");
    setScanning(false);
  };

  const handleBack = () => {
    clearScan();
    onBack();
  };

  const handleScan = async () => {
    if (scanning) return;
    if (!accessToken) {
      setError("Sign in before starting a port scan.");
      return;
    }

    const validatedTarget = validatePortScanTarget(target, {
      allowLoopback: import.meta.env.DEV,
    });
    if (validatedTarget.error) {
      setError(validatedTarget.error);
      setResult(null);
      return;
    }

    let portList;
    try {
      portList = parsePortList(ports);
    } catch (parseError) {
      setError(parseError.message);
      setResult(null);
      return;
    }

    const controller = new AbortController();
    controllerRef.current = controller;
    abortReasonRef.current = "";
    setScanning(true);
    setError("");
    setResult(null);
    timeoutRef.current = window.setTimeout(() => {
      abortReasonRef.current = "timeout";
      controller.abort();
    }, REQUEST_TIMEOUT_MS);

    try {
      const localLoopback =
        import.meta.env.DEV &&
        ["127.0.0.1", "::1"].includes(validatedTarget.target);
      const response = await apiRequest(getPortScannerUrl(), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify({
          target: validatedTarget.target,
          ports: portList,
          timeout: localLoopback ? 2.5 : 1.0,
        }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(getPortScanApiError(data, response.status));
      }
      if (!isScanResponse(data)) {
        throw new Error("The backend returned an incomplete port scan result.");
      }
      if (controllerRef.current === controller) setResult(data);
    } catch (scanError) {
      if (controllerRef.current === controller) {
        setError(
          scanError.name === "AbortError"
            ? abortReasonRef.current === "timeout"
              ? "The request timed out. Reduce the port count and try again."
              : "The scan was cancelled."
            : scanError instanceof TypeError
              ? "Could not connect to the configured Port Scanner API."
              : scanError.message || "Unable to complete the port scan."
        );
      }
    } finally {
      if (timeoutRef.current) window.clearTimeout(timeoutRef.current);
      if (controllerRef.current === controller) {
        controllerRef.current = null;
        timeoutRef.current = null;
        setScanning(false);
      }
    }
  };

  return (
    <div className="scanner-page port-scanner-page">
      <button className="back-button" onClick={handleBack} type="button">
        <ArrowLeft size={18} />
        Back to Dashboard
      </button>

      <div className="scanner-title">
        <div className="scanner-main-icon">
          <Server size={30} />
        </div>
        <div>
          <h1>Port Scanner</h1>
          <p>Check ports on public targets explicitly authorized by the backend.</p>
        </div>
      </div>

      <div className="scanner-card port-scanner-card">
        <label htmlFor="port-scan-target">Authorized target host</label>
        <div className="port-input-row">
          <input
            id="port-scan-target"
            type="text"
            value={target}
            onChange={(event) => {
              setTarget(event.target.value);
              setError("");
              setResult(null);
            }}
            placeholder="authorized.example.com"
            className="port-target-input"
            maxLength={253}
            autoComplete="off"
            spellCheck={false}
            disabled={scanning}
            onKeyDown={(event) => {
              if (event.key === "Enter") handleScan();
            }}
          />
        </div>

        <label className="port-label" htmlFor="port-scan-ports">Ports</label>
        <input
          id="port-scan-ports"
          type="text"
          value={ports}
          onChange={(event) => {
            setPorts(event.target.value);
            setError("");
            setResult(null);
          }}
          placeholder="22, 80, 443, 8080"
          className="port-target-input"
          maxLength={MAX_PORT_INPUT_LENGTH}
          disabled={scanning}
        />
        <p className="input-help">
          Enter comma-separated ports or ranges (1–65535; at most {MAX_PORTS} ports).
          The backend scans only public targets listed in its ALLOWED_SCAN_HOSTS configuration.
        </p>

        <div className="port-actions">
          <button className="scan-button" onClick={handleScan} disabled={scanning} type="button">
            {scanning ? <RefreshCw size={17} className="email-spin" /> : <Search size={18} />}
            {scanning ? "Scanning..." : "Scan Ports"}
          </button>
          {scanning ? (
            <button className="password-secondary-button" onClick={cancelScan} type="button">
              <X size={16} />
              Cancel
            </button>
          ) : (
            <button className="password-secondary-button" onClick={clearScan} type="button">
              Clear
            </button>
          )}
        </div>
      </div>

      {scanning && (
        <div className="email-loading" role="status">
          <div className="email-loading-spinner" />
          <h3>Scanning authorized target</h3>
          <p>The backend enforces the target allowlist, network restrictions, and scan deadline.</p>
        </div>
      )}

      {error && (
        <div className="website-error" role="alert">
          <AlertTriangle size={20} />
          <div>
            <strong>Port scan could not be completed</strong>
            <p>{error}</p>
          </div>
        </div>
      )}

      {result && (
        <div className="result-section port-result-section">
          <div className="result-header">
            <div>
              <h2>Port Scan Result</h2>
              <p>{result.target}</p>
            </div>
            <strong>{result.requested_ports.length} ports checked</strong>
          </div>

          <div className="port-result-grid">
            <div className="port-summary-card">
              <div className="port-stat-row">
                <span>Open</span>
                <strong>{result.open_ports.length}</strong>
              </div>
              <div className="port-stat-row">
                <span>Closed</span>
                <strong>{result.closed_ports.length}</strong>
              </div>
              <div className="port-stat-row">
                <span>Blocked</span>
                <strong>{result.blocked_ports.length}</strong>
              </div>
              <div className="port-stat-row">
                <span>Unknown</span>
                <strong>{result.unknown_ports.length}</strong>
              </div>
            </div>

            <div className="port-results-list">
              {result.results.map((entry) => {
                const state = entry.status;
                const className =
                  state === "open"
                    ? "pass"
                    : state === "closed"
                      ? "warning"
                      : state === "blocked"
                        ? "danger"
                        : "unknown";

                return (
                  <div className="check-item port-item" key={entry.port}>
                    {state === "open" ? (
                      <ShieldCheck size={18} />
                    ) : state === "closed" ? (
                      <ShieldAlert size={18} />
                    ) : (
                      <AlertTriangle size={18} />
                    )}
                    <div>
                      <strong>Port {entry.port}</strong>
                      <span>{state.toUpperCase()}</span>
                    </div>
                    <b className={className}>{state.toUpperCase()}</b>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default PortScanner;
