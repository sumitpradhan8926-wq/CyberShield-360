import { useEffect, useRef, useState } from "react";
import { apiUrl } from "./apiConfig";
import { apiRequest } from "./apiClient";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle,
  Eye,
  EyeOff,
  KeyRound,
  LockKeyhole,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";

const PASSWORD_MAX_LENGTH = 1024;
const REQUEST_TIMEOUT_MS = 15_000;
const PASSWORD_CHARSETS = [
  "abcdefghijkmnopqrstuvwxyz",
  "ABCDEFGHJKLMNPQRSTUVWXYZ",
  "23456789",
  "!@#$%^&*()-_=+[]{}:,.?",
];

function secureRandomIndex(maximum) {
  if (!globalThis.crypto?.getRandomValues) {
    throw new Error("Secure random generation is unavailable in this browser.");
  }

  const range = 0x1_0000_0000;
  const limit = range - (range % maximum);
  const buffer = new Uint32Array(1);
  let value;
  do {
    globalThis.crypto.getRandomValues(buffer);
    value = buffer[0];
  } while (value >= limit);
  return value % maximum;
}

function generateSecurePassword(length = 20) {
  const alphabet = PASSWORD_CHARSETS.join("");
  const characters = PASSWORD_CHARSETS.map(
    (charset) => charset[secureRandomIndex(charset.length)]
  );
  while (characters.length < length) {
    characters.push(alphabet[secureRandomIndex(alphabet.length)]);
  }
  for (let index = characters.length - 1; index > 0; index -= 1) {
    const swapIndex = secureRandomIndex(index + 1);
    [characters[index], characters[swapIndex]] = [characters[swapIndex], characters[index]];
  }
  return characters.join("");
}

function passwordAnalysisUrl() {
  const endpoint = new URL(apiUrl("/scans/password"), window.location.origin);
  const loopbackHosts = new Set(["localhost", "127.0.0.1", "[::1]"]);
  const localDevelopmentHttp =
    import.meta.env.DEV &&
    endpoint.protocol === "http:" &&
    loopbackHosts.has(endpoint.hostname);
  if (endpoint.protocol !== "https:" && !localDevelopmentHttp) {
    throw new Error("Password analysis requires HTTPS outside local development.");
  }
  return endpoint.toString();
}

function getErrorMessage(data, status) {
  const detail = data?.error || data?.detail;
  if (typeof detail === "string") return detail;
  if (Array.isArray(detail)) return "The password request is invalid or exceeds the length limit.";
  if (status === 401) return "Your session expired. Sign in again before analyzing a password.";
  if (status === 429) return "Too many analyses. Wait a minute and try again.";
  return "Password analysis could not be completed.";
}

function PasswordAnalyzer({ onBack, accessToken }) {
  const [password, setPassword] = useState("");
  const [showPassword, setShowPassword] = useState(false);
  const [result, setResult] = useState(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState("");
  const [notice, setNotice] = useState("");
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

  const clearAnalyzer = () => {
    if (requestRef.current) {
      abortReasonRef.current = "cancelled";
      requestRef.current.abort();
      requestRef.current = null;
    }
    if (timeoutRef.current) window.clearTimeout(timeoutRef.current);
    timeoutRef.current = null;
    setPassword("");
    setShowPassword(false);
    setResult(null);
    setError("");
    setNotice("");
    setLoading(false);
  };

  const handleBack = () => {
    clearAnalyzer();
    onBack();
  };

  const handleGenerate = () => {
    try {
      const generated = generateSecurePassword();
      setPassword(generated);
      setShowPassword(false);
      setResult(null);
      setError("");
      setNotice("Generated in this browser using cryptographic randomness. Click Analyze to assess it.");
    } catch (generationError) {
      setError(generationError.message || "Secure password generation is unavailable.");
    }
  };

  const analyzePassword = async () => {
    if (loading) return;
    if (!accessToken) {
      setError("Sign in before analyzing a password.");
      return;
    }
    const passwordLength = Array.from(password).length;
    if (!password) {
      setError("Enter or generate a password before analyzing.");
      return;
    }
    if (passwordLength > PASSWORD_MAX_LENGTH) {
      setError(`Passwords must be ${PASSWORD_MAX_LENGTH.toLocaleString()} characters or fewer.`);
      return;
    }

    const controller = new AbortController();
    requestRef.current = controller;
    abortReasonRef.current = "";
    setLoading(true);
    setError("");
    setNotice("");
    setResult(null);
    timeoutRef.current = window.setTimeout(() => {
      abortReasonRef.current = "timeout";
      controller.abort();
    }, REQUEST_TIMEOUT_MS);

    try {
      const response = await apiRequest(passwordAnalysisUrl(), {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        cache: "no-store",
        body: JSON.stringify({ password }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        throw new Error(getErrorMessage(data, response.status));
      }
      if (!data?.success || !data.result || !Array.isArray(data.result.findings)) {
        throw new Error("The backend returned an incomplete password analysis.");
      }
      if (requestRef.current === controller) {
        setResult(data.result);
        try {
          const historyResponse = await apiRequest("/history/record", {
            method: "POST",
            headers: { "Content-Type": "application/json" },
            body: JSON.stringify({
              scan_type: "password",
              target: "Password strength analysis",
              risk_score: data.result.score,
              risk_level: data.result.strength,
              result: {
                score: data.result.score,
                strength: data.result.strength,
              },
            }),
          });
          const historyData = await historyResponse.json().catch(() => ({}));
          if (!historyResponse.ok || historyData.history_persisted !== true) {
            setNotice("Password analysis completed, but the result could not be saved to Scan History.");
          } else if (historyData.alert_persisted === false) {
            setNotice("Password analysis was saved to Scan History, but its Security Alert could not be generated.");
          }
        } catch {
          setNotice("Password analysis completed, but the result could not be saved to Scan History.");
        }
      }
    } catch (requestError) {
      if (requestRef.current === controller) {
        setError(
          requestError.name === "AbortError"
            ? abortReasonRef.current === "timeout"
              ? "Password analysis timed out. Please try again."
              : "Password analysis was cancelled."
            : requestError instanceof TypeError
              ? "Could not connect securely to the Password Analyzer API."
              : requestError.message || "Password analysis could not be completed."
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

  const strength = result?.strength || "";
  const strengthClass = ["weak", "medium", "strong"].includes(strength)
    ? strength
    : "unknown";
  const scoreColor =
    strengthClass === "strong" ? "#18c978" : strengthClass === "medium" ? "#ffb72b" : "#ff5967";
  const checks = result
    ? [
      { label: "Length", passed: result.password_length >= 12 },
      { label: "Lowercase", passed: result.has_lowercase },
      { label: "Uppercase", passed: result.has_uppercase },
      { label: "Number", passed: result.has_number },
      { label: "Symbol or spacing", passed: result.has_symbol },
    ]
    : [];
  const passwordLength = Array.from(password).length;

  return (
    <div className="scanner-page password-analyzer-page">
      <button className="back-button" onClick={handleBack}>
        <ArrowLeft size={18} />
        Back to Dashboard
      </button>

      <div className="scanner-title">
        <div className="scanner-main-icon">
          <LockKeyhole size={30} />
        </div>
        <div>
          <h1>Password Analyzer</h1>
          <p>Estimate password guessability using local backend heuristics.</p>
        </div>
      </div>

      <div className="scanner-card password-card">
        <label htmlFor="password-analyzer-input">Enter or generate a password</label>
        <div className="password-input-wrapper">
          <input
            id="password-analyzer-input"
            type={showPassword ? "text" : "password"}
            value={password}
            disabled={loading}
            onChange={(event) => {
              setPassword(event.target.value);
              setResult(null);
              setError("");
              setNotice("");
            }}
            placeholder="Type a password to analyze"
            className="password-input"
            autoComplete="new-password"
            autoCapitalize="none"
            autoCorrect="off"
            spellCheck={false}
          />
          <button
            className="password-toggle-button"
            onClick={() => setShowPassword((value) => !value)}
            type="button"
            aria-label={showPassword ? "Hide password" : "Show password"}
            disabled={loading}
          >
            {showPassword ? <EyeOff size={18} /> : <Eye size={18} />}
          </button>
        </div>

        <div className="password-input-meta">
          <span>{passwordLength.toLocaleString()} / {PASSWORD_MAX_LENGTH.toLocaleString()} characters</span>
          <span>Password remains in this page until you clear it or leave.</span>
        </div>

        <p className="input-help">
          When you click Analyze, the password is sent to this app’s authenticated backend.
          It is analyzed in memory and is not stored, logged, or sent to external services.
          Use HTTPS outside local development.
        </p>

        {notice && <p className="password-notice" role="status">{notice}</p>}
        {error && (
          <div className="password-error" role="alert">
            <AlertTriangle size={17} />
            <span>{error}</span>
          </div>
        )}

        <div className="password-action-row">
          <button
            className="scan-button"
            onClick={analyzePassword}
            disabled={loading}
          >
            {loading ? <RefreshCw size={17} className="email-spin" /> : <KeyRound size={17} />}
            {loading ? "Analyzing..." : "Analyze"}
          </button>
          <button
            className="password-secondary-button"
            onClick={handleGenerate}
            disabled={loading}
            type="button"
          >
            Generate secure password
          </button>
          {loading ? (
            <button className="password-secondary-button" onClick={cancelAnalysis} type="button">
              Cancel
            </button>
          ) : (
            <button className="password-secondary-button" onClick={clearAnalyzer} type="button">
              Clear
            </button>
          )}
        </div>
      </div>

      {loading && (
        <div className="email-loading" role="status">
          <div className="email-loading-spinner" />
          <h3>Analyzing password</h3>
          <p>The password is sent only to the configured CyberShield API and is not retained by the analyzer.</p>
        </div>
      )}

      {result && (
        <div className="result-section password-result-section">
          <div className="result-header">
            <div>
              <h2>Password Guessability Estimate</h2>
              <p>Heuristic estimate, not a guarantee of security.</p>
            </div>
            <div className={`risk-result ${strengthClass}`}>
              {strength ? strength.toUpperCase() : "UNKNOWN"}
            </div>
          </div>

          <div className="result-grid password-result-grid">
            <div
              className="score-circle password-score-circle"
              style={{
                background: `conic-gradient(${scoreColor} ${result.score * 3.6}deg, #1a293a ${result.score * 3.6}deg 360deg)`,
              }}
            >
              <strong>{result.score}</strong>
              <span>/100</span>
            </div>
            <div className="checks password-checks">
              {checks.map((check) => (
                <div className="check-item password-check-item" key={check.label}>
                  {check.passed ? <CheckCircle size={20} /> : <AlertTriangle size={20} />}
                  <div>
                    <strong>{check.label}</strong>
                    <span>{check.passed ? "Detected" : "Not detected"}</span>
                  </div>
                  <b className={check.passed ? "pass" : "warning"}>
                    {check.passed ? "PASS" : "INFO"}
                  </b>
                </div>
              ))}
            </div>
          </div>

          <div className="password-recommendations">
            <div className="password-recommendations-header">
              <ShieldCheck size={18} />
              <strong>Entropy estimate and assumptions</strong>
            </div>
            <p>
              Theoretical estimate: {result.entropy_estimate.theoretical_bits} bits
              {" "}using an assumed pool of {result.entropy_estimate.character_pool_size_assumption} symbols.
              {" "}{result.entropy_estimate.assumptions}
            </p>
          </div>

          <div className="password-recommendations">
            <div className="password-recommendations-header">
              <AlertTriangle size={18} />
              <strong>Findings and recommendations</strong>
            </div>
            {result.findings.map((finding) => (
              <div className="password-feedback-item" key={finding.code}>
                <strong>{finding.title}</strong>
                <span>{finding.explanation}</span>
              </div>
            ))}
            <ul>
              {result.recommendations.map((recommendation) => (
                <li key={recommendation}>{recommendation}</li>
              ))}
            </ul>
            <p>{result.summary}</p>
          </div>
        </div>
      )}
    </div>
  );
}

export default PasswordAnalyzer;
