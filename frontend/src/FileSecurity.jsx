import { useState } from "react";
import {
  AlertTriangle,
  ArrowLeft,
  CheckCircle,
  FileSearch,
  FileText,
  Hash,
  ShieldCheck,
  Upload,
  XCircle,
} from "lucide-react";
import { apiUpload } from "./apiClient";

function formatFileSize(bytes) {
  if (bytes === 0) return "0 B";
  const units = ["B", "KiB", "MiB", "GiB"];
  const unit = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** unit).toFixed(unit === 0 ? 0 : 2)} ${units[unit]}`;
}

async function uploadFile(file, onProgress) {
  const formData = new FormData();
  formData.append("file", file, file.name);

  const response = await apiUpload("/scans/file", formData, {
    timeout: 120000,
    onProgress,
  });
  let data = {};
  try {
    data = await response.json();
  } catch {
    throw new Error("The backend returned an invalid response.");
  }
  if (response.ok) return data;

  const message = data.error || data.detail || data.message;
  throw new Error(
    response.status === 401
      ? "Authentication failed. Sign in again before uploading."
      : typeof message === "string"
        ? message
        : "The file upload could not be completed.",
  );
}

function FileSecurity({ onBack, accessToken }) {
  const [file, setFile] = useState(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState(0);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);

  const selectFile = (selectedFile) => {
    if (!selectedFile || scanning) return;
    setFile(selectedFile);
    setResult(null);
    setError("");
    setProgress(0);
  };

  const handleFileChange = (event) => {
    selectFile(event.target.files?.[0]);
    event.target.value = "";
  };

  const handleDrop = (event) => {
    event.preventDefault();
    selectFile(event.dataTransfer.files?.[0]);
  };

  const handleScan = async () => {
    if (!file || scanning) return;
    if (!accessToken) {
      setError("Sign in before uploading a file.");
      return;
    }

    setScanning(true);
    setProgress(0);
    setError("");
    setResult(null);
    try {
      const response = await uploadFile(file, setProgress);
      if (!response.success || !response.result) {
        throw new Error("The backend did not return a file analysis result.");
      }
      setResult(response.result);
      setProgress(100);
    } catch (uploadError) {
      setError(uploadError.message || "The file could not be analyzed.");
    } finally {
      setScanning(false);
    }
  };

  const scoreColor =
    result?.status === "MALICIOUS" || result?.risk_score >= 70
      ? "#ff4d5e"
      : result?.status === "SUSPICIOUS" || result?.risk_score >= 35
        ? "#ffae18"
        : result?.status === "CLEAN"
          ? "#16c784"
          : "#1597ff";

  return (
    <div className="scanner-page file-security-page">
      <button className="back-button" onClick={onBack}>
        <ArrowLeft size={18} />
        Back to Dashboard
      </button>

      <div className="scanner-title">
        <div className="scanner-main-icon">
          <FileSearch size={30} />
        </div>
        <div>
          <h1>File Security</h1>
          <p>Upload a file for content validation, hashing, and available antivirus scanning.</p>
        </div>
      </div>

      <div className="file-upload-card">
        <label className="file-upload-label">Upload File</label>
        <div
          className="file-drop-zone"
          onDragOver={(event) => event.preventDefault()}
          onDrop={handleDrop}
        >
          <div className="upload-icon">
            <Upload size={30} />
          </div>
          <h3>{file ? file.name : "Drop your file here"}</h3>
          <p>
            {file
              ? "The selected file will be uploaded to the authenticated backend."
              : "Drag and drop a file or choose one from your computer."}
          </p>
          <label className="choose-file-button">
            <Upload size={16} />
            Choose File
            <input
              type="file"
              onChange={handleFileChange}
              disabled={scanning}
              hidden
            />
          </label>
        </div>

        <p className="file-scan-note">
          Files are limited by backend configuration, stored temporarily outside the public web
          directory, and removed after analysis.
        </p>

        {file && (
          <div className="selected-file">
            <FileText size={20} />
            <div>
              <strong>{file.name}</strong>
              <span>{formatFileSize(file.size)}</span>
            </div>
          </div>
        )}

        <button
          className="file-scan-button"
          onClick={handleScan}
          disabled={!file || scanning}
        >
          <ShieldCheck size={18} />
          {scanning ? "Uploading and analyzing..." : "Upload & Scan"}
        </button>

        {scanning && (
          <div className="file-upload-progress" aria-live="polite">
            <div
              className="file-upload-progress-track"
              role="progressbar"
              aria-label="File upload progress"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={progress}
            >
              <span style={{ width: `${progress}%` }} />
            </div>
            <span>{progress}% uploaded; waiting for the analysis result.</span>
          </div>
        )}

        {error && (
          <div className="file-upload-error" role="alert">
            <AlertTriangle size={18} />
            <span>{error}</span>
          </div>
        )}
      </div>

      {result && (
        <div className="file-result-section">
          <div className="file-result-header">
            <div>
              <h2>File Security Analysis</h2>
              <p>{result.file.file_name}</p>
            </div>
            <div className={`file-risk-badge ${result.status.toLowerCase()}`}>
              {result.status}
            </div>
          </div>

          <p className="file-result-summary">{result.summary}</p>

          <div className="file-result-grid">
            <div className="file-score-panel">
              <div
                className="file-score-circle"
                style={{
                  background: `conic-gradient(${scoreColor} ${
                    result.risk_score * 3.6
                  }deg, #1a293a ${result.risk_score * 3.6}deg 360deg)`,
                }}
              >
                <div>
                  <strong>{result.risk_score}</strong>
                  <span>/100</span>
                </div>
              </div>
              <h3>Heuristic Risk Score</h3>
              <p>Indicators only; this score is not an antivirus verdict.</p>
            </div>

            <div className="file-info-panel">
              <div className="file-panel-title">
                <FileText size={18} />
                <h3>File Information</h3>
              </div>
              <div className="file-info-list">
                <div>
                  <span>File Name</span>
                  <strong>{result.file.file_name}</strong>
                </div>
                <div>
                  <span>File Size</span>
                  <strong>{formatFileSize(result.file.size_bytes)}</strong>
                </div>
                <div>
                  <span>Detected Content</span>
                  <strong>{result.file.detected_mime_type}</strong>
                </div>
                <div>
                  <span>Declared MIME Type</span>
                  <strong>{result.file.declared_mime_type || "Not provided"}</strong>
                </div>
                <div>
                  <span>Content Validation</span>
                  <strong>
                    {result.validation.valid ? "Supported content recognized" : "Invalid"}
                  </strong>
                </div>
              </div>
              <p className="file-validation-note">{result.validation.message}</p>
            </div>
          </div>

          <div className="file-hash-panel">
            <div className="file-panel-title">
              <Hash size={18} />
              <h3>File Hash</h3>
            </div>
            <div className="hash-row">
              <span>SHA-256</span>
              <code>{result.sha256}</code>
            </div>
          </div>

          <div className="file-analysis-panel">
            <div className="file-panel-title">
              <AlertTriangle size={18} />
              <h3>Findings</h3>
            </div>
            {result.findings.length > 0 ? (
              <div className="indicator-list">
                {result.findings.map((finding) => (
                  <div className="indicator-item warning" key={finding.code}>
                    <AlertTriangle size={17} />
                    <span>
                      <strong>{finding.title}:</strong> {finding.description}
                    </span>
                  </div>
                ))}
              </div>
            ) : (
              <div className="indicator-item info">
                <CheckCircle size={17} />
                <span>No filename or type-mismatch heuristics were triggered.</span>
              </div>
            )}
          </div>

          <div className="file-analysis-panel">
            <div className="file-panel-title">
              {result.malware_scan.status === "malicious" ? (
                <XCircle size={18} />
              ) : result.malware_scan.status === "clean" ? (
                <CheckCircle size={18} />
              ) : (
                <AlertTriangle size={18} />
              )}
              <h3>Malware Scanner</h3>
            </div>
            <div
              className={`indicator-item ${
                result.malware_scan.status === "malicious"
                  ? "error"
                  : result.malware_scan.status === "clean"
                    ? "safe"
                    : "warning"
              }`}
            >
              <span>
                <strong>
                  {result.malware_scan.engine || "No engine"} — {result.malware_scan.status}
                </strong>
                <br />
                {result.malware_scan.message}
              </span>
            </div>
          </div>

          <div className="file-recommendation">
            <div className="recommendation-icon">
              <AlertTriangle size={25} />
            </div>
            <div>
              <h3>Security Recommendations</h3>
              <ul>
                {result.recommendations.map((recommendation) => (
                  <li key={recommendation}>{recommendation}</li>
                ))}
              </ul>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default FileSecurity;
