import React, { useCallback, useEffect, useRef, useState } from "react";
import { apiRequest } from "./apiClient";
import { Html5Qrcode } from "html5-qrcode";
import {
  ArrowLeft,
  QrCode,
  Camera,
  Upload,
  Copy,
  CheckCircle,
  AlertTriangle,
  ExternalLink,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  FileWarning,
  Type,
} from "lucide-react";

const MAX_IMAGE_SIZE_BYTES = 10 * 1024 * 1024;

const stopHtml5Qrcode = async (scanner) => {
  try {
    await scanner.stop();
  } catch {
    // The scanner may not have started, or may already be stopped.
  }
  try {
    await scanner.clear();
  } catch {
    // Cleanup should continue even if the library already cleared its reader.
  }
};

const QRScanner = ({ onBack, accessToken }) => {
  const scannerRef = useRef(null);
  const fileInputRef = useRef(null);
  const analysisAbortRef = useRef(null);
  const analysisRequestRef = useRef(0);

  const [mode, setMode] = useState(null);
  const [result, setResult] = useState("");
  const [scanMethod, setScanMethod] = useState("");
  const [error, setError] = useState("");
  const [scanning, setScanning] = useState(false);
  const [analyzing, setAnalyzing] = useState(false);
  const [copied, setCopied] = useState(false);
  const [analysis, setAnalysis] = useState(null);

  const analyzeContent = useCallback(async (content) => {
    if (!accessToken) {
      setError("Sign in before analyzing QR content.");
      return;
    }

    analysisAbortRef.current?.abort();
    const requestId = analysisRequestRef.current + 1;
    analysisRequestRef.current = requestId;
    setError("");
    setAnalysis(null);
    setAnalyzing(true);
    const controller = new AbortController();
    analysisAbortRef.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), 15000);

    try {
      const response = await apiRequest("/scans/qr", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ content }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          response.status === 401
            ? "Authentication failed. Sign in again before analyzing QR content."
            : data.error || data.detail || "QR analysis could not be completed."
        );
      }
      if (!data.success || !data.result || !Array.isArray(data.result.findings)) {
        throw new Error("The backend returned an incomplete QR analysis.");
      }
      if (requestId === analysisRequestRef.current) setAnalysis(data.result);
    } catch (requestError) {
      if (requestId === analysisRequestRef.current) {
        setError(
          requestError.name === "AbortError"
            ? "QR analysis exceeded its time limit. Please retry."
            : requestError instanceof TypeError
              ? "Could not connect to the QR analysis API. Check that the backend is running."
              : requestError.message || "QR analysis could not be completed."
        );
      }
    } finally {
      window.clearTimeout(timeoutId);
      if (requestId === analysisRequestRef.current) {
        analysisAbortRef.current = null;
        setAnalyzing(false);
      }
    }
  }, [accessToken]);

  useEffect(
    () => () => {
      analysisRequestRef.current += 1;
      analysisAbortRef.current?.abort();
    },
    []
  );

  useEffect(() => {
    if (mode !== "camera") return undefined;

    let cancelled = false;
    let decoded = false;
    let scanner = null;
    const startPromise = Promise.resolve()
      .then(() => {
        if (cancelled) return null;
        scanner = new Html5Qrcode("qr-reader");
        scannerRef.current = scanner;
        return scanner.start(
          { facingMode: "environment" },
          {
            fps: 10,
            qrbox: { width: 250, height: 250 },
          },
          (decodedText) => {
            if (cancelled || decoded) return;
            decoded = true;
            if (!decodedText.trim()) {
              setError("The QR code contained empty text.");
              setMode(null);
              return;
            }
            setResult(decodedText);
            setScanMethod("Camera");
            setScanning(false);
            setMode("result");
            void analyzeContent(decodedText);
          },
          () => {}
        );
      })
      .catch(() => {
        if (!cancelled) {
          setError("Unable to access camera. Check camera permission and try again.");
          setScanning(false);
          setMode(null);
        }
      });

    return () => {
      cancelled = true;
      if (scannerRef.current === scanner) scannerRef.current = null;
      void Promise.resolve(startPromise)
        .catch(() => {})
        .then(() => (scanner ? stopHtml5Qrcode(scanner) : undefined));
    };
  }, [mode, analyzeContent]);

  /* =========================
     CAMERA
     ========================= */

  const startCamera = () => {
    setError("");
    setResult("");
    setAnalysis(null);
    setScanMethod("");
    setScanning(true);
    setMode("camera");
  };

  /* =========================
     STOP CAMERA
     ========================= */

  const stopCamera = async () => {
    const scanner = scannerRef.current;
    scannerRef.current = null;
    if (scanner) await stopHtml5Qrcode(scanner);
    setScanning(false);
  };

  /* =========================
     FILE UPLOAD
     ========================= */

  const handleFileUpload = async (event) => {
    const file = event.target.files?.[0];
    const input = event.currentTarget;

    if (!file) return;

    if (file.size > MAX_IMAGE_SIZE_BYTES) {
      setError("Image files must be 10 MiB or smaller.");
      input.value = "";
      return;
    }
    if (file.type && !file.type.startsWith("image/")) {
      setError("Select an image file containing a QR code.");
      input.value = "";
      return;
    }

    setError("");
    setResult("");
    setAnalysis(null);
    setScanMethod("");
    setMode("file");
    setScanning(true);
    let scanner;

    try {
      scanner = new Html5Qrcode("qr-file-reader");
      const decodedText = await scanner.scanFile(file, true);
      if (!decodedText.trim()) throw new Error("The QR code contained empty text.");
      setResult(decodedText);
      setScanMethod("Uploaded Image");
      setMode("result");
      void analyzeContent(decodedText);
    } catch {
      setError("No readable QR code was detected in this image. Try a clear image.");
      setMode(null);
    } finally {
      if (scanner) {
        try {
          await scanner.clear();
        } catch {
          // A failed decode may already have cleared the image reader.
        }
      }
      setScanning(false);
      input.value = "";
    }
  };

  /* =========================
     COPY
     ========================= */

  const copyResult = async () => {
    if (!result) return;

    try {
      await navigator.clipboard.writeText(result);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    } catch {
      setError("Clipboard access was denied. Select and copy the QR content manually.");
    }
  };

  /* =========================
     RESET
     ========================= */

  const resetScanner = async () => {
    analysisRequestRef.current += 1;
    analysisAbortRef.current?.abort();
    analysisAbortRef.current = null;
    await stopCamera();

    setResult("");
    setScanMethod("");
    setAnalysis(null);
    setError("");
    setMode(null);
    setScanning(false);
    setAnalyzing(false);
  };

  return (
    <div className="qr-scanner-page">

      {/* HEADER */}

      <div className="qr-header">

        <button className="qr-back-btn" onClick={onBack}>
          <ArrowLeft size={18} />
          Back
        </button>

        <div className="qr-title">

          <div className="qr-title-icon">
            <QrCode size={30} />
          </div>

          <div>
            <h1>QR Code Scanner</h1>

            <p>
              Decode with your camera or an image. Decoded text is sent to the backend for heuristic analysis; QR destinations are never fetched.
            </p>
          </div>

        </div>

      </div>

      {/* OPTIONS */}

      {!result && !mode && (
        <div className="qr-options">

          <div className="qr-option-card">

            <div className="qr-option-icon">
              <Camera size={35} />
            </div>

            <h2>Scan with Camera</h2>

            <p>
              Use your device camera to scan a QR code in real time.
            </p>

            <button
              className="qr-camera-btn"
              onClick={startCamera}
            >
              <Camera size={18} />
              Start Camera
            </button>

          </div>

          <div className="qr-option-card">

            <div className="qr-option-icon">
              <Upload size={35} />
            </div>

            <h2>Upload QR Image</h2>

            <p>
              Upload a JPG, PNG or other image containing a QR code.
            </p>

            <button
              className="qr-upload-btn"
              onClick={() =>
                fileInputRef.current?.click()
              }
            >
              <Upload size={18} />
              Choose Image
            </button>

            <input
              ref={fileInputRef}
              type="file"
              accept="image/*"
              onChange={handleFileUpload}
              hidden
            />

          </div>

        </div>
      )}

      {/* CAMERA */}

      {mode === "camera" && !result && (
        <div className="qr-camera-card">

          <div className="qr-camera-header">

            <div>
              <h2>
                <Camera size={20} />
                Camera Scanner
              </h2>

              <p>
                Point your camera at a QR code.
              </p>
            </div>

            <button
              className="qr-stop-btn"
              onClick={resetScanner}
            >
              Stop
            </button>

          </div>

          <div
            id="qr-reader"
            className="qr-reader"
          ></div>

          {scanning && (
            <div className="qr-scanning-text">
              <span className="qr-pulse"></span>
              Scanning for QR code...
            </div>
          )}

        </div>
      )}

      {/* FILE PROCESSING */}

      {mode === "file" &&
        !result &&
        scanning && (
          <div className="qr-file-processing">

            <div className="qr-loading-icon">
              <QrCode size={40} />
            </div>

            <h2>Analyzing Image...</h2>

            <p>
              Searching for a QR code in the uploaded image.
            </p>

          </div>
        )}

      {analyzing && (
        <div className="qr-file-processing" role="status" aria-live="polite">
          <div className="qr-loading-icon">
            <QrCode size={40} />
          </div>
          <h2>Analyzing decoded content...</h2>
          <p>Running heuristic checks. No decoded URL is opened or fetched.</p>
        </div>
      )}

      {/* HIDDEN FILE READER */}

      <div
        id="qr-file-reader"
        style={{ display: "none" }}
      ></div>

      {/* ERROR */}

      {error && (
        <div className="qr-error">

          <AlertTriangle size={20} />

          <div>
            <strong>
              {result && !analysis ? "Analysis Unavailable" : result ? "Scanner Notice" : "Scan Failed"}
            </strong>
            <p>{error}</p>
          </div>

        </div>
      )}

      {/* =========================
          ANALYSIS RESULT
         ========================= */}

      {result && !analysis && !analyzing && (
        <div className="qr-analysis-card">
          <div className="qr-section-title">
            <QrCode size={20} />
            <h3>Decoded QR Content</h3>
          </div>
          <div className="qr-content-value">{result}</div>
          <p>Backend analysis is unavailable. No safety assessment was produced.</p>
          <button className="qr-scan-again-btn" onClick={() => analyzeContent(result)}>
            Retry Analysis
          </button>
          <button className="qr-scan-again-btn" onClick={resetScanner}>
            Scan Another QR
          </button>
        </div>
      )}

      {result && analysis && (
        <div className="qr-analysis">

          {/* RESULT HEADER */}

          <div className="qr-analysis-header">

            <div>
              <h2>
                <ShieldCheck size={23} />
                QR Security Analysis
              </h2>

              <p>{result}</p>
            </div>

            <div
              className={`qr-risk-badge ${analysis.risk_level.toLowerCase()}`}
            >
              {analysis.risk_level}
            </div>

          </div>

          {/* SCORE + INFORMATION */}

          <div className="qr-score-grid">

            {/* SCORE */}

            <div className="qr-score-card">

              <div
                className="qr-score-circle"
                style={{
                  background: `conic-gradient(
                    #ff5364 ${analysis.risk_score * 3.6}deg,
                    #1d2c43 ${analysis.risk_score * 3.6}deg
                  )`,
                }}
              >
                <div className="qr-score-inner">
                  <strong>{analysis.risk_score}</strong>
                  <span>/100</span>
                </div>
              </div>

              <h3>Risk Score</h3>

              <p>
                {analysis.risk_level === "LOW"
                  ? "No suspicious indicators detected by these checks."
                  : analysis.risk_level === "MEDIUM"
                    ? "Review the findings before interacting with this content."
                    : "High-risk indicators were detected. Avoid interacting with this content."}
              </p>

            </div>

            {/* QR INFORMATION */}

            <div className="qr-info-card">

              <div className="qr-section-title">
                <QrCode size={20} />
                <h3>QR Information</h3>
              </div>

              <div className="qr-info-row">
                <span>Content Type</span>
                <strong>{analysis.content_type}</strong>
              </div>

              <div className="qr-info-row">
                <span>Scan Method</span>
                <strong>{scanMethod}</strong>
              </div>

              <div className="qr-info-row">
                <span>Content Length</span>
                <strong>{analysis.content_length} characters</strong>
              </div>

              <div className="qr-info-row">
                <span>Security Status</span>
                <strong
                  className={`qr-status-text ${analysis.risk_level.toLowerCase()}`}
                >
                  {analysis.risk_level}
                </strong>
              </div>

            </div>

          </div>

          {/* QR CONTENT */}

          <div className="qr-analysis-card">

            <div className="qr-section-title">
              <Type size={20} />
              <h3>QR Code Content</h3>

              <button
                className="qr-copy-btn"
                onClick={copyResult}
              >
                {copied ? (
                  <>
                    <CheckCircle size={16} />
                    Copied
                  </>
                ) : (
                  <>
                    <Copy size={16} />
                    Copy
                  </>
                )}
              </button>
            </div>

            <div className="qr-content-value">
              {result}
            </div>

          </div>

          {/* SECURITY CHECKS */}

          <div className="qr-analysis-card">

            <div className="qr-section-title">
              <FileWarning size={20} />
              <h3>Security Checks</h3>
            </div>

            <div className="qr-check-list">

              {analysis.findings.map((finding) => (
                <div
                  key={finding.code}
                  className={`qr-check-item ${finding.severity}`}
                >

                  {finding.severity === "info" || finding.severity === "low" ? (
                    <CheckCircle size={19} />
                  ) : (
                    <AlertTriangle size={19} />
                  )}

                  <span>
                    <strong>{finding.title}</strong>: {finding.reason}
                  </span>

                </div>
              ))}

            </div>

          </div>

          {/* URL SECTION */}

          {analysis.is_url && analysis.normalized_url && (
            <div className="qr-url-analysis">

              <div className="qr-url-warning">

                <AlertTriangle size={21} />

                <div>
                  <strong>Website URL Detected</strong>

                  <p>
                    Verify this website before entering
                    passwords, banking details or personal
                    information.
                  </p>
                </div>

              </div>

              <a
                href={analysis.normalized_url}
                target="_blank"
                rel="noopener noreferrer"
                className="qr-open-btn"
              >
                <ExternalLink size={17} />
                Open URL
              </a>

            </div>
          )}

          {/* UPI */}

          {analysis.is_upi && (
            <div className="qr-upi-warning">

              <AlertTriangle size={20} />

              <div>
                <strong>UPI Payment QR Detected</strong>

                <p>
                  Verify the recipient and payment amount
                  carefully before making a payment.
                </p>
              </div>

            </div>
          )}

          {/* RECOMMENDATION */}

          <div
            className={`qr-recommendation ${analysis.risk_level.toLowerCase()}`}
          >

            {analysis.risk_level === "LOW" ? (
              <CheckCircle size={25} />
            ) : (
              <ShieldAlert size={25} />
            )}

            <div>

              <h3>Security Recommendation</h3>

              <p>
                {analysis.summary}
              </p>

            </div>

          </div>

          {/* SCAN AGAIN */}

          <button
            className="qr-scan-again-btn"
            onClick={resetScanner}
          >
            <RotateCcw size={17} />
            Scan Another QR
          </button>

        </div>
      )}

    </div>
  );
};

export default QRScanner;