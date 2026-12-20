import React, { useState } from "react";
import { apiRequest } from "./apiClient";
import {
  AlertCircle,
  ArrowLeft,
  CheckCircle,
  Clock,
  Copy,
  Database,
  Globe,
  Network,
  Search,
  ShieldCheck,
} from "lucide-react";

const RECORD_TYPES = ["A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA", "SRV", "PTR"];

function IPDNSScanner({ onBack, accessToken }) {
  const [target, setTarget] = useState("");
  const [scanning, setScanning] = useState(false);
  const [error, setError] = useState("");
  const [result, setResult] = useState(null);
  const [copied, setCopied] = useState("");

  const handleScan = async () => {
    const query = target.trim();
    if (!query || scanning) return;
    if (!accessToken) {
      setError("Sign in before using the IP/DNS scanner.");
      return;
    }

    setScanning(true);
    setError("");
    setResult(null);
    const controller = new AbortController();
    const timeoutId = window.setTimeout(() => controller.abort(), 12000);

    try {
      const response = await apiRequest("/scans/ip-dns", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ domain: query }),
        signal: controller.signal,
      });
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        const detail = typeof data.detail === "string" ? data.detail : "";
        throw new Error(
          response.status === 401
            ? "Authentication failed. Sign in again before scanning."
            : detail || "The IP/DNS lookup could not be completed."
        );
      }
      if (!data.success || !data.result?.dns_records || !Array.isArray(data.result.ip_addresses)) {
        throw new Error("The backend returned an incomplete IP/DNS result.");
      }
      setResult(data.result);
    } catch (requestError) {
      setError(
        requestError.name === "AbortError"
          ? "The lookup exceeded the time limit. Please try again."
          : requestError instanceof TypeError
            ? "Could not connect to the IP/DNS API. Check that the backend is running."
            : requestError.message || "The lookup could not be completed."
      );
    } finally {
      window.clearTimeout(timeoutId);
      setScanning(false);
    }
  };

  const copyValue = async (value, key) => {
    try {
      await navigator.clipboard.writeText(value);
      setCopied(key);
      window.setTimeout(() => setCopied(""), 1500);
    } catch {
      setError("Could not copy this value to the clipboard.");
    }
  };

  const renderLookup = (lookup, keyPrefix) => {
    if (lookup.status === "available") {
      return lookup.records.map((record, index) => {
        const key = `${keyPrefix}-${index}`;
        return (
          <div className="ipdns-value" key={key}>
            <span>{record}</span>
            <button type="button" aria-label={`Copy ${record}`} onClick={() => copyValue(record, key)}>
              {copied === key ? <CheckCircle size={17} /> : <Copy size={17} />}
            </button>
          </div>
        );
      });
    }
    if (lookup.status === "empty") {
      return <p className="ipdns-empty">No records found.</p>;
    }
    if (lookup.status === "not_applicable") {
      return <p className="ipdns-no-data">{lookup.error || "Not applicable for this lookup."}</p>;
    }
    return (
      <div className="ipdns-unavailable">
        <AlertCircle size={18} />
        {lookup.error || "This lookup is unavailable."}
      </div>
    );
  };

  const ipv4 = result?.ip_addresses.filter((item) => item.version === 4) || [];
  const ipv6 = result?.ip_addresses.filter((item) => item.version === 6) || [];

  return (
    <div className="ipdns-page">
      <div className="ipdns-header">
        <div>
          <button className="ipdns-back-btn" type="button" onClick={onBack}>
            <ArrowLeft size={18} />
            Back
          </button>
          <h1>
            <Globe size={30} />
            IP &amp; DNS Information
          </h1>
          <p>Look up DNS records and classify returned IP addresses. No host connections or geolocation requests are made.</p>
        </div>
      </div>

      <div className="ipdns-search-card">
        <div className="ipdns-input-wrapper">
          <Globe size={20} />
          <input
            type="text"
            placeholder="Enter a domain or IP address"
            value={target}
            onChange={(event) => {
              setTarget(event.target.value);
              setError("");
              setResult(null);
            }}
            onKeyDown={(event) => {
              if (event.key === "Enter") handleScan();
            }}
            aria-label="Domain or IP address"
          />
        </div>
        <button className="ipdns-scan-btn" type="button" onClick={handleScan} disabled={scanning || !target.trim()}>
          <Search size={18} />
          {scanning ? "Looking up..." : "Look Up"}
        </button>
      </div>

      {error && (
        <div className="ipdns-unavailable" role="alert">
          <AlertCircle size={18} />
          {error}
        </div>
      )}

      {scanning && (
        <div className="ipdns-loading" role="status" aria-live="polite">
          <div className="ipdns-spinner"></div>
          <h3>Looking up DNS information...</h3>
          <p>Queries are bounded by DNS timeouts and a total lookup deadline.</p>
        </div>
      )}

      {result && !scanning && (
        <div className="ipdns-results">
          <div className="ipdns-overview">
            <div className="ipdns-domain-box">
              <Globe size={22} />
              <div>
                <span>Target</span>
                <strong>{result.query}</strong>
              </div>
            </div>
            <div className="ipdns-status-box">
              {result.lookup_status === "completed" ? <CheckCircle size={22} /> : <AlertCircle size={22} />}
              <div>
                <span>Lookup status</span>
                <strong>{result.lookup_status}</strong>
              </div>
            </div>
            <div className="ipdns-time-box">
              <Clock size={22} />
              <div>
                <span>Response time</span>
                <strong>{result.response_time_ms} ms</strong>
              </div>
            </div>
          </div>

          <div className="ipdns-card">
            <div className="ipdns-card-title">
              <Network size={22} />
              <div>
                <h2>IP Addresses</h2>
                <p>Addresses and their network classification</p>
              </div>
            </div>
            <div className="ipdns-ip-grid">
              {[
                ["IPv4", ipv4],
                ["IPv6", ipv6],
              ].map(([label, addresses]) => (
                <div className="ipdns-ip-section" key={label}>
                  <h3>{label}</h3>
                  {addresses.length ? (
                    addresses.map((item) => (
                      <div className="ipdns-value" key={item.address}>
                        <span>{item.address} · {item.classification}</span>
                        <button
                          type="button"
                          aria-label={`Copy ${item.address}`}
                          onClick={() => copyValue(item.address, `ip-${item.address}`)}
                        >
                          {copied === `ip-${item.address}` ? <CheckCircle size={17} /> : <Copy size={17} />}
                        </button>
                      </div>
                    ))
                  ) : (
                    <p className="ipdns-empty">
                      {result.query_type === "ip" && result.ip_addresses.length === 0
                        ? "Address information unavailable."
                        : "No address returned."}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>

          <div className="ipdns-card">
            <div className="ipdns-card-title">
              <ShieldCheck size={22} />
              <div>
                <h2>Reverse DNS</h2>
                <p>PTR results are queried only for public IP addresses.</p>
              </div>
            </div>
            {result.ip_addresses.length ? (
              result.ip_addresses.map((item) => (
                <div className="ipdns-reverse-row" key={item.address}>
                  <strong>{item.address} · {item.classification}</strong>
                  <div>{renderLookup(item.ptr, `ptr-${item.address}`)}</div>
                </div>
              ))
            ) : (
              <p className="ipdns-no-data">Reverse lookup is unavailable because no IP addresses were returned.</p>
            )}
          </div>

          <div className="ipdns-card">
            <div className="ipdns-card-title">
              <Database size={22} />
              <div>
                <h2>DNS Records</h2>
                <p>Empty answers and unavailable lookups are reported separately.</p>
              </div>
            </div>
            <div className="ipdns-dns-grid">
              {RECORD_TYPES.map((type) => (
                <div className="ipdns-dns-box" key={type}>
                  <div className="ipdns-dns-type">{type}</div>
                  {renderLookup(result.dns_records[type], `record-${type}`)}
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

export default IPDNSScanner;
