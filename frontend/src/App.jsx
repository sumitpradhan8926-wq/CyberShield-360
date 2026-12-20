
import { useCallback, useEffect, useRef, useState } from "react";
import ReactMarkdown from "react-markdown";
import normalizeAiMessageMarkdown from "./aiMessageMarkdown";

import {
  ShieldCheck,
  LayoutDashboard,
  Fish,
  Globe,
  FileSearch,
  LockKeyhole,
  Mail,
  QrCode,
  Network,
  ScanLine,
  Bell,
  History,
  Bot,
  ArrowLeft,
  FileText,
  Settings,
  Search,
  Moon,
  Sun,
  ChevronRight,
  LogOut,
} from "lucide-react";

import PhishingScanner from "./PhishingScanner";
import ToolAbout from "./ToolAbout";
import FileSecurity from "./FileSecurity";
import IPDNSScanner from "./IPDNSScanner";
import QRScanner from "./QRScanner";
import WebsiteChecker from "./WebsiteChecker";
import EmailAnalyzer from "./EmailAnalyzer";
import PasswordAnalyzer from "./PasswordAnalyzer";
import PortScanner from "./PortScanner";
import AuthPage from "./AuthPage";
import ScanHistory from "./ScanHistory";
import Alerts from "./Alerts";
import Reports from "./Reports";
import AnalyticsDashboard from "./AnalyticsDashboard";
import {
  apiRequest,
  configureApiSession,
  logoutApiSession,
} from "./apiClient";
import {
  filterDashboardTools,
  readThemePreference,
  writeThemePreference,
} from "./dashboardControls";
import "./App.css";

function App() {
  const [currentPage, setCurrentPage] = useState("dashboard");
  const [dashboardSearch, setDashboardSearch] = useState("");
  const [theme, setTheme] = useState(readThemePreference);
  const [aiQuestion, setAiQuestion] = useState("");
  const [aiLoading, setAiLoading] = useState(false);
  const [aiError, setAiError] = useState("");
  const [aiMessages, setAiMessages] = useState([]);
  const aiRequestController = useRef(null);
  const sessionGenerationRef = useRef(0);
  const [accessToken, setAccessToken] = useState("");
  const [refreshToken, setRefreshToken] = useState("");
  const [profile, setProfile] = useState(null);
  const [unreadAlerts, setUnreadAlerts] = useState(0);
  const [notifications, setNotifications] = useState([]);
  const [notificationOpen, setNotificationOpen] = useState(false);
  const [selectedAlertId, setSelectedAlertId] = useState(null);

  const handleSessionExpired = useCallback(() => {
    sessionGenerationRef.current += 1;
    aiRequestController.current?.abort();
    aiRequestController.current = null;
    setAccessToken("");
    setRefreshToken("");
    setProfile(null);
    setUnreadAlerts(0);
    setNotifications([]);
    setNotificationOpen(false);
    setSelectedAlertId(null);
    setAiLoading(false);
    setAiError("");
    setAiMessages([]);
    setAiQuestion("");
    setCurrentPage("dashboard");
  }, []);

  const handleTokensUpdated = useCallback((tokens) => {
    setAccessToken(tokens.accessToken);
    setRefreshToken(tokens.refreshToken);
  }, []);

  useEffect(() => {
    configureApiSession({
      accessToken,
      refreshToken,
      onTokensUpdated: handleTokensUpdated,
      onSessionExpired: handleSessionExpired,
    });
  }, [
    accessToken,
    refreshToken,
    handleSessionExpired,
    handleTokensUpdated,
  ]);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    writeThemePreference(theme);
  }, [theme]);

  useEffect(() => {
    if (!accessToken) {
      return undefined;
    }

    let active = true;
    const fetchProfile = async () => {
      const response = await apiRequest("/users/me");
      const data = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(data.error || data.detail || "Unable to load account profile.");
      }
      return data;
    };

    fetchProfile()
      .then((data) => {
        if (active) setProfile(data);
      })
      .catch(() => {
        if (active) setProfile(null);
      });

    return () => {
      active = false;
    };
  }, [accessToken]);

  const handleLogin = (result) => {
    sessionGenerationRef.current += 1;
    aiRequestController.current?.abort();
    aiRequestController.current = null;
    configureApiSession({
      accessToken: result.access_token || "",
      refreshToken: result.refresh_token || "",
      onTokensUpdated: handleTokensUpdated,
      onSessionExpired: handleSessionExpired,
    });
    setAiLoading(false);
    setAiError("");
    setAiMessages([]);
    setAiQuestion("");
    setUnreadAlerts(0);
    setNotifications([]);
    setNotificationOpen(false);
    setSelectedAlertId(null);
    setCurrentPage("dashboard");
    setProfile(result.user || null);
    setRefreshToken(result.refresh_token || "");
    setAccessToken(result.access_token || "");
  };

  const handleLogout = async () => {
    const logoutRequest = logoutApiSession();
    handleSessionExpired();
    await logoutRequest;
  };

  const refreshNotifications = useCallback(async () => {
    if (!accessToken) return;
    const requestGeneration = sessionGenerationRef.current;
    try {
      const [countResponse, alertsResponse] = await Promise.all([
        apiRequest("/alerts/unread-count"),
        apiRequest("/alerts?offset=0&limit=5"),
      ]);
      if (requestGeneration !== sessionGenerationRef.current) return;
      const countData = await countResponse.json().catch(() => ({}));
      const alertsData = await alertsResponse.json().catch(() => ({}));
      if (requestGeneration !== sessionGenerationRef.current) return;
      if (countResponse.ok) setUnreadAlerts(Number(countData.count) || 0);
      if (alertsResponse.ok) {
        setNotifications(Array.isArray(alertsData.items) ? alertsData.items : []);
      }
    } catch {
      // Notification polling will retry automatically.
    }
  }, [accessToken]);

  useEffect(() => {
    if (!accessToken) return undefined;
    const timeoutId = window.setTimeout(refreshNotifications, 0);
    const intervalId = window.setInterval(refreshNotifications, 30_000);
    return () => {
      window.clearTimeout(timeoutId);
      window.clearInterval(intervalId);
    };
  }, [accessToken, refreshNotifications]);

  if (!accessToken) {
    return <AuthPage onLogin={handleLogin} />;
  }

  // Connect the Ask AI panel to the Gemini backend
  const askGemini = async () => {
    const question = aiQuestion.trim();

    if (!question || aiLoading) return;

    const requestGeneration = sessionGenerationRef.current;
    setAiLoading(true);
    setAiError("");

    if (aiRequestController.current) {
      aiRequestController.current.abort();
    }
    const controller = new AbortController();
    aiRequestController.current = controller;
    const timeoutId = window.setTimeout(() => controller.abort(), 25_000);

    try {
      const response = await apiRequest("/ai/chat", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ message: question }),
        signal: controller.signal,
      });

      const data = await response.json().catch(() => ({}));

      if (!response.ok || data.status !== "success") {
        throw new Error(
          data.error ||
            data.detail ||
            "AI request failed. Please try again."
        );
      }

      if (
        requestGeneration !== sessionGenerationRef.current ||
        aiRequestController.current !== controller
      ) {
        return;
      }
      const answer = data.answer || "No answer was returned.";
      setAiMessages((messages) => [
        ...messages,
        { role: "user", content: question },
        { role: "assistant", content: answer },
      ]);
      setAiQuestion("");
    } catch (error) {
      if (
        requestGeneration !== sessionGenerationRef.current ||
        aiRequestController.current !== controller
      ) {
        return;
      }
      if (error instanceof DOMException && error.name === "AbortError") {
        setAiError("The AI request timed out. Please try again.");
      } else {
        setAiError(
          error instanceof TypeError
            ? "Could not connect to the AI backend."
            : error.message || "Something went wrong. Please try again."
        );
      }
    } finally {
      window.clearTimeout(timeoutId);
      if (aiRequestController.current === controller) {
        aiRequestController.current = null;
        setAiLoading(false);
      }
    }
  };

  const clearAiChat = () => {
    if (aiRequestController.current) {
      aiRequestController.current.abort();
      aiRequestController.current = null;
    }
    setAiMessages([]);
    setAiQuestion("");
    setAiError("");
    setAiLoading(false);
  };

  const tools = [
    { name: "Phishing Detector", icon: Fish, color: "red" },
    { name: "Website Checker", icon: Globe, color: "blue" },
    { name: "File Security", icon: FileSearch, color: "purple" },
    { name: "Password Analyzer", icon: LockKeyhole, color: "orange" },
    { name: "Email Analyzer", icon: Mail, color: "yellow" },
    { name: "QR Scanner", icon: QrCode, color: "green" },
    { name: "IP / DNS Lookup", icon: Network, color: "blue" },
    { name: "Port Scanner", icon: ScanLine, color: "purple" },
  ];
  const visibleTools = filterDashboardTools(tools, dashboardSearch);
  const toggleTheme = () => {
    setTheme((currentTheme) => currentTheme === "dark" ? "light" : "dark");
  };

  const renderAiAssistant = () => (
    <div className="ai-panel">
      <div className="ai-icon">
        <Bot size={35} />
      </div>

      <div className="ai-content">
        <div>
          <h2>AI Security Assistant</h2>
          <p>
            Get intelligent explanations and recommendations
            for your security findings.
          </p>
        </div>

        <div className="ai-input">
          <input
            type="text"
            placeholder="Ask something about cybersecurity..."
            value={aiQuestion}
            maxLength={5000}
            onChange={(event) => setAiQuestion(event.target.value)}
            onKeyDown={(event) => {
              if (event.key === "Enter") {
                askGemini();
              }
            }}
            disabled={aiLoading}
          />

          <button
            onClick={askGemini}
            disabled={aiLoading || !aiQuestion.trim()}
          >
            {aiLoading ? "Thinking..." : "Ask AI"}
          </button>
        </div>

        <div className="ai-chat-actions">
          <button
            type="button"
            className="ai-clear-button"
            onClick={clearAiChat}
          >
            Clear Chat
          </button>
        </div>

        {aiError && (
          <p role="alert" className="ai-error">
            {aiError}
          </p>
        )}
        <p className="ai-disclaimer">
          AI-generated cybersecurity guidance. Responses are not verified scan results.
        </p>

        {aiMessages.length > 0 && (
          <div className="ai-history" aria-live="polite">
            {aiMessages.map((message, index) => (
              <div
                className={`ai-message ${message.role}`}
                key={`${message.role}-${index}`}
              >
                <strong>{message.role === "user" ? "You" : "Gemini"}</strong>
                {message.role === "assistant" ? (
                  <ReactMarkdown remarkPlugins={[normalizeAiMessageMarkdown]}>
                    {message.content}
                  </ReactMarkdown>
                ) : (
                  <p>{message.content}</p>
                )}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );

  return (
    <div className="app">
      {/* Sidebar */}
      <aside className="sidebar">
        <div className="brand">
          <div className="brand-icon">
            <ShieldCheck size={28} />
          </div>

          <div>
            <h2>
              CyberShield <span>360</span>
            </h2>
            <p>AI-Powered Cybersecurity</p>
          </div>
        </div>

        <nav>
          <button
            className={`nav-item dashboard-nav-item${currentPage === "dashboard" ? " active" : ""}`}
            type="button"
            aria-current={currentPage === "dashboard" ? "page" : undefined}
            onClick={() => setCurrentPage("dashboard")}
          >
            <LayoutDashboard size={19} />
            Dashboard
          </button>

          <div className="section-title">SECURITY TOOLS</div>

          {tools.map((tool) => {
            const Icon = tool.icon;

            return (
              <div
                className="nav-item"
                key={tool.name}
                onClick={() => {
                  if (tool.name === "Phishing Detector") {
                    setCurrentPage("phishing");
                  }

                  if (tool.name === "File Security") {
                    setCurrentPage("file-security");
                  }

                  if (tool.name === "IP / DNS Lookup") {
                    setCurrentPage("ip-dns");
                  }

                  if (tool.name === "QR Scanner") {
                    setCurrentPage("qr-scanner");
                  }

                  if (tool.name === "Website Checker") {
                    setCurrentPage("website-checker");
                  }

                  if (tool.name === "Email Analyzer") {
                    setCurrentPage("email-analyzer");
                  }

                  if (tool.name === "Password Analyzer") {
                    setCurrentPage("password-analyzer");
                  }

                  if (tool.name === "Port Scanner") {
                    setCurrentPage("port-scanner");
                  }
                }}
              >
                <Icon size={18} />
                {tool.name}
              </div>
            );
          })}

          <div className="section-title">OTHER</div>

          <div className="nav-item" onClick={() => { setSelectedAlertId(null); setCurrentPage("alerts"); }}>
            <Bell size={18} />
            Alerts
            {unreadAlerts > 0 && <span className="alert-count">{unreadAlerts}</span>}
          </div>

          <div
            className="nav-item"
            onClick={() => setCurrentPage("scan-history")}
          >
            <History size={18} />
            Scan History
          </div>

          <div
            className="nav-item"
            onClick={() => setCurrentPage("ai-assistant")}
          >
            <Bot size={18} />
            AI Assistant
          </div>

          <div className="nav-item" onClick={() => setCurrentPage("reports")}>
            <FileText size={18} />
            Reports
          </div>

          <button
            className={`nav-item settings-nav-item${currentPage === "settings" ? " active" : ""}`}
            type="button"
            aria-current={currentPage === "settings" ? "page" : undefined}
            onClick={() => setCurrentPage("settings")}
          >
            <Settings size={18} />
            Settings
          </button>
        </nav>

        <div className="sidebar-footer">
          <div className="system-status">
            <span></span>
            All Systems Operational
          </div>
        </div>
      </aside>

      {/* Main */}
      <main className="main">
        {currentPage.startsWith("about-") ? (
          <ToolAbout
            tool={currentPage}
            onBack={() => setCurrentPage("dashboard")}
          />
        ) : currentPage === "phishing" ? (
          <PhishingScanner
            onBack={() => setCurrentPage("dashboard")}
          />
        ) : currentPage === "file-security" ? (
          <FileSecurity
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "ip-dns" ? (
          <IPDNSScanner
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "qr-scanner" ? (
          <QRScanner
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "website-checker" ? (
          <WebsiteChecker
            onBack={() => setCurrentPage("dashboard")}
          />
        ) : currentPage === "email-analyzer" ? (
          <EmailAnalyzer
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "password-analyzer" ? (
          <PasswordAnalyzer
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "port-scanner" ? (
          <PortScanner
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "scan-history" ? (
          <ScanHistory
            onBack={() => setCurrentPage("dashboard")}
            accessToken={accessToken}
          />
        ) : currentPage === "alerts" ? (
          <Alerts
            onBack={() => setCurrentPage("dashboard")}
            onAlertsChanged={refreshNotifications}
            initialAlertId={selectedAlertId}
          />
        ) : currentPage === "ai-assistant" ? (
          <div className="scanner-page">
            <button
              className="back-button"
              type="button"
              onClick={() => setCurrentPage("dashboard")}
            >
              <ArrowLeft size={18} />
              Back to Dashboard
            </button>
            {renderAiAssistant()}
          </div>
        ) : currentPage === "reports" ? (
          <Reports
            onBack={() => setCurrentPage("dashboard")}
          />
        ) : currentPage === "settings" ? (
          <section className="settings-view">
            <header className="settings-heading">
              <button
                className="back-button"
                type="button"
                onClick={() => setCurrentPage("dashboard")}
              >
                <ArrowLeft size={18} />
                Back to Dashboard
              </button>
              <div>
                <h1>Settings</h1>
                <p>Manage your account details and appearance preference.</p>
              </div>
            </header>

            <div className="settings-grid">
              <section className="settings-card" aria-labelledby="account-settings-title">
                <h2 id="account-settings-title">Account</h2>
                <dl className="settings-account-details">
                  <div>
                    <dt>Username</dt>
                    <dd>{profile?.username || "Loading profile..."}</dd>
                  </div>
                  <div>
                    <dt>Role</dt>
                    <dd>{profile?.role || "User"}</dd>
                  </div>
                </dl>
              </section>

              <section className="settings-card" aria-labelledby="appearance-settings-title">
                <h2 id="appearance-settings-title">Appearance</h2>
                <p>Choose the theme used across your workspace.</p>
                <div className="settings-theme-control">
                  <span>Current theme: <strong>{theme === "dark" ? "Dark" : "Light"}</strong></span>
                  <button type="button" className="settings-theme-button" onClick={toggleTheme}>
                    {theme === "dark" ? <Sun size={17} /> : <Moon size={17} />}
                    Switch to {theme === "dark" ? "light" : "dark"} theme
                  </button>
                </div>
              </section>
            </div>
          </section>
        ) : (
          <>
            {/* Header */}
            <header className="header">
              <div className="search-box">
                <Search size={19} />
                <input
                  type="search"
                  aria-label="Search dashboard tools"
                  placeholder="Search security tools..."
                  value={dashboardSearch}
                  onChange={(event) => setDashboardSearch(event.target.value)}
                />
              </div>

              <div className="header-actions">
                <button
                  className="icon-button"
                  type="button"
                  aria-label={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                  title={`Switch to ${theme === "dark" ? "light" : "dark"} theme`}
                  onClick={toggleTheme}
                >
                  {theme === "dark" ? <Sun size={19} /> : <Moon size={19} />}
                </button>

                <button
                  className="icon-button notification"
                  type="button"
                  aria-label="Notifications"
                  onClick={() => setNotificationOpen((open) => !open)}
                >
                  <Bell size={19} />
                  {unreadAlerts > 0 && <span>{unreadAlerts}</span>}
                </button>
                {notificationOpen && (
                  <div className="notification-dropdown">
                    <div className="notification-dropdown-header">
                      <strong>Notifications</strong>
                      <button type="button" onClick={() => { setNotificationOpen(false); setSelectedAlertId(null); setCurrentPage("alerts"); }}>View all</button>
                    </div>
                    {notifications.length === 0 ? (
                      <div className="notification-empty">No alerts available.</div>
                    ) : notifications.map((notification) => (
                      <button
                        type="button"
                        className="notification-item"
                        key={notification.id}
                        onClick={() => {
                          setNotificationOpen(false);
                          setSelectedAlertId(notification.id);
                          setCurrentPage("alerts");
                        }}
                      >
                        <span className={`notification-severity severity-${notification.severity.toLowerCase()}`} />
                        <div>
                          <strong>{notification.title}</strong>
                          <small>{notification.target}</small>
                        </div>
                      </button>
                    ))}
                  </div>
                )}

                <div className="profile">
                  <div className="avatar">{(profile?.username || "U").slice(0, 1).toUpperCase()}</div>
                  <div>
                    <strong>{profile?.username || "Loading profile"}</strong>
                    <small>{profile?.role || "User"}</small>
                  </div>
                </div>
                <button className="icon-button" type="button" title="Sign out" aria-label="Sign out" onClick={handleLogout}>
                  <LogOut size={18} />
                </button>
              </div>
            </header>

            {/* Content */}
            <section className="content">
              {/* Welcome */}
              <div className="welcome">
                <div>
                  <h1>Welcome back! 👋</h1>
                  <p>
                    Monitor, analyze and protect your digital
                    environment.
                  </p>
                </div>

              </div>

              {/* Tools */}
              <div className="section-heading">
                <div>
                  <h2>Security Tools</h2>
                  <p>
                    Explore our security tools and learn how they
                    protect your digital environment.
                  </p>
                </div>
              </div>

              <div className="tools-grid">
                {visibleTools.length > 0 ? visibleTools.map((tool) => {
                  const Icon = tool.icon;

                  return (
                    <div
                      className="tool-card"
                      key={tool.name}
                      onClick={() =>
                        setCurrentPage(`about-${tool.name}`)
                      }
                      style={{ cursor: "pointer" }}
                    >
                      <div className={`tool-icon ${tool.color}`}>
                        <Icon size={22} />
                      </div>

                      <h3>{tool.name}</h3>

                      <p>
                        Analyze and identify potential security
                        risks.
                      </p>

                      <button>
                        About Tool
                        <ChevronRight size={15} />
                      </button>
                    </div>
                  );
                }) : (
                  <div className="tool-search-empty" role="status">
                    No security tools match “{dashboardSearch.trim()}”.
                  </div>
                )}
              </div>

              <AnalyticsDashboard
                onOpenHistory={() => setCurrentPage("scan-history")}
                onOpenAlerts={() => {
                  setSelectedAlertId(null);
                  setCurrentPage("alerts");
                }}
              />

              {renderAiAssistant()}
            </section>
          </>
        )}
      </main>
    </div>
  );
}

export default App;
