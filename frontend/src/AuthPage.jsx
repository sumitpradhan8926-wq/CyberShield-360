import { useState } from "react";
import { LockKeyhole, ShieldCheck } from "lucide-react";
import { apiUrl } from "./apiConfig";

async function sendRequest(path, payload) {
  const response = await fetch(apiUrl(path), {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    const detail = data.detail || data.error || data.message;
    throw new Error(typeof detail === "string" ? detail : "Request could not be completed.");
  }
  return data;
}

function AuthPage({ onLogin }) {
  const [mode, setMode] = useState("login");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [message, setMessage] = useState("");
  const [error, setError] = useState("");

  const handleSubmit = async (event) => {
    event.preventDefault();
    setLoading(true);
    setMessage("");
    setError("");

    try {
      if (mode === "register") {
        await sendRequest("/auth/register", { username, email, password });
        setMode("login");
        setPassword("");
        setMessage("If registration succeeded, sign in to continue. If you already have an account, use your existing credentials.");
      } else {
        const result = await sendRequest("/auth/login", {
          username_or_email: username,
          password,
        });
        onLogin(result);
      }
    } catch (requestError) {
      setError(requestError.message || "Unable to connect to the account service.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <main className="auth-shell">
      <section className="auth-panel" aria-labelledby="auth-title">
        <div className="auth-brand">
          <span className="auth-brand-icon"><ShieldCheck size={26} /></span>
          <span>CyberShield <b>360</b></span>
        </div>

        <div className="auth-heading">
          <span className="auth-kicker"><LockKeyhole size={15} /> ACCOUNT ACCESS</span>
          <h1 id="auth-title">{mode === "login" ? "Sign in" : "Create account"}</h1>
          <p>{mode === "login" ? "Sign in to continue to your security workspace." : "Create an account to access your security workspace."}</p>
        </div>

        <div className="auth-tabs" role="tablist" aria-label="Account access">
          <button type="button" role="tab" aria-selected={mode === "login"} className={mode === "login" ? "selected" : ""} onClick={() => { setMode("login"); setError(""); setMessage(""); }}>Sign in</button>
          <button type="button" role="tab" aria-selected={mode === "register"} className={mode === "register" ? "selected" : ""} onClick={() => { setMode("register"); setError(""); setMessage(""); }}>Register</button>
        </div>

        <form className="auth-form" onSubmit={handleSubmit}>
          {mode === "register" && (
            <label>
              Username
              <input autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} minLength={3} maxLength={32} required />
            </label>
          )}
          {mode === "login" && (
            <label>
              Username or email
              <input autoComplete="username" value={username} onChange={(event) => setUsername(event.target.value)} required />
            </label>
          )}
          {mode === "register" && (
            <label>
              Email address
              <input type="email" autoComplete="email" value={email} onChange={(event) => setEmail(event.target.value)} maxLength={254} required />
            </label>
          )}
          <label>
            Password
            <input type="password" autoComplete={mode === "login" ? "current-password" : "new-password"} value={password} onChange={(event) => setPassword(event.target.value)} minLength={mode === "register" ? 12 : 1} maxLength={128} required />
          </label>

          {message && <p className="auth-message" role="status">{message}</p>}
          {error && <p className="auth-error" role="alert">{error}</p>}

          <button className="auth-submit" type="submit" disabled={loading}>
            {loading ? "Please wait..." : mode === "login" ? "Sign in" : "Create account"}
          </button>
        </form>

        <p className="auth-security-note">Passwords are hashed by the server. Session credentials remain in memory for this browser session.</p>
      </section>
    </main>
  );
}

export default AuthPage;
