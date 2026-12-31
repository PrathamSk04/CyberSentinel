import { useState, type FormEvent } from "react";
import { Loader2, Lock, Mail } from "lucide-react";
import { Link, useLocation, useNavigate } from "react-router-dom";

import { GoogleSignInButton } from "../components/auth/GoogleSignInButton";
import { useAuth } from "../contexts/AuthContext";
import { AuthLayout } from "../layouts/AuthLayout";
import { extractApiError } from "../services/api";
import { loginAccount, startGoogleAuth } from "../services/authApi";
import { isValidGmail } from "../utils/validation";

export function LoginPage() {
  const { setUser } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const stateMessage = (location.state as { message?: string; from?: string } | null)?.message;
  const redirectTo = (location.state as { from?: string } | null)?.from || "/";

  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [loading, setLoading] = useState(false);
  const [googleLoading, setGoogleLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);

    if (!isValidGmail(email)) {
      setError("Please enter a valid Gmail address ending in @gmail.com.");
      return;
    }
    if (!password) {
      setError("Please enter your password.");
      return;
    }

    setLoading(true);
    try {
      const res = await loginAccount(email.trim().toLowerCase(), password);
      setUser(res.user);
      navigate(redirectTo, { replace: true });
    } catch (err) {
      setError(extractApiError(err, "Invalid Gmail address or password."));
    } finally {
      setLoading(false);
    }
  };

  const handleGoogleCredential = async (idToken: string) => {
    setError(null);
    setGoogleLoading(true);
    try {
      const challenge = await startGoogleAuth(idToken, "en");
      navigate("/verify-google-otp", { state: { challenge } });
    } catch (err) {
      setError(extractApiError(err, "Could not verify your Google account."));
    } finally {
      setGoogleLoading(false);
    }
  };

  return (
    <AuthLayout
      title="Sign in to CyberSentinel"
      subtitle="Use your verified Gmail account or continue with Google."
    >
      {stateMessage && (
        <div className="mb-4 rounded-lg border border-risk-safe/40 bg-risk-safe/10 px-3.5 py-2.5 text-sm text-emerald-200">
          {stateMessage}
        </div>
      )}
      {error && (
        <div className="mb-4 rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-3.5 py-2.5 text-sm text-red-200">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="login-email">
            Gmail Address
          </label>
          <div className="relative">
            <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              id="login-email"
              type="email"
              autoComplete="email"
              required
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@gmail.com"
              className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
            />
          </div>
        </div>

        <div>
          <div className="flex items-center justify-between mb-1.5">
            <label className="text-xs font-medium text-slate-300" htmlFor="login-password">
              Password
            </label>
            <Link
              to="/forgot-password"
              className="text-xs text-cyber-cyan hover:underline"
            >
              Forgot password?
            </Link>
          </div>
          <div className="relative">
            <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
            <input
              id="login-password"
              type="password"
              autoComplete="current-password"
              required
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="Enter your password"
              className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
            />
          </div>
        </div>

        <button
          type="submit"
          disabled={loading || googleLoading}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
        >
          {loading && <Loader2 className="h-4 w-4 animate-spin" />}
          Sign In
        </button>
      </form>

      <div className="my-5 flex items-center gap-3">
        <div className="h-px flex-1 bg-navy-600" />
        <span className="text-[11px] uppercase tracking-wider text-slate-500">or</span>
        <div className="h-px flex-1 bg-navy-600" />
      </div>

      <GoogleSignInButton onCredential={handleGoogleCredential} disabled={loading || googleLoading} />
      {googleLoading && (
        <p className="mt-2 flex items-center justify-center gap-1.5 text-xs text-cyber-cyan">
          <Loader2 className="h-3.5 w-3.5 animate-spin" />
          Verifying Google account and sending OTP...
        </p>
      )}

      <p className="mt-6 text-center text-sm text-slate-400">
        New to CyberSentinel?{" "}
        <Link to="/register" className="text-cyber-cyan font-medium hover:underline">
          Create an account
        </Link>
      </p>
    </AuthLayout>
  );
}
