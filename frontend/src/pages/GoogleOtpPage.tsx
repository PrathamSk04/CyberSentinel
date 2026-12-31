import { useEffect, useState, type FormEvent } from "react";
import { Loader2, UserCheck } from "lucide-react";
import { Link, Navigate, useLocation, useNavigate } from "react-router-dom";

import { useAuth } from "../contexts/AuthContext";
import { AuthLayout } from "../layouts/AuthLayout";
import { extractApiError } from "../services/api";
import { resendOtp, verifyGoogleOtp } from "../services/authApi";
import type { GoogleAuthChallengeResponse } from "../types/auth";
import { isValidUsername, OTP_REGEX } from "../utils/validation";

export function GoogleOtpPage() {
  const { setUser } = useAuth();
  const navigate = useNavigate();
  const location = useLocation();
  const challenge = (
    location.state as { challenge?: GoogleAuthChallengeResponse } | null
  )?.challenge;

  const [otp, setOtp] = useState("");
  const [username, setUsername] = useState("");
  const [cooldown, setCooldown] = useState(challenge?.resend_cooldown_seconds ?? 60);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(challenge?.message ?? null);

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setInterval(() => setCooldown((c) => Math.max(0, c - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  if (!challenge) {
    return <Navigate to="/login" replace />;
  }

  const handleSubmit = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);

    if (challenge.needs_username && !isValidUsername(username)) {
      setError("Please choose a valid username (3–30 chars: letters, numbers, '.', '_', or '-').");
      return;
    }
    if (!OTP_REGEX.test(otp.trim())) {
      setError("Please enter the 6-digit CyberSentinel OTP.");
      return;
    }

    setLoading(true);
    try {
      const res = await verifyGoogleOtp({
        challenge_id: challenge.challenge_id,
        otp: otp.trim(),
        username: challenge.needs_username ? username.trim() : undefined,
      });
      setUser(res.user);
      navigate("/", { replace: true });
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleResend = async () => {
    if (cooldown > 0) return;
    setError(null);
    setInfo(null);
    setLoading(true);
    try {
      const res = await resendOtp({
        purpose: "google_otp",
        challenge_id: challenge.challenge_id,
      });
      setInfo(res.message);
      setCooldown(res.resend_cooldown_seconds);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout
      title="Second-Step Verification"
      subtitle={`Google verified your identity. Enter the CyberSentinel OTP sent to ${challenge.masked_email}.`}
    >
      {info && (
        <div className="mb-4 rounded-lg border border-cyber-cyan/40 bg-cyber-cyan/10 px-3.5 py-2.5 text-sm text-cyan-100">
          {info}
        </div>
      )}
      {error && (
        <div className="mb-4 rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-3.5 py-2.5 text-sm text-red-200">
          {error}
        </div>
      )}

      <form onSubmit={handleSubmit} className="space-y-4">
        {challenge.needs_username && (
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="g-username">
              Choose a Username (First-Time Registration)
            </label>
            <div className="relative">
              <UserCheck className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="g-username"
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g. sentinel_user"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
            <p className="mt-1 text-[11px] text-slate-400">
              3–30 characters; must be unique on CyberSentinel.
            </p>
          </div>
        )}

        <div>
          <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="g-otp">
            6-Digit CyberSentinel OTP
          </label>
          <input
            id="g-otp"
            type="text"
            inputMode="numeric"
            maxLength={6}
            required
            value={otp}
            onChange={(e) => setOtp(e.target.value.replace(/\D/g, ""))}
            placeholder="000000"
            className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-3 text-center font-mono text-2xl tracking-[0.45em] text-cyber-cyan placeholder-slate-600 focus:border-cyber-cyan focus:outline-none"
          />
          <p className="mt-2 text-xs text-slate-400">
            This is a separate CyberSentinel code sent via Gmail SMTP. Expires in 5 minutes.
          </p>
        </div>

        <button
          type="submit"
          disabled={loading}
          className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
        >
          {loading && <Loader2 className="h-4 w-4 animate-spin" />}
          {challenge.needs_username ? "Verify & Complete Registration" : "Verify & Sign In"}
        </button>

        <div className="flex items-center justify-between text-xs pt-1">
          <Link to="/login" className="text-slate-400 hover:text-white">
            Cancel &amp; return
          </Link>
          <button
            type="button"
            onClick={() => void handleResend()}
            disabled={cooldown > 0 || loading}
            className="text-cyber-cyan hover:underline disabled:text-slate-500 disabled:no-underline"
          >
            {cooldown > 0 ? `Resend in ${cooldown}s` : "Resend OTP"}
          </button>
        </div>
      </form>
    </AuthLayout>
  );
}
