import { useEffect, useState, type FormEvent } from "react";
import { Loader2, Lock, Mail } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";

import { PasswordStrength } from "../components/auth/PasswordStrength";
import { AuthLayout } from "../layouts/AuthLayout";
import { extractApiError } from "../services/api";
import {
  forgotPassword,
  resendOtp,
  resetPassword,
  verifyResetOtp,
} from "../services/authApi";
import { isPasswordValid, isValidGmail, OTP_REGEX } from "../utils/validation";

export function ForgotPasswordPage() {
  const navigate = useNavigate();

  const [step, setStep] = useState<"email" | "otp" | "reset">("email");
  const [email, setEmail] = useState("");
  const [otp, setOtp] = useState("");
  const [resetToken, setResetToken] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [cooldown, setCooldown] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setInterval(() => setCooldown((c) => Math.max(0, c - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  const handleRequestCode = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);

    if (!isValidGmail(email)) {
      setError("Please enter a valid Gmail address ending in @gmail.com.");
      return;
    }

    setLoading(true);
    try {
      const normalized = email.trim().toLowerCase();
      const res = await forgotPassword(normalized, "en");
      setEmail(normalized);
      setInfo(res.message);
      setCooldown(res.resend_cooldown_seconds);
      setStep("otp");
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleVerifyOtp = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);

    if (!OTP_REGEX.test(otp.trim())) {
      setError("Please enter the 6-digit reset code.");
      return;
    }

    setLoading(true);
    try {
      const res = await verifyResetOtp(email, otp.trim());
      setResetToken(res.reset_token);
      setInfo(res.message);
      setStep("reset");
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
        purpose: "password_reset",
        email,
        preferred_language: "en",
      });
      setInfo(res.message);
      setCooldown(res.resend_cooldown_seconds);
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  const handleResetPassword = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);

    if (!isPasswordValid(newPassword)) {
      setError("Password must be 8–64 chars with uppercase, lowercase, number, and special character.");
      return;
    }
    if (newPassword !== confirmPassword) {
      setError("Passwords must match.");
      return;
    }

    setLoading(true);
    try {
      const res = await resetPassword({
        reset_token: resetToken,
        new_password: newPassword,
        confirm_password: confirmPassword,
      });
      navigate("/login", { replace: true, state: { message: res.message } });
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setLoading(false);
    }
  };

  return (
    <AuthLayout
      title={
        step === "email"
          ? "Forgot password"
          : step === "otp"
            ? "Verify reset code"
            : "Set a new password"
      }
      subtitle={
        step === "email"
          ? "Enter your Gmail address to receive a one-time reset code."
          : step === "otp"
            ? "Enter the 6-digit code if your account is eligible."
            : "All existing sessions will be signed out after resetting."
      }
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

      {step === "email" && (
        <form onSubmit={handleRequestCode} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="fp-email">
              Gmail Address
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="fp-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@gmail.com"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
          </div>
          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Send Reset Code
          </button>
        </form>
      )}

      {step === "otp" && (
        <form onSubmit={handleVerifyOtp} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="fp-otp">
              6-Digit Reset Code
            </label>
            <input
              id="fp-otp"
              type="text"
              inputMode="numeric"
              maxLength={6}
              required
              value={otp}
              onChange={(e) => setOtp(e.target.value.replace(/\D/g, ""))}
              placeholder="000000"
              className="w-full rounded-lg border border-navy-600 bg-navy-900 px-3 py-3 text-center font-mono text-2xl tracking-[0.45em] text-cyber-cyan placeholder-slate-600 focus:border-cyber-cyan focus:outline-none"
            />
          </div>
          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Verify Code
          </button>
          <div className="flex items-center justify-between text-xs pt-1">
            <button
              type="button"
              onClick={() => setStep("email")}
              className="text-slate-400 hover:text-white"
            >
              Change Gmail
            </button>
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
      )}

      {step === "reset" && (
        <form onSubmit={handleResetPassword} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="fp-newpw">
              New Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="fp-newpw"
                type="password"
                required
                value={newPassword}
                onChange={(e) => setNewPassword(e.target.value)}
                placeholder="8–64 characters"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
            <PasswordStrength password={newPassword} />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="fp-confirm">
              Confirm New Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="fp-confirm"
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter new password"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2.5 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Update Password
          </button>
        </form>
      )}

      <p className="mt-6 text-center text-sm text-slate-400">
        Remembered your password?{" "}
        <Link to="/login" className="text-cyber-cyan font-medium hover:underline">
          Back to Sign In
        </Link>
      </p>
    </AuthLayout>
  );
}
