import { useEffect, useState, type FormEvent } from "react";
import { Loader2, Lock, Mail, User, UserCheck } from "lucide-react";
import { Link, useNavigate } from "react-router-dom";

import { PasswordStrength } from "../components/auth/PasswordStrength";
import { AuthLayout } from "../layouts/AuthLayout";
import { extractApiError } from "../services/api";
import {
  registerAccount,
  resendOtp,
  verifyRegistrationOtp,
} from "../services/authApi";
import {
  isPasswordValid,
  isValidGmail,
  isValidUsername,
  OTP_REGEX,
} from "../utils/validation";

export function RegisterPage() {
  const navigate = useNavigate();

  const [step, setStep] = useState<"details" | "otp">("details");
  const [fullName, setFullName] = useState("");
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [otp, setOtp] = useState("");
  const [maskedEmail, setMaskedEmail] = useState("");
  const [cooldown, setCooldown] = useState(0);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [info, setInfo] = useState<string | null>(null);

  useEffect(() => {
    if (cooldown <= 0) return;
    const timer = window.setInterval(() => setCooldown((c) => Math.max(0, c - 1)), 1000);
    return () => window.clearInterval(timer);
  }, [cooldown]);

  const handleRegister = async (e: FormEvent) => {
    e.preventDefault();
    setError(null);
    setInfo(null);

    if (fullName.trim().length < 2) {
      setError("Full name must be at least 2 characters.");
      return;
    }
    if (!isValidUsername(username)) {
      setError("Username must be 3–30 characters (letters, numbers, '.', '_', or '-').");
      return;
    }
    if (!isValidGmail(email)) {
      setError("Only valid Gmail addresses ending in @gmail.com are accepted.");
      return;
    }
    if (!isPasswordValid(password)) {
      setError("Password must be 8–64 chars with uppercase, lowercase, number, and special character.");
      return;
    }
    if (password !== confirmPassword) {
      setError("Password and confirm password must match.");
      return;
    }

    setLoading(true);
    try {
      const normalized = email.trim().toLowerCase();
      const res = await registerAccount({
        full_name: fullName.trim(),
        username: username.trim(),
        email: normalized,
        password,
        confirm_password: confirmPassword,
        preferred_language: "en",
      });
      setEmail(normalized);
      setMaskedEmail(res.masked_email);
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
      setError("Please enter the 6-digit verification code.");
      return;
    }

    setLoading(true);
    try {
      const res = await verifyRegistrationOtp(email, otp.trim());
      navigate("/login", { replace: true, state: { message: res.message } });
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
        purpose: "registration",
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

  return (
    <AuthLayout
      title={step === "details" ? "Create your account" : "Verify your Gmail"}
      subtitle={
        step === "details"
          ? "Your account is created only after Gmail OTP verification."
          : `Enter the 6-digit code sent to ${maskedEmail}.`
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

      {step === "details" ? (
        <form onSubmit={handleRegister} className="space-y-3.5">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="reg-name">
              Full Name
            </label>
            <div className="relative">
              <User className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reg-name"
                type="text"
                required
                value={fullName}
                onChange={(e) => setFullName(e.target.value)}
                placeholder="Your full name"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="reg-username">
              Username
            </label>
            <div className="relative">
              <UserCheck className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reg-username"
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g. cyber_guardian"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="reg-email">
              Gmail Address
            </label>
            <div className="relative">
              <Mail className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reg-email"
                type="email"
                required
                value={email}
                onChange={(e) => setEmail(e.target.value)}
                placeholder="name@gmail.com"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="reg-pw">
              Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reg-pw"
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="8–64 characters"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
            <PasswordStrength password={password} />
          </div>

          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1" htmlFor="reg-confirm">
              Confirm Password
            </label>
            <div className="relative">
              <Lock className="h-4 w-4 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                id="reg-confirm"
                type="password"
                required
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                placeholder="Re-enter your password"
                className="w-full rounded-lg border border-navy-600 bg-navy-900 pl-9 pr-3 py-2 text-sm text-white placeholder-slate-500 focus:border-cyber-cyan focus:outline-none"
              />
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors mt-2"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Send Verification OTP
          </button>
        </form>
      ) : (
        <form onSubmit={handleVerifyOtp} className="space-y-4">
          <div>
            <label className="block text-xs font-medium text-slate-300 mb-1.5" htmlFor="reg-otp">
              6-Digit Verification Code
            </label>
            <input
              id="reg-otp"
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
              Code expires in 5 minutes (maximum 5 attempts).
            </p>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="flex w-full items-center justify-center gap-2 rounded-lg bg-cyber-cyan px-4 py-2.5 text-sm font-semibold text-navy-950 hover:bg-cyan-300 disabled:opacity-50 transition-colors"
          >
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            Verify &amp; Create Account
          </button>

          <div className="flex items-center justify-between text-xs pt-1">
            <button
              type="button"
              onClick={() => setStep("details")}
              className="text-slate-400 hover:text-white"
            >
              Change details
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

      <p className="mt-6 text-center text-sm text-slate-400">
        Already have an account?{" "}
        <Link to="/login" className="text-cyber-cyan font-medium hover:underline">
          Sign in
        </Link>
      </p>
    </AuthLayout>
  );
}
