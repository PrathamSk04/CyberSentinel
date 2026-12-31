import { useState } from "react";
import { CheckCircle2, Globe, Loader2, LogOut, ShieldCheck, Trash2, User } from "lucide-react";
import { useNavigate } from "react-router-dom";

import { useAuth } from "../contexts/AuthContext";
import { extractApiError } from "../services/api";
import { updateLanguagePreference } from "../services/authApi";
import type { LanguageCode } from "../types/auth";

const languageOptions: Array<{ code: LanguageCode; label: string }> = [
  { code: "en", label: "English" },
  { code: "hi", label: "Hindi (हिन्दी)" },
  { code: "mr", label: "Marathi (मराठी)" },
];

export function ProfilePage() {
  const { user, setUser, logout } = useAuth();
  const navigate = useNavigate();
  const [savingLang, setSavingLang] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  if (!user) return null;

  const handleLanguageChange = async (code: LanguageCode) => {
    setError(null);
    setStatusMsg(null);
    setSavingLang(true);
    try {
      const updated = await updateLanguagePreference(code);
      setUser(updated);
      setStatusMsg("Preferred language saved and applied across the interface and OTP emails.");
    } catch (err) {
      setError(extractApiError(err));
    } finally {
      setSavingLang(false);
    }
  };

  const handleLogout = async () => {
    await logout();
    navigate("/login", { replace: true });
  };

  return (
    <div className="space-y-6 max-w-3xl">
      <div>
        <h1 className="text-2xl font-semibold text-white">Profile &amp; Security</h1>
        <p className="mt-1 text-sm text-slate-400">
          Verified account details, sign-in methods, and data retention policy.
        </p>
      </div>

      {statusMsg && (
        <div className="rounded-lg border border-risk-safe/40 bg-risk-safe/10 px-4 py-2.5 text-sm text-emerald-200">
          {statusMsg}
        </div>
      )}
      {error && (
        <div className="rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-4 py-2.5 text-sm text-red-200">
          {error}
        </div>
      )}

      <div className="cs-card p-6 space-y-5">
        <div className="flex items-center gap-4">
          <div className="flex h-12 w-12 items-center justify-center rounded-xl bg-cyber-cyan/15 border border-cyber-cyan/40 text-cyber-cyan">
            <User className="h-6 w-6" />
          </div>
          <div>
            <h2 className="text-lg font-semibold text-white">{user.full_name}</h2>
            <p className="text-sm text-slate-400 font-mono">@{user.username}</p>
          </div>
          <span className="ml-auto inline-flex items-center gap-1 rounded-full border border-risk-safe/40 bg-risk-safe/10 px-3 py-1 text-xs font-medium text-risk-safe">
            <CheckCircle2 className="h-3.5 w-3.5" />
            Verified
          </span>
        </div>

        <div className="grid gap-4 sm:grid-cols-2 border-t border-navy-600/60 pt-5 text-sm">
          <div>
            <p className="text-xs text-slate-500 uppercase tracking-wider">Gmail Address</p>
            <p className="mt-1 text-slate-200 font-mono">{user.email}</p>
          </div>
          <div>
            <p className="text-xs text-slate-500 uppercase tracking-wider">Member Since</p>
            <p className="mt-1 text-slate-200">
              {new Date(user.created_at).toLocaleDateString()}
            </p>
          </div>
          <div>
            <p className="text-xs text-slate-500 uppercase tracking-wider">Sign-In Methods</p>
            <div className="mt-1.5 flex flex-wrap gap-2">
              {user.has_password && (
                <span className="rounded-md bg-navy-900 border border-navy-600 px-2.5 py-0.5 text-xs text-slate-200">
                  Password
                </span>
              )}
              {user.has_google && (
                <span className="rounded-md bg-navy-900 border border-cyber-blue/40 px-2.5 py-0.5 text-xs text-cyan-200">
                  Google + CyberSentinel OTP
                </span>
              )}
            </div>
          </div>
          <div>
            <p className="text-xs text-slate-500 uppercase tracking-wider">Session Protection</p>
            <p className="mt-1 inline-flex items-center gap-1.5 text-xs text-slate-300">
              <ShieldCheck className="h-3.5 w-3.5 text-cyber-cyan" />
              HttpOnly cookie + CSRF double-submit
            </p>
          </div>
        </div>
      </div>

      <div className="cs-card p-6 space-y-3">
        <div className="flex items-center gap-2 text-white font-medium">
          <Globe className="h-4 w-4 text-cyber-cyan" />
          Preferred Language
          {savingLang && <Loader2 className="h-3.5 w-3.5 animate-spin text-cyber-cyan" />}
        </div>
        <p className="text-xs text-slate-400">
          Used immediately for OTP emails, interface labels, and explanation panels. (Note: the optional ML classifier is validated only on English datasets.)
        </p>
        <div className="flex flex-wrap gap-2 pt-1">
          {languageOptions.map((opt) => (
            <button
              key={opt.code}
              type="button"
              disabled={savingLang}
              onClick={() => void handleLanguageChange(opt.code)}
              className={
                user.preferred_language === opt.code
                  ? "rounded-lg border border-cyber-cyan bg-cyber-cyan/15 px-3.5 py-2 text-xs font-medium text-cyber-cyan"
                  : "rounded-lg border border-navy-600 bg-navy-900 px-3.5 py-2 text-xs text-slate-300 hover:border-navy-500"
              }
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      <div className="cs-card p-6 space-y-2">
        <div className="flex items-center gap-2 text-white font-medium">
          <Trash2 className="h-4 w-4 text-cyber-blue" />
          Scan History Storage &amp; Retention Policy
        </div>
        <p className="text-xs text-slate-400 leading-relaxed">
          Only successfully completed scans are saved to your private MongoDB history. Uploaded QR
          images are decoded in memory and never stored. You can delete individual scans at any
          time, and retention is configured for{" "}
          <span className="font-mono text-slate-200">{user.scan_retention_days} days</span>.
        </p>
      </div>

      <div>
        <button
          type="button"
          onClick={() => void handleLogout()}
          className="inline-flex items-center gap-2 rounded-lg border border-risk-scam/40 bg-risk-scam/10 px-4 py-2 text-sm font-medium text-red-200 hover:bg-risk-scam/20 transition-colors"
        >
          <LogOut className="h-4 w-4" />
          Sign Out
        </button>
      </div>
    </div>
  );
}
