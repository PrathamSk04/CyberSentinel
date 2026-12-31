import { ShieldCheck } from "lucide-react";
import type { ReactNode } from "react";
import { Link } from "react-router-dom";

interface AuthLayoutProps {
  title: string;
  subtitle: string;
  children: ReactNode;
}

export function AuthLayout({ title, subtitle, children }: AuthLayoutProps) {
  return (
    <div className="flex min-h-screen flex-col items-center justify-center bg-navy-950 px-4 py-10">
      <Link to="/login" className="mb-6 flex items-center gap-3">
        <div className="flex h-10 w-10 items-center justify-center rounded-xl bg-cyber-cyan/15 border border-cyber-cyan/40 text-cyber-cyan">
          <ShieldCheck className="h-6 w-6" />
        </div>
        <div>
          <p className="text-lg font-bold tracking-wide text-white leading-tight">
            CyberSentinel
          </p>
          <p className="text-[11px] text-slate-400">
            AI Threat Detection &amp; Intelligence
          </p>
        </div>
      </Link>

      <div className="cs-card w-full max-w-md p-6 sm:p-8 shadow-2xl">
        <h1 className="text-xl font-semibold text-white">{title}</h1>
        <p className="mt-1 text-sm text-slate-400">{subtitle}</p>
        <div className="mt-6">{children}</div>
      </div>

      <p className="mt-6 text-center text-xs text-slate-500 max-w-sm">
        Protected by Argon2id password hashing, HttpOnly sessions, CSRF tokens, and two-step Gmail OTP verification.
      </p>
    </div>
  );
}
