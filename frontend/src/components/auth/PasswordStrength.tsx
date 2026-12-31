import { Check, X } from "lucide-react";

import { checkPassword } from "../../utils/validation";

export function PasswordStrength({ password }: { password: string }) {
  if (!password) return null;
  const c = checkPassword(password);
  const rules = [
    { ok: c.length, label: "8–64 chars" },
    { ok: c.upper, label: "Uppercase" },
    { ok: c.lower, label: "Lowercase" },
    { ok: c.digit, label: "Number" },
    { ok: c.special, label: "Special char" },
  ];

  return (
    <div className="mt-2 grid grid-cols-2 sm:grid-cols-3 gap-1.5">
      {rules.map((rule) => (
        <div
          key={rule.label}
          className={`flex items-center gap-1 text-[11px] ${
            rule.ok ? "text-risk-safe" : "text-slate-500"
          }`}
        >
          {rule.ok ? <Check className="h-3 w-3" /> : <X className="h-3 w-3" />}
          <span>{rule.label}</span>
        </div>
      ))}
    </div>
  );
}
