import { Globe } from "lucide-react";

import type { UrlComponents } from "../../types/scan";

export function UrlAnatomyCard({ components }: { components: UrlComponents }) {
  const parts = [
    {
      label: "Scheme",
      value: `${components.scheme}://`,
      warn: !components.is_https,
    },
    ...(components.userinfo
      ? [{ label: "Userinfo (@ trick)", value: `${components.userinfo}@`, warn: true }]
      : []),
    ...(components.subdomain
      ? [{ label: "Subdomain", value: `${components.subdomain}.`, warn: components.subdomain.split(".").length >= 3 }]
      : []),
    {
      label: "Registrable Domain (Real Owner)",
      value: components.registrable_domain || components.host,
      warn: components.is_ip_host,
      highlight: true,
    },
    ...(components.port !== null && components.port !== undefined
      ? [{ label: "Port", value: `:${components.port}`, warn: components.port !== 80 && components.port !== 443 }]
      : []),
    ...(components.path && components.path !== "/"
      ? [{ label: "Path", value: components.path, warn: false }]
      : []),
    ...(components.query ? [{ label: "Query", value: `?${components.query}`, warn: false }] : []),
  ];

  return (
    <div className="cs-card p-5 space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-sm font-semibold text-white">
          <Globe className="h-4 w-4 text-cyber-cyan" />
          URL Anatomy Breakdown
        </div>
        <span className="text-[11px] text-slate-400">
          Parsed locally — never visited
        </span>
      </div>

      {/* Inline color-coded preview */}
      <div className="rounded-lg bg-navy-900 border border-navy-600 p-3 font-mono text-xs break-all flex flex-wrap items-center gap-y-1">
        {parts.map((p) => (
          <span
            key={p.label}
            title={p.label}
            className={
              p.warn
                ? "bg-risk-scam/20 text-red-200 px-1 rounded"
                : p.highlight
                  ? "bg-cyber-cyan/20 text-cyber-cyan font-semibold px-1 rounded border border-cyber-cyan/40"
                  : "text-slate-300"
            }
          >
            {p.value}
          </span>
        ))}
      </div>

      {/* Structured table */}
      <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3 text-xs">
        {parts.map((p) => (
          <div
            key={p.label}
            className="rounded-lg bg-navy-900/70 border border-navy-700 px-3 py-2"
          >
            <p className="text-[10px] uppercase tracking-wider text-slate-500">{p.label}</p>
            <p
              className={`mt-0.5 font-mono break-all ${
                p.warn
                  ? "text-red-300"
                  : p.highlight
                    ? "text-cyber-cyan font-semibold"
                    : "text-slate-200"
              }`}
            >
              {p.value}
            </p>
          </div>
        ))}
      </div>
    </div>
  );
}
