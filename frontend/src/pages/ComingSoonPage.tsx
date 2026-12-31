import { Clock } from "lucide-react";

interface ComingSoonPageProps {
  title: string;
  phase: string;
  description: string;
}

export function ComingSoonPage({ title, phase, description }: ComingSoonPageProps) {
  return (
    <div className="cs-card p-8 max-w-2xl">
      <div className="inline-flex items-center gap-2 rounded-full border border-cyber-blue/40 bg-cyber-blue/10 px-3 py-1 text-xs font-medium text-cyber-cyan">
        <Clock className="h-3.5 w-3.5" />
        Scheduled for {phase}
      </div>
      <h1 className="mt-4 text-xl font-semibold text-white">{title}</h1>
      <p className="mt-2 text-sm text-slate-400 leading-relaxed">{description}</p>
      <p className="mt-4 text-xs text-slate-500">
        This page intentionally displays no mock data or placeholder results.
      </p>
    </div>
  );
}
