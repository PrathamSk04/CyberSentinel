import type { ReactNode } from "react";

import type { EvidenceItem } from "../../types/scan";

interface HighlightedTextProps {
  text: string;
  evidence: EvidenceItem[];
  field: "message" | "subject";
  activeId: string | null;
  onSelect: (id: string) => void;
}

function severityClasses(severity: EvidenceItem["severity"], isActive: boolean): string {
  const ring = isActive ? "ring-2 ring-cyber-cyan ring-offset-1 ring-offset-navy-900" : "";
  if (severity === "high") {
    return `bg-risk-scam/25 text-red-100 border-b-2 border-risk-scam ${ring}`;
  }
  if (severity === "medium") {
    return `bg-risk-suspicious/25 text-amber-100 border-b-2 border-risk-suspicious ${ring}`;
  }
  return `bg-cyber-blue/20 text-cyan-100 border-b-2 border-cyber-blue ${ring}`;
}

/**
 * Safely highlights exact character spans returned by the backend detection engine.
 * Never uses dangerouslySetInnerHTML and never invents phrases outside actual evidence.
 */
export function HighlightedText({
  text,
  evidence,
  field,
  activeId,
  onSelect,
}: HighlightedTextProps) {
  const spans = evidence
    .filter(
      (e): e is EvidenceItem & { start: number; end: number } =>
        e.field === field &&
        typeof e.start === "number" &&
        typeof e.end === "number" &&
        e.start >= 0 &&
        e.end <= text.length &&
        e.end > e.start
    )
    .sort((a, b) => a.start - b.start || b.end - a.end);

  if (spans.length === 0) {
    return <span className="whitespace-pre-wrap break-words">{text}</span>;
  }

  const parts: ReactNode[] = [];
  let cursor = 0;

  for (const span of spans) {
    if (span.start < cursor) {
      // Skip overlapping span to keep highlight rendering deterministic
      continue;
    }
    if (span.start > cursor) {
      parts.push(
        <span key={`txt-${cursor}`}>{text.slice(cursor, span.start)}</span>
      );
    }
    const isActive = activeId === span.id;
    parts.push(
      <button
        key={span.id}
        type="button"
        onClick={() => onSelect(span.id)}
        title={span.title}
        className={`inline rounded px-1 py-0.5 text-left transition-all cursor-pointer ${severityClasses(
          span.severity,
          isActive
        )}`}
      >
        {text.slice(span.start, span.end)}
      </button>
    );
    cursor = span.end;
  }

  if (cursor < text.length) {
    parts.push(<span key={`txt-${cursor}`}>{text.slice(cursor)}</span>);
  }

  return <div className="whitespace-pre-wrap break-words leading-relaxed">{parts}</div>;
}
