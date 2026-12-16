"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

export default function CopyText({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      onClick={async () => {
        try {
          await navigator.clipboard.writeText(text);
          setCopied(true);
          setTimeout(() => setCopied(false), 1500);
        } catch {
          setCopied(false);
        }
      }}
      className="group flex w-full items-center gap-2 rounded-xl border border-line bg-panel px-3 py-2 text-left font-mono text-xs text-ink hover:border-line-2"
      aria-label={label}
    >
      <span className="min-w-0 flex-1 truncate">{text}</span>
      <span className="inline-flex shrink-0 items-center gap-1 font-sans text-muted group-hover:text-ink">
        {copied ? <Check className="h-3.5 w-3.5 text-mint-ink" aria-hidden /> : <Copy className="h-3.5 w-3.5" aria-hidden />}
        {copied ? "Copied" : "Copy"}
      </span>
    </button>
  );
}
