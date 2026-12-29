import { Check, Copy } from "lucide-react";
import { useEffect, useState, type ReactNode } from "react";

export function useCopy() {
  const [state, setState] = useState<"idle" | "copied" | "failed">("idle");
  useEffect(() => {
    if (state !== "copied") return;
    const timer = window.setTimeout(() => setState("idle"), 2000);
    return () => window.clearTimeout(timer);
  }, [state]);

  async function copy(value: string) {
    try {
      await navigator.clipboard.writeText(value);
      setState("copied");
    } catch {
      setState("failed");
    }
  }
  return { copy, state };
}

export function Credential({ label, detail, value }: { label: string; detail?: ReactNode; value: string }) {
  const { copy, state } = useCopy();
  return <div>
    <div className="credential-row">
      <label>
        <span>{label}{detail && <> · {detail}</>}</span>
        <input readOnly type="text" value={value} aria-label={label} onFocus={event => event.currentTarget.select()} />
      </label>
      <button type="button" className="credential-copy" onClick={() => copy(value)} aria-label={`Copy ${label}`}>
        {state === "copied" ? <Check aria-hidden="true" /> : <Copy aria-hidden="true" />}
      </button>
    </div>
    {state === "copied" && <span className="sr-only" role="status">{label} copied.</span>}
    {state === "failed" && <p className="created-footnote" role="alert">Clipboard unavailable. Select the {label.toLowerCase()} above and copy it manually.</p>}
  </div>;
}
