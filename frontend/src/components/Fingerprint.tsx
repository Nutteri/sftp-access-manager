import { useState, type ReactElement } from "react";
import "./fingerprint.css";

export function Fingerprint({value}: {value:string}): ReactElement {
  const [expanded, setExpanded] = useState(false);
  const [feedback, setFeedback] = useState("");
  const prefix = value.startsWith("SHA256:") ? 7 : 0;
  const long = value.length > prefix + 18;
  async function copy(): Promise<void> {
    try {
      await navigator.clipboard.writeText(value);
      setFeedback("Copied");
    } catch {
      setExpanded(true);
      setFeedback("Select and copy the full fingerprint.");
    }
  }
  return <span className="key-fingerprint">
    <code>{long && !expanded ? value.slice(0,prefix+10)+"…"+value.slice(-8) : value}</code>
    {long && <button type="button" aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>
      {expanded ? "Shorten" : "Show full fingerprint"}
    </button>}
    <button type="button" aria-label="Copy full fingerprint" onClick={() => void copy()}>Copy</button>
    {feedback && <span role="status">{feedback}</span>}
  </span>;
}

export function KeyFingerprints({parameters}: {parameters:Record<string,unknown>}): ReactElement | null {
  const keys: unknown[] = Array.isArray(parameters.desired_keys) ? parameters.desired_keys : [parameters];
  const values = keys.flatMap(key => key && typeof key === "object" && "fingerprint" in key &&
    typeof key.fingerprint === "string" ? [key.fingerprint] : []);
  if (!values.length) return null;
  return <div className="key-identities">{values.map((value,i) =>
    <Fingerprint key={value+i} value={value}/>)}</div>;
}
