import { useRef, useEffect, useState } from "react";
import { useModalFocus } from "../useModalFocus";
import { api, asApiError, EntryDetail, EntryVersion, visibleTags } from "../api";

type Field = EntryVersion["changed"][number];
import { ClockIcon, CopyIcon, EyeIcon, EyeOffIcon } from "./Icons";

const FIELD_LABELS: Record<Field, string> = {
  title: "Title",
  username: "User name",
  password: "Password",
  url: "URL",
  notes: "Notes",
  tags: "Tags",
};
const REVEAL_SECONDS = 30;

interface Props {
  entry: EntryDetail;
  onClose: () => void;
  /** Called after a copy, with the seconds until the clipboard clears (0 = never). */
  onCopied: (what: string, secs: number) => void;
  onError: (e: unknown) => void;
}

/** Read-only list of an entry's previous versions. Nothing here changes the vault. */
export default function HistoryDialog({ entry, onClose, onCopied, onError }: Props) {
  const modalRef = useRef<HTMLDivElement>(null);
  useModalFocus(modalRef);
  const [versions, setVersions] = useState<EntryVersion[] | null>(null);
  const [sel, setSel] = useState(0);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api
      .getHistory(entry.id)
      .then(setVersions)
      .catch((e) => setError(asApiError(e).message));
  }, [entry.id]);

  useEffect(() => {
    const k = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
      if (!versions?.length) return;
      if (e.key === "ArrowDown") setSel((s) => Math.min(versions.length - 1, s + 1));
      if (e.key === "ArrowUp") setSel((s) => Math.max(0, s - 1));
    };
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose, versions]);

  // Hide a shown password when switching versions, and after 30 s.
  useEffect(() => setRevealed(null), [sel]);
  useEffect(() => {
    if (revealed === null) return;
    const t = setTimeout(() => setRevealed(null), REVEAL_SECONDS * 1000);
    return () => clearTimeout(t);
  }, [revealed]);

  const v = versions?.[sel];

  async function toggleReveal() {
    if (!v) return;
    if (revealed !== null) return setRevealed(null);
    try {
      setRevealed(await api.revealHistoryPassword(entry.id, v.index));
    } catch (e) {
      onError(e);
    }
  }

  async function copyPassword() {
    if (!v) return;
    try {
      onCopied("Old password", await api.copyHistoryPassword(entry.id, v.index));
    } catch (e) {
      onError(e);
    }
  }

  const changed = (f: Field) => !!v?.changed.includes(f);
  const cls = (f: Field) => `hv-row ${changed(f) ? "changed" : ""}`;
  const none = <span className="muted">None</span>;

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div
        className="modal history-modal" ref={modalRef} tabIndex={-1}
        role="dialog"
        aria-modal="true"
        aria-label="Entry history"
        onMouseDown={(e) => e.stopPropagation()}
      >
        <div className="modal-head">
          <div className="logo-badge">
            <ClockIcon size={20} />
          </div>
          <div>
            <h2>History of "{entry.title || "(untitled)"}"</h2>
            <div className="muted">Previous versions are shown read-only. Nothing here changes the vault.</div>
          </div>
        </div>

        {error && <div className="error">{error}</div>}
        {versions && versions.length === 0 && <div className="empty muted">No previous versions yet. A version is kept each time you save a change.</div>}

        {versions && versions.length > 0 && v && (
          <div className="history-body">
            <ul className="history-list" role="listbox" aria-label="Versions">
              {versions.map((h, i) => (
                <li
                  key={h.index}
                  role="option"
                  aria-selected={i === sel}
                  className={i === sel ? "selected" : ""}
                  onClick={() => setSel(i)}
                >
                  <div className="hv-date">{fmt(h.modified)}</div>
                  <div className="hv-changed">
                    {h.changed.length ? `Then changed: ${h.changed.map((f) => FIELD_LABELS[f].toLowerCase()).join(", ")}` : "No field changes"}
                  </div>
                </li>
              ))}
            </ul>

            <div className="history-view">
              <div className="muted small hv-caption">
                Version saved {fmt(v.modified)}. Highlighted fields were changed in the next version.
              </div>
              <div className={cls("title")}>
                <span className="field-name">Title</span>
                <span className="value">{v.title || none}</span>
              </div>
              <div className={cls("username")}>
                <span className="field-name">User name</span>
                <span className="value">{v.username || none}</span>
              </div>
              <div className={cls("password")}>
                <span className="field-name">Password</span>
                {v.hasPassword ? (
                  <>
                    <span className={`value mono ${revealed === null ? "masked" : ""}`}>{revealed ?? "\u2022".repeat(12)}</span>
                    <span className="field-actions">
                      <button
                        className="icon-btn"
                        onClick={toggleReveal}
                        title={revealed === null ? "Show password (hides after 30s)" : "Hide password"}
                      >
                        {revealed === null ? <EyeIcon size={17} /> : <EyeOffIcon size={17} />}
                      </button>
                      <button className="icon-btn" onClick={copyPassword} title="Copy this old password">
                        <CopyIcon size={17} />
                      </button>
                    </span>
                  </>
                ) : (
                  none
                )}
              </div>
              <div className={cls("url")}>
                <span className="field-name">URL</span>
                <span className="value">{v.url || none}</span>
              </div>
              <div className={cls("tags")}>
                <span className="field-name">Tags</span>
                {visibleTags(v.tags).length ? (
                  <span className="tags">
                    {visibleTags(v.tags).map((t) => (
                      <span key={t} className="tag">
                        {t}
                      </span>
                    ))}
                  </span>
                ) : (
                  none
                )}
              </div>
              <div className={cls("notes")}>
                <span className="field-name">Notes</span>
                {v.notes ? <pre className="notes">{v.notes}</pre> : none}
              </div>
            </div>
          </div>
        )}

        <div className="modal-actions">
          <button className="btn primary" onClick={onClose} autoFocus>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

function fmt(secs: number | null): string {
  if (!secs) return "Unknown date";
  return new Date(secs * 1000).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });
}