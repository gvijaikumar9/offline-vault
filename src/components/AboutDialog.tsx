import { useRef, useEffect, useState } from "react";
import { useModalFocus } from "../useModalFocus";
import { api } from "../api";
import { checkNow, useAppMeta } from "../appMeta";
import { ShieldIcon } from "./Icons";

const SHORTCUTS: [string, string][] = [
  ["Ctrl+F", "Search"],
  ["Ctrl+N", "New entry"],
  ["Ctrl+E", "Edit entry"],
  ["Ctrl+D", "Duplicate entry"],
  ["Del", "Move to Recycle Bin"],
  ["Ctrl+C", "Copy password"],
  ["Ctrl+B", "Copy user name"],
  ["Ctrl+S", "Save (in the form)"],
  ["Ctrl+L", "Lock"],
  ["↑ / ↓", "Move through the list"],
];

export default function AboutDialog({ onClose }: { onClose: () => void }) {
  const modalRef = useRef<HTMLDivElement>(null);
  useModalFocus(modalRef);
  const { info, update } = useAppMeta();
  const [checking, setChecking] = useState(false);
  const [result, setResult] = useState<string | null>(null);

  async function check() {
    setChecking(true);
    setResult(null);
    try {
      const u = await checkNow();
      setResult(u.newer ? null : `You have the latest version (${u.current}).`);
    } catch (e) {
      setResult(e && typeof e === "object" && "message" in e ? String((e as { message: unknown }).message) : String(e));
    } finally {
      setChecking(false);
    }
  }

  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal" ref={modalRef} tabIndex={-1} role="dialog" aria-modal="true" aria-label="About" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="logo-badge">
            <ShieldIcon size={20} />
          </div>
          <div>
            <h2>Offline Vault</h2>
            <div className="muted">
              Version {info?.version ?? "..."}
              {info?.portable && " · portable"}
            </div>
          </div>
        </div>

        <h3>How your data is protected</h3>
        <ul className="about-list">
          <li>
            Works fully offline. The only network request is the optional update check (off unless you turn it on in
            Settings, or click Check for updates), which asks GitHub for the latest version number and sends nothing from
            your vault.
          </li>
          <li>Vaults are KeePass KDBX 4 files: Argon2id key derivation, ChaCha20 encryption, authenticated.</li>
          <li>The master key lives only in the Rust core and is wiped from memory when the vault locks.</li>
          <li>Copied passwords skip clipboard history and are cleared automatically.</li>
          <li>Every save is verified before it replaces the file, and backups are kept beside it.</li>
        </ul>

        <h3>Keyboard shortcuts</h3>
        <dl className="shortcuts">
          {SHORTCUTS.map(([k, v]) => (
            <div key={k}>
              <dt>
                <kbd>{k}</kbd>
              </dt>
              <dd>{v}</dd>
            </div>
          ))}
        </dl>

        <h3>Updates</h3>
        <div className="about-update">
          {update ? (
            <>
              <span>
                Version <strong>{update.latest}</strong> is available{info?.portable ? " (download the portable .zip)" : ""}.
              </span>
              <button className="btn primary" onClick={() => api.openReleasePage(update.url).catch(() => {})}>
                Open release page
              </button>
            </>
          ) : (
            <>
              <span className="muted">{result ?? "Checks GitHub once, when you click."}</span>
              <button className="btn" onClick={check} disabled={checking}>
                {checking ? "Checking..." : "Check for updates"}
              </button>
            </>
          )}
        </div>

        <div className="modal-actions">
          <button className="btn primary" onClick={onClose} autoFocus>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}