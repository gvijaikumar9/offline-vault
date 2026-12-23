import { useRef, useEffect, useId, useState } from "react";
import { useModalFocus } from "../useModalFocus";
import { api, asApiError, ExportFormat, ImportPreview } from "../api";
import { SwapIcon } from "./Icons";

const EXPORT_FORMATS: [ExportFormat, string, string][] = [
  ["keepassxc", "KeePassXC / Offline Vault", "Opens in KeePassXC and re-imports here. Keeps tags and one-time-code setup."],
  ["bitwarden", "Bitwarden", "For importing into Bitwarden (and most other managers)."],
  ["chrome", "Chrome / Edge", "For a browser's \"Import passwords\". Only title, site, user name, password and notes."],
];
const PREVIEW_ROWS = 200;

interface Props {
  readOnly: boolean;
  onClose: () => void;
  onImported: (added: number) => void;
  onToast: (text: string) => void;
}

export default function TransferDialog({ readOnly, onClose, onImported, onToast }: Props) {
  const modalRef = useRef<HTMLDivElement>(null);
  useModalFocus(modalRef);
  const [tab, setTab] = useState<"import" | "export">(readOnly ? "export" : "import");
  const [preview, setPreview] = useState<ImportPreview | null>(null);
  const [skipDupes, setSkipDupes] = useState(true);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [format, setFormat] = useState<ExportFormat>("keepassxc");
  const [understood, setUnderstood] = useState(false);
  const [exported, setExported] = useState<{ count: number; path: string } | null>(null);
  const [master, setMaster] = useState("");
  const masterId = useId();

  // Drop any parsed import rows (held in Rust) when the dialog goes away.
  useEffect(() => () => void api.importCancel().catch(() => {}), []);

  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && !busy && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose, busy]);

  async function chooseImport() {
    setError(null);
    setBusy(true);
    try {
      const picked = await api.pickImportFile();
      if (!picked) return;
      setPreview(await api.importPreview(picked));
    } catch (e) {
      setPreview(null);
      setError(asApiError(e).message);
    } finally {
      setBusy(false);
    }
  }

  async function doImport() {
    setBusy(true);
    setError(null);
    try {
      const r = await api.importCommit(skipDupes);
      onImported(r.added);
      onToast(
        `Imported ${r.added} entr${r.added === 1 ? "y" : "ies"}` +
          (r.skippedDuplicates ? `, skipped ${r.skippedDuplicates} already in the vault` : ""),
      );
      onClose();
    } catch (e) {
      setError(asApiError(e).message);
      setBusy(false);
    }
  }

  async function doExport() {
    setError(null);
    setBusy(true);
    try {
      const path = await api.pickExportFile(format);
      if (!path) return;
      setExported({ count: await api.exportCsv(path, format, master), path });
      setMaster("");
    } catch (e) {
      const ae = asApiError(e);
      if (ae.kind === "wrong_password") setMaster("");
      setError(ae.message);
    } finally {
      setBusy(false);
    }
  }

  const toAdd = preview ? preview.rows.length - (skipDupes ? preview.duplicates : 0) : 0;

  return (
    <div className="modal-backdrop" onMouseDown={() => !busy && onClose()}>
      <div className="modal transfer-modal" ref={modalRef} tabIndex={-1} role="dialog" aria-modal="true" aria-label="Import and export" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="logo-badge">
            <SwapIcon size={20} />
          </div>
          <div>
            <h2>Import &amp; export</h2>
            <div className="muted">Move passwords in from another manager, or out as a CSV file.</div>
          </div>
        </div>

        <div className="segmented tabs" role="tablist">
          <button role="tab" aria-selected={tab === "import"} className={tab === "import" ? "on" : ""} onClick={() => setTab("import")} disabled={readOnly || busy}>
            Import
          </button>
          <button role="tab" aria-selected={tab === "export"} className={tab === "export" ? "on" : ""} onClick={() => setTab("export")} disabled={busy}>
            Export
          </button>
        </div>

        {tab === "import" && (
          <div className="transfer-section">
            {!preview ? (
              <>
                <p>
                  Export a CSV file from your old password manager, then choose it here. Supported:{" "}
                  <strong>Bitwarden</strong>, <strong>1Password</strong>, <strong>Chrome / Edge</strong> and{" "}
                  <strong>KeePassXC</strong>. The format is detected from the file.
                </p>
                <p className="muted small">
                  Folders become tags, and favorites stay favorites. One-time-code (TOTP) setups are kept in the
                  KeePassXC field (this app doesn't show codes yet). Nothing is added until you confirm.
                </p>
                <button className="btn primary" onClick={chooseImport} disabled={busy}>
                  {busy ? "Reading..." : "Choose CSV file..."}
                </button>
              </>
            ) : (
              <>
                <div className="import-summary">
                  <strong>{preview.format}</strong> file · {preview.rows.length} entr{preview.rows.length === 1 ? "y" : "ies"}
                  {preview.duplicates > 0 && ` · ${preview.duplicates} already in the vault`}
                  {preview.skipped > 0 && ` · ${preview.skipped} row${preview.skipped === 1 ? "" : "s"} with nothing to import (cards, identities or blank)`}
                </div>
                <div className="import-table-wrap">
                  <table className="import-table">
                    <thead>
                      <tr>
                        <th>Title</th>
                        <th>User name</th>
                        <th>Site</th>
                        <th></th>
                      </tr>
                    </thead>
                    <tbody>
                      {preview.rows.slice(0, PREVIEW_ROWS).map((r, i) => (
                        <tr key={i} className={r.duplicate && skipDupes ? "skip" : ""}>
                          <td>{r.title}</td>
                          <td>{r.username || <span className="muted">none</span>}</td>
                          <td className="muted">{r.url}</td>
                          <td>
                            {r.duplicate && <span className="issue">{skipDupes ? "Skipped: exists" : "Exists"}</span>}
                            {!r.hasPassword && <span className="issue issue-empty">No password</span>}
                          </td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                  {preview.rows.length > PREVIEW_ROWS && (
                    <div className="muted small table-more">...and {preview.rows.length - PREVIEW_ROWS} more</div>
                  )}
                </div>
                {preview.duplicates > 0 && (
                  <label className="check">
                    <input type="checkbox" checked={skipDupes} onChange={(e) => setSkipDupes(e.target.checked)} /> Skip{" "}
                    {preview.duplicates} entr{preview.duplicates === 1 ? "y" : "ies"} that already exist (same user name and
                    title or site)
                  </label>
                )}
                <p className="warn-text">
                  After importing, delete the CSV file: it holds your passwords unencrypted. Also empty your system's
                  recycle bin / trash.
                </p>
                <div className="form-actions">
                  <button className="btn primary" onClick={doImport} disabled={busy || toAdd === 0}>
                    {busy ? "Importing..." : `Import ${toAdd} entr${toAdd === 1 ? "y" : "ies"}`}
                  </button>
                  <button
                    className="btn"
                    onClick={() => {
                      setPreview(null);
                      api.importCancel().catch(() => {});
                    }}
                    disabled={busy}
                  >
                    Choose another file
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        {tab === "export" && (
          <div className="transfer-section">
            {exported ? (
              <>
                <p>
                  Exported <strong>{exported.count}</strong> entr{exported.count === 1 ? "y" : "ies"} to
                  <br />
                  <span className="mono small">{exported.path}</span>
                </p>
                <p className="warn-text">
                  This file is not encrypted. Import it where you need it, then delete it (and empty the trash).
                </p>
                <div className="form-actions">
                  <button className="btn" onClick={() => setExported(null)}>
                    Export again
                  </button>
                </div>
              </>
            ) : (
              <>
                <div className="export-formats" role="radiogroup" aria-label="Format">
                  {EXPORT_FORMATS.map(([k, label, hint]) => (
                    <label key={k} className={`export-format ${format === k ? "on" : ""}`}>
                      <input type="radio" name="fmt" checked={format === k} onChange={() => setFormat(k)} />
                      <span>
                        <strong>{label}</strong>
                        <span className="muted small">{hint}</span>
                      </span>
                    </label>
                  ))}
                </div>
                <div className="export-warning" role="alert">
                  <strong>The CSV file is not encrypted.</strong> Anyone or any program that can read the file can read
                  every password in it, and cloud sync or backups may copy it. Entries in the Recycle Bin and previous
                  versions are not exported.
                </div>
                <label className="check">
                  <input type="checkbox" checked={understood} onChange={(e) => setUnderstood(e.target.checked)} /> I
                  understand: my passwords will be saved in a plain text file
                </label>
                <label className="field-label" htmlFor={masterId}>
                  Master password (required to export)
                </label>
                <input
                  id={masterId}
                  className="input"
                  type="password"
                  value={master}
                  autoComplete="off"
                  spellCheck={false}
                  onChange={(e) => setMaster(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && understood && master && !busy && doExport()}
                  disabled={busy}
                />
                <div className="form-actions">
                  <button className="btn primary" onClick={doExport} disabled={!understood || !master || busy}>
                    {busy ? "Exporting..." : "Export..."}
                  </button>
                </div>
              </>
            )}
          </div>
        )}

        {error && <div className="error">{error}</div>}

        <div className="modal-actions">
          <button className="btn" onClick={onClose} disabled={busy}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}