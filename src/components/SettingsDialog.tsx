import { useRef, FormEvent, useEffect, useId, useState } from "react";
import { useModalFocus } from "../useModalFocus";
import { api, AppSettings, asApiError, Theme } from "../api";
import { strength } from "../strength";
import { setTheme } from "../theme";
import { initAppMeta } from "../appMeta";
import { GearIcon, KeyIcon } from "./Icons";

const NEVER = 0;
const AUTO_LOCK = [1, 2, 5, 10, 15, 30, 60, 120, NEVER];
const CLIPBOARD = [10, 15, 20, 30, 45, 60, 90, 120, NEVER];
const THEMES: [Theme, string][] = [
  ["system", "System"],
  ["light", "Light"],
  ["dark", "Dark"],
];

/** Presets in order with "Never" last; keeps a saved value that isn't a preset selectable. */
function withValue(list: number[], v: number) {
  if (list.includes(v)) return list;
  const timed = [...list.filter((n) => n !== NEVER), v].sort((a, b) => a - b);
  return [...timed, NEVER];
}

const minutesLabel = (m: number) =>
  m === NEVER ? "Never" : m === 1 ? "1 minute" : m >= 60 ? `${m / 60} hour${m > 60 ? "s" : ""}` : `${m} minutes`;
const secondsLabel = (n: number) => (n === NEVER ? "Never" : `${n} seconds`);

interface Props {
  onClose: () => void;
  onChanged: () => void; // refresh status (status bar shows the timeouts)
}

/** Every change is saved right away, like VS Code's settings. */
export default function SettingsDialog({ onClose, onChanged }: Props) {
  const modalRef = useRef<HTMLDivElement>(null);
  useModalFocus(modalRef);
  const [s, setS] = useState<AppSettings | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState(false);
  const [pwOpen, setPwOpen] = useState(false);
  const [pwDone, setPwDone] = useState(false);

  useEffect(() => {
    api.getSettings().then(setS).catch((e) => setError(asApiError(e).message));
  }, []);

  useEffect(() => {
    const k = (e: KeyboardEvent) => e.key === "Escape" && onClose();
    window.addEventListener("keydown", k);
    return () => window.removeEventListener("keydown", k);
  }, [onClose]);

  async function update(patch: Partial<AppSettings>) {
    if (!s) return;
    const next = { ...s, ...patch };
    setS(next);
    if (patch.theme) setTheme(patch.theme);
    try {
      await api.setSettings(next);
      if (patch.checkUpdates) void initAppMeta(); // first weekly check runs now
      setError(null);
      setSaved(true);
      onChanged();
    } catch (e) {
      setError(asApiError(e).message);
    }
  }

  return (
    <div className="modal-backdrop" onMouseDown={onClose}>
      <div className="modal" ref={modalRef} tabIndex={-1} role="dialog" aria-modal="true" aria-label="Settings" onMouseDown={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <div className="logo-badge">
            <GearIcon size={20} />
          </div>
          <div>
            <h2>Settings</h2>
            <div className="muted">Changes are saved right away.</div>
          </div>
        </div>

        {s && (
          <div className="settings">
            <h3>Appearance</h3>
            <div className="setting">
              <div>
                <div className="setting-name">Theme</div>
                <div className="muted small">System follows your Windows / macOS setting.</div>
              </div>
              <div className="segmented" role="radiogroup" aria-label="Theme">
                {THEMES.map(([v, label]) => (
                  <button
                    key={v}
                    role="radio"
                    aria-checked={s.theme === v}
                    className={s.theme === v ? "on" : ""}
                    onClick={() => update({ theme: v })}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <h3>Updates</h3>
            <div className="setting">
              <div>
                <div className="setting-name">Check for updates automatically</div>
                <div className="muted small">
                  Once a week, asks GitHub for the latest version number. Nothing from your vault is sent. Off by default.
                </div>
              </div>
              <label className="switch">
                <input
                  type="checkbox"
                  checked={s.checkUpdates}
                  onChange={(e) => update({ checkUpdates: e.target.checked })}
                />
                <span>{s.checkUpdates ? "On" : "Off"}</span>
              </label>
            </div>

            <h3>Security</h3>
            <div className="setting">
              <div>
                <div className="setting-name">Lock after inactivity</div>
                <div className="muted small">
                  {s.autoLockMinutes === NEVER
                    ? "Off: the vault stays unlocked until you lock it or close the app."
                    : "The vault locks and the key is wiped from memory."}
                </div>
              </div>
              <select
                className="input select"
                aria-label="Lock after inactivity"
                value={s.autoLockMinutes}
                onChange={(e) => update({ autoLockMinutes: Number(e.target.value) })}
              >
                {withValue(AUTO_LOCK, s.autoLockMinutes).map((m) => (
                  <option key={m} value={m}>
                    {minutesLabel(m)}
                  </option>
                ))}
              </select>
            </div>
            <div className="setting">
              <div>
                <div className="setting-name">Clear clipboard after</div>
                <div className="muted small">
                  {s.clipboardClearSeconds === NEVER
                    ? "Off: copied values stay until replaced. Still cleared when the vault locks."
                    : "Only if it still holds what you copied from the vault."}
                </div>
              </div>
              <select
                className="input select"
                aria-label="Clear clipboard after"
                value={s.clipboardClearSeconds}
                onChange={(e) => update({ clipboardClearSeconds: Number(e.target.value) })}
              >
                {withValue(CLIPBOARD, s.clipboardClearSeconds).map((n) => (
                  <option key={n} value={n}>
                    {secondsLabel(n)}
                  </option>
                ))}
              </select>
            </div>
            <div className="setting">
              <div>
                <div className="setting-name">Master password</div>
                <div className="muted small">
                  {pwDone ? "Changed. Use the new password next time you unlock." : "Change the password that unlocks this vault."}
                </div>
              </div>
              {!pwOpen && (
                <button
                  className="btn"
                  onClick={() => {
                    setPwOpen(true);
                    setPwDone(false);
                  }}
                >
                  <KeyIcon /> Change...
                </button>
              )}
            </div>
            {pwOpen && (
              <ChangePasswordForm
                onCancel={() => setPwOpen(false)}
                onDone={() => {
                  setPwOpen(false);
                  setPwDone(true);
                }}
              />
            )}
          </div>
        )}

        {error && <div className="error">{error}</div>}

        <div className="modal-actions">
          {saved && !error && <span className="muted small saved-note">Saved</span>}
          <button className="btn primary" onClick={onClose} autoFocus={!pwOpen}>
            Close
          </button>
        </div>
      </div>
    </div>
  );
}

function ChangePasswordForm({ onCancel, onDone }: { onCancel: () => void; onDone: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const st = strength(next);
  const mismatch = repeat.length > 0 && repeat !== next;
  const canSave = !!current && st.level > 0 && next === repeat && !busy;

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!canSave) return;
    setBusy(true);
    setError(null);
    try {
      await api.changeMasterPassword(current, next);
      onDone();
    } catch (err) {
      setError(asApiError(err).message);
      setBusy(false);
    }
  }

  const type = show ? "text" : "password";
  const uid = useId();
  return (
    <form className="pw-change" onSubmit={submit} autoComplete="off">
      <label className="field-label" htmlFor={`${uid}-current`}>
        Current master password
      </label>
      <input
        id={`${uid}-current`}
        className="input"
        type={type}
        value={current}
        onChange={(e) => setCurrent(e.target.value)}
        autoFocus
        autoComplete="off"
        spellCheck={false}
      />
      <label className="field-label" htmlFor={`${uid}-new`}>
        New master password
      </label>
      <input
        id={`${uid}-new`}
        className="input"
        type={type}
        value={next}
        onChange={(e) => setNext(e.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
      <div className={`meter meter-${st.level}`}>
        <span />
        <small>{next ? st.label : "At least 8 characters. A few random words works well."}</small>
      </div>
      <label className="field-label" htmlFor={`${uid}-repeat`}>
        Repeat new password
      </label>
      <input
        id={`${uid}-repeat`}
        className="input"
        type={type}
        value={repeat}
        onChange={(e) => setRepeat(e.target.value)}
        autoComplete="off"
        spellCheck={false}
      />
      {mismatch && <div className="muted small pw-mismatch">The passwords don't match.</div>}
      <label className="check pw-show">
        <input type="checkbox" checked={show} onChange={(e) => setShow(e.target.checked)} /> Show passwords
      </label>
      <p className="warn-text">
        There is no way to recover a forgotten master password. Backups saved before this change (.bak files beside the
        vault) still open with the old password.
      </p>
      {error && <div className="error">{error}</div>}
      <div className="form-actions">
        <button className="btn primary" type="submit" disabled={!canSave}>
          {busy ? "Changing..." : "Change password"}
        </button>
        <button className="btn" type="button" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
      </div>
    </form>
  );
}