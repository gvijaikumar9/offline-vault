import { strength } from "../strength";
import { FormEvent, useEffect, useId, useRef, useState } from "react";
import { api, asApiError } from "../api";
import { useAppMeta } from "../appMeta";
import UpdatePill from "./UpdatePill";
import { EyeIcon, EyeOffIcon, FolderIcon, LockIcon, PlusIcon } from "./Icons";

type Mode = "unlock" | "create";

interface Props {
  notice: string | null;
  onUnlocked: () => void;
}


export default function UnlockScreen({ notice, onUnlocked }: Props) {
  const { info } = useAppMeta();
  const [path, setPath] = useState("");
  const [mode, setMode] = useState<Mode>("unlock");
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [show, setShow] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const pwRef = useRef<HTMLInputElement>(null);
  const ids = { path: useId(), pw: useId(), confirm: useId() };

  useEffect(() => {
    api
      .startInfo()
      .then(async (info) => {
        const initial = info.lastVault && info.lastVaultExists ? info.lastVault : info.defaultPath;
        setPath(initial);
        setMode((await api.pathExists(initial)) ? "unlock" : "create");
        pwRef.current?.focus();
      })
      .catch((e) => setError(asApiError(e).message));
  }, []);

  async function choosePath(p: string, m: Mode) {
    setPath(p);
    setMode(m);
    setError(null);
    setPassword("");
    setConfirm("");
    pwRef.current?.focus();
  }

  // File dialogs run in Rust, which only accepts paths chosen there.
  async function browse() {
    try {
      const picked = await api.pickVaultFile();
      if (picked) choosePath(picked, "unlock");
    } catch (e) {
      setError(asApiError(e).message);
    }
  }

  async function newVault() {
    try {
      const picked = await api.pickNewVaultFile();
      if (picked) choosePath(picked, "create");
    } catch (e) {
      setError(asApiError(e).message);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    if (mode === "create") {
      if (password.length < 8) return setError("Use at least 8 characters.");
      if (password !== confirm) return setError("The two passwords don't match.");
    }
    setBusy(true);
    try {
      if (mode === "create") await api.createVault(path, password);
      else await api.unlockVault(path, password);
      setPassword("");
      setConfirm("");
      onUnlocked();
    } catch (err) {
      const ae = asApiError(err);
      if (ae.kind === "wrong_password") {
        setError("Wrong master password.");
        setPassword("");
      } else {
        setError(ae.message);
      }
      setBusy(false);
      setTimeout(() => pwRef.current?.focus(), 0);
    }
  }

  const s = strength(password);

  return (
    <div className="unlock">
      <form className="unlock-card" onSubmit={submit} autoComplete="off">
        <div className="unlock-logo">
          <LockIcon size={34} />
        </div>
        <h1>Offline Vault</h1>
        <p className="muted">{mode === "unlock" ? "Enter your master password to unlock." : "Create a new vault."}</p>

        {notice && <div className="notice">{notice}</div>}

        <label className="field-label" htmlFor={ids.path}>
          Vault file
        </label>
        <div className="path-row">
          <input
            id={ids.path}
            className="input path-input"
            value={path}
            readOnly
            spellCheck={false}
            title="Use Open or New to choose a different vault file"
          />
          <button type="button" className="btn" onClick={browse} title="Open an existing vault">
            <FolderIcon /> Open
          </button>
          <button type="button" className="btn" onClick={newVault} title="Create a new vault file">
            <PlusIcon /> New
          </button>
        </div>

        <label className="field-label" htmlFor={ids.pw}>
          {mode === "unlock" ? "Master password" : "New master password"}
        </label>
        <div className="pw-row">
          <input
            id={ids.pw}
            ref={pwRef}
            className="input"
            type={show ? "text" : "password"}
            value={password}
            autoFocus
            autoComplete="off"
            spellCheck={false}
            onChange={(e) => setPassword(e.target.value)}
            disabled={busy}
          />
          <button type="button" className="icon-btn" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"}>
            {show ? <EyeOffIcon /> : <EyeIcon />}
          </button>
        </div>

        {mode === "create" && (
          <>
            <div className={`meter meter-${s.level}`}>
              <span />
              <small>{password ? s.label : "At least 8 characters. A few random words works well."}</small>
            </div>
            <label className="field-label" htmlFor={ids.confirm}>
              Repeat master password
            </label>
            <input
              id={ids.confirm}
              className="input"
              type={show ? "text" : "password"}
              value={confirm}
              autoComplete="off"
              spellCheck={false}
              onChange={(e) => setConfirm(e.target.value)}
              disabled={busy}
            />
            <p className="warn-text">
              There is no recovery. If you forget this password, the vault cannot be opened by anyone, including you.
            </p>
          </>
        )}

        {error && <div className="error">{error}</div>}

        <button className="btn primary wide" type="submit" disabled={busy || !password || !path}>
          {busy
            ? mode === "create"
              ? "Creating vault, tuning encryption for this computer..."
              : "Unlocking..."
            : mode === "create"
              ? "Create vault"
              : "Unlock"}
        </button>
        <p className="foot muted">Works fully offline. Vault files are KeePass (KDBX 4) compatible.</p>
        <div className="foot-meta muted">
          <span>
            Version {info?.version ?? "..."}
            {info?.portable && " · portable"}
          </span>
          <UpdatePill />
        </div>
      </form>
    </div>
  );
}
