import { FormEvent, useCallback, useEffect, useId, useMemo, useRef, useState } from "react";
import {
  api,
  asApiError,
  DEFAULT_GENERATOR,
  EntryDetail,
  EntryInput,
  FAVORITE_TAG,
  GeneratorSpec,
  isFavorite,
  visibleTags,
} from "../api";
import { EyeIcon, EyeOffIcon } from "./Icons";

interface Props {
  /** Existing entry (edit) or null (new). */
  entry: EntryDetail | null;
  /** Current password when editing. */
  currentPassword: string;
  onSave: (input: EntryInput) => Promise<void>;
  onCancel: () => void;
}

// Remembered for the session so the generator keeps your preferred settings.
let lastSpec: GeneratorSpec = DEFAULT_GENERATOR;

/** Estimated strength of a typed password, in bits (alphabet size ^ length). */
function estimateBits(pw: string): number {
  if (!pw) return 0;
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[^A-Za-z0-9]/.test(pw)) pool += 33;
  return Math.round(pw.length * Math.log2(Math.max(pool, 2)));
}

function strengthLabel(bits: number): { label: string; level: 0 | 1 | 2 | 3 } {
  if (bits < 40) return { label: "Weak", level: 0 };
  if (bits < 60) return { label: "Fair", level: 1 };
  if (bits < 90) return { label: "Good", level: 2 };
  return { label: "Strong", level: 3 };
}

export default function EntryForm({ entry, currentPassword, onSave, onCancel }: Props) {
  const initial = useMemo(
    () => ({
      title: entry?.title ?? "",
      username: entry?.username ?? "",
      password: currentPassword,
      url: entry?.url ?? "",
      notes: entry?.notes ?? "",
      // The favorite marker is a tag, but it's managed by the star, not typed here.
      tags: visibleTags(entry?.tags ?? []).join(", "),
    }),
    [entry, currentPassword],
  );
  const wasFavorite = entry ? isFavorite(entry) : false;
  const [f, setF] = useState(initial);
  const [show, setShow] = useState(false);
  const [genOpen, setGenOpen] = useState(false);
  const [spec, setSpec] = useState<GeneratorSpec>(lastSpec);
  const [saving, setSaving] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [confirmDiscard, setConfirmDiscard] = useState(false);
  const titleRef = useRef<HTMLInputElement>(null);

  const dirty = (Object.keys(initial) as (keyof typeof initial)[]).some((k) => f[k] !== initial[k]);
  const set = (k: keyof typeof initial) => (e: { target: { value: string } }) => {
    setF((cur) => ({ ...cur, [k]: e.target.value }));
    setConfirmDiscard(false);
  };

  const generate = useCallback(async (s: GeneratorSpec) => {
    try {
      const g = await api.generatePassword(s);
      setF((cur) => ({ ...cur, password: g.password }));
      setError(null);
    } catch (e) {
      setError(asApiError(e).message);
    }
  }, []);

  // New entries start with a strong generated password (type over it to use your own).
  useEffect(() => {
    if (!entry) generate(lastSpec);
    titleRef.current?.focus();
  }, [entry, generate]);

  function updateSpec(patch: Partial<GeneratorSpec>) {
    const next = { ...spec, ...patch };
    const anyClass = next.lowercase || next.uppercase || next.digits || next.symbols;
    if (!anyClass) return; // keep at least one character type
    setSpec(next);
    lastSpec = next;
    generate(next);
  }

  async function submit(e?: FormEvent) {
    e?.preventDefault();
    if (saving) return;
    if (!f.title.trim()) {
      setError("Give the entry a title.");
      titleRef.current?.focus();
      return;
    }
    if (entry && !dirty) return onCancel();
    setSaving(true);
    setError(null);
    try {
      await onSave({
        title: f.title,
        username: f.username,
        // Only send the password if it changed (keeps history meaningful).
        password: entry && f.password === initial.password ? null : f.password,
        url: f.url,
        notes: f.notes,
        tags: [
          ...visibleTags(f.tags.split(",").map((t) => t.trim()).filter(Boolean)),
          ...(wasFavorite ? [FAVORITE_TAG] : []),
        ],
      });
    } catch (err) {
      setError(asApiError(err).message);
      setSaving(false);
    }
  }

  function cancel() {
    if (dirty && !confirmDiscard) return setConfirmDiscard(true);
    onCancel();
  }

  // Ctrl+S saves, Esc cancels.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s") {
        e.preventDefault();
        submit();
      } else if (e.key === "Escape") {
        e.preventDefault();
        cancel();
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const bits = estimateBits(f.password);
  const s = strengthLabel(bits);
  const uid = useId();
  const id = (field: string) => `${uid}-${field}`;

  return (
    <form className="detail entry-form" onSubmit={submit} autoComplete="off">
      <h2 className="form-title">{entry ? "Edit entry" : "New entry"}</h2>

      <label className="field-label" htmlFor={id("title")}>Title</label>
      <input id={id("title")} ref={titleRef} className="input" value={f.title} onChange={set("title")} spellCheck={false} disabled={saving} />

      <label className="field-label" htmlFor={id("user")}>User name</label>
      <input id={id("user")} className="input" value={f.username} onChange={set("username")} spellCheck={false} autoComplete="off" disabled={saving} />

      <label className="field-label" htmlFor={id("pw")}>Password</label>
      <div className="pw-row">
        <input
          id={id("pw")}
          className="input mono"
          type={show ? "text" : "password"}
          value={f.password}
          onChange={set("password")}
          spellCheck={false}
          autoComplete="new-password"
          disabled={saving}
        />
        <button type="button" className="icon-btn" onClick={() => setShow(!show)} title={show ? "Hide" : "Show"}>
          {show ? <EyeOffIcon /> : <EyeIcon />}
        </button>
        <button type="button" className="btn" onClick={() => generate(spec)} disabled={saving} title="Generate a new password">
          Generate
        </button>
        <button
          type="button"
          className={`btn ${genOpen ? "active" : ""}`}
          onClick={() => setGenOpen(!genOpen)}
          title="Generator options"
        >
          Options
        </button>
      </div>
      <div className={`meter meter-${f.password ? s.level : 0}`}>
        <span />
        <small>{f.password ? `${s.label} · about ${bits} bits` : "No password"}</small>
      </div>

      {genOpen && (
        <div className="gen-box">
          <label className="gen-length">
            Length <strong>{spec.length}</strong>
            <input
              type="range"
              min={8}
              max={64}
              value={spec.length}
              onChange={(e) => updateSpec({ length: Number(e.target.value) })}
            />
          </label>
          <div className="gen-checks">
            {(
              [
                ["lowercase", "a-z"],
                ["uppercase", "A-Z"],
                ["digits", "0-9"],
                ["symbols", "!@#$"],
                ["excludeAmbiguous", "Avoid look-alikes (l 1 O 0)"],
              ] as const
            ).map(([k, label]) => (
              <label key={k} className="check">
                <input type="checkbox" checked={spec[k]} onChange={(e) => updateSpec({ [k]: e.target.checked } as Partial<GeneratorSpec>)} />
                {label}
              </label>
            ))}
          </div>
        </div>
      )}

      <label className="field-label" htmlFor={id("url")}>URL</label>
      <input id={id("url")} className="input" value={f.url} onChange={set("url")} spellCheck={false} placeholder="https://" disabled={saving} />

      <label className="field-label" htmlFor={id("tags")}>Tags</label>
      <input id={id("tags")} className="input" value={f.tags} onChange={set("tags")} placeholder="work, banking" spellCheck={false} autoComplete="off" disabled={saving} />

      <label className="field-label" htmlFor={id("notes")}>Notes</label>
      {/* Notes often hold recovery codes: keep them away from the OS spellchecker. */}
      <textarea id={id("notes")} className="input notes-input" value={f.notes} onChange={set("notes")} rows={4} spellCheck={false} autoComplete="off" disabled={saving} />

      {error && <div className="error">{error}</div>}

      <div className="form-actions">
        {confirmDiscard ? (
          <>
            <span className="muted">Discard your changes?</span>
            <button type="button" className="btn danger" onClick={onCancel}>
              Discard
            </button>
            <button type="button" className="btn" onClick={() => setConfirmDiscard(false)}>
              Keep editing
            </button>
          </>
        ) : (
          <>
            <button type="button" className="btn" onClick={cancel} disabled={saving}>
              Cancel
            </button>
            <button type="submit" className="btn primary" disabled={saving}>
              {saving ? "Saving..." : "Save"}
            </button>
            <span className="muted small">Ctrl+S to save · Esc to cancel</span>
          </>
        )}
      </div>
    </form>
  );
}
