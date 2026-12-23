import { ReactNode, useEffect, useState } from "react";
import { CopyField, EntryDetail, isFavorite, PasswordHealth, STRENGTH_LABELS, visibleTags } from "../api";
import Avatar from "./Avatar";
import Menu, { MenuItem, MenuSeparator } from "./Menu";
import {
  ClockIcon,
  CopyIcon,
  EditIcon,
  ExternalIcon,
  EyeIcon,
  EyeOffIcon,
  KeyIcon,
  LinkIcon,
  MoreIcon,
  NotesIcon,
  RestoreIcon,
  ShieldIcon,
  StarIcon,
  TagIcon,
  TrashIcon,
  UserIcon,
} from "./Icons";

interface Props {
  entry: EntryDetail;
  revealed: string | null;
  readOnly: boolean;
  onToggleReveal: () => void;
  onCopy: (field: CopyField) => void;
  onOpenUrl: () => void;
  onToggleFavorite: () => void;
  onEdit: () => void;
  onDuplicate: () => void;
  onDelete: () => Promise<void>;
  onRestore: () => Promise<void>;
  onPurge: () => Promise<void>;
  onHistory: () => void;
  health: PasswordHealth | null;
  titleOf: (id: string) => string;
  onSelect: (id: string) => void;
}

function CopyBtn({ onClick, label }: { onClick: () => void; label: string }) {
  return (
    <button className="icon-btn" onClick={onClick} title={label} aria-label={label}>
      <CopyIcon size={18} />
    </button>
  );
}

function Row({ icon, label, children, actions }: { icon: ReactNode; label: string; children: ReactNode; actions?: ReactNode }) {
  return (
    <div className="field-row">
      <span className="field-icon">{icon}</span>
      <span className="field-name">{label}</span>
      <div className="field-value">{children}</div>
      <div className="field-actions">{actions}</div>
    </div>
  );
}

const none = <span className="muted">None</span>;

export default function EntryDetailPane(p: Props) {
  const { entry, revealed, readOnly } = p;
  const [confirming, setConfirming] = useState(false);
  const [busy, setBusy] = useState(false);
  const fav = isFavorite(entry);
  const tags = visibleTags(entry.tags);
  const trashed = entry.trashed;

  useEffect(() => {
    setConfirming(false);
    setBusy(false);
  }, [entry.id]);

  async function run(f: () => Promise<void>) {
    setBusy(true);
    try {
      await f();
    } finally {
      setBusy(false);
      setConfirming(false);
    }
  }

  let actions: ReactNode = null;
  if (readOnly) {
    actions = null;
  } else if (trashed && confirming) {
    actions = (
      <>
        <span className="muted">Delete permanently? This can't be undone.</span>
        <button className="btn danger" onClick={() => run(p.onPurge)} disabled={busy}>
          {busy ? "Deleting..." : "Delete permanently"}
        </button>
        <button className="btn" onClick={() => setConfirming(false)} disabled={busy}>
          Cancel
        </button>
      </>
    );
  } else if (trashed) {
    actions = (
      <>
        <button className="btn primary" onClick={() => run(p.onRestore)} disabled={busy} title="Put it back">
          <RestoreIcon /> Restore
        </button>
        <button className="btn" onClick={() => setConfirming(true)} disabled={busy}>
          <TrashIcon /> Delete permanently
        </button>
      </>
    );
  } else {
    actions = (
      <>
        <button className="btn" onClick={p.onEdit} title="Edit (Ctrl+E)">
          <EditIcon /> Edit
        </button>
        <button className="btn" onClick={() => run(p.onDelete)} disabled={busy} title="Move to the Recycle Bin (Del)">
          <TrashIcon /> Delete
        </button>
        <button
          className={`btn square star-btn ${fav ? "on" : ""}`}
          onClick={p.onToggleFavorite}
          title={fav ? "Remove from favorites" : "Add to favorites"}
          aria-pressed={fav}
        >
          <StarIcon size={18} filled={fav} />
        </button>
      </>
    );
  }

  return (
    <div className="detail">
      <div className="detail-head">
        <Avatar title={entry.title} size={64} />
        <div className="detail-title">
          <h2>{entry.title || "(untitled)"}</h2>
          <div className="muted">{trashed ? `from ${entry.fromGroup ?? entry.group}` : `in ${entry.group}`}</div>
        </div>
        <div className="detail-actions">
          {actions}
          {!confirming && (
            <Menu icon={<MoreIcon size={18} />} label="More actions" buttonClass="btn square">
              {(close) => {
                const pick = (f: () => void) => () => {
                  close();
                  f();
                };
                return (
                  <>
                    {!readOnly && !trashed && (
                      <>
                        <MenuItem icon={<CopyIcon size={16} />} shortcut="Ctrl+D" onClick={pick(p.onDuplicate)}>
                          Duplicate entry
                        </MenuItem>
                        <MenuSeparator />
                      </>
                    )}
                    <MenuItem icon={<UserIcon size={16} />} shortcut="Ctrl+B" disabled={!entry.username} onClick={pick(() => p.onCopy("username"))}>
                      Copy user name
                    </MenuItem>
                    <MenuItem icon={<KeyIcon size={16} />} shortcut="Ctrl+C" disabled={!entry.hasPassword} onClick={pick(() => p.onCopy("password"))}>
                      Copy password
                    </MenuItem>
                    <MenuItem icon={<LinkIcon size={16} />} disabled={!entry.url} onClick={pick(() => p.onCopy("url"))}>
                      Copy URL
                    </MenuItem>
                    <MenuSeparator />
                    <MenuItem icon={<ClockIcon size={16} />} disabled={entry.historyLen === 0} onClick={pick(p.onHistory)}>
                      View history{entry.historyLen ? ` (${entry.historyLen})` : ""}
                    </MenuItem>
                    {!trashed && (
                      <MenuItem icon={<ExternalIcon size={16} />} disabled={!entry.url} onClick={pick(p.onOpenUrl)}>
                        Open URL in browser
                      </MenuItem>
                    )}
                  </>
                );
              }}
            </Menu>
          )}
        </div>
      </div>

      {trashed && (
        <div className="trash-note">
          <TrashIcon size={16} />
          <span>
            Moved to the Recycle Bin: {relDate(entry.deleted)}. Restore puts it back in{" "}
            <strong>{entry.fromGroup ?? "the vault"}</strong>.
          </span>
        </div>
      )}
      {!trashed && p.health && p.health.issues.length > 0 && (
        <HealthCard health={p.health} titleOf={p.titleOf} onSelect={p.onSelect} onEdit={readOnly ? null : p.onEdit} />
      )}

      <div className="detail-body">
        <div className="field-card">
          <Row
            icon={<UserIcon size={18} />}
            label="User name"
            actions={entry.username && <CopyBtn label="Copy user name (Ctrl+B)" onClick={() => p.onCopy("username")} />}
          >
            <span className="value">{entry.username || none}</span>
          </Row>

          <Row
            icon={<KeyIcon size={18} />}
            label="Password"
            actions={
              entry.hasPassword && (
                <>
                  <button
                    className="icon-btn"
                    onClick={p.onToggleReveal}
                    title={revealed === null ? "Show password (hides after 30s)" : "Hide password"}
                  >
                    {revealed === null ? <EyeIcon size={18} /> : <EyeOffIcon size={18} />}
                  </button>
                  <CopyBtn label="Copy password (Ctrl+C)" onClick={() => p.onCopy("password")} />
                </>
              )
            }
          >
            {entry.hasPassword ? (
              <span className={`value mono ${revealed === null ? "masked" : ""}`}>{revealed ?? "\u2022".repeat(12)}</span>
            ) : (
              none
            )}
          </Row>

          <Row
            icon={<LinkIcon size={18} />}
            label="URL"
            actions={entry.url && <CopyBtn label="Copy URL" onClick={() => p.onCopy("url")} />}
          >
            {entry.url ? (
              <button className="link" onClick={p.onOpenUrl} title="Open in your browser">
                <span>{entry.url}</span>
                <ExternalIcon size={15} />
              </button>
            ) : (
              none
            )}
          </Row>

          <Row icon={<TagIcon size={18} />} label="Tags">
            {tags.length ? (
              <span className="tags">
                {tags.map((t) => (
                  <span key={t} className="tag">
                    {t}
                  </span>
                ))}
              </span>
            ) : (
              none
            )}
          </Row>

          <Row icon={<NotesIcon size={18} />} label="Notes">
            {entry.notes ? <pre className="notes">{entry.notes}</pre> : none}
          </Row>
        </div>

        <aside className="info-card">
          <h3>Info</h3>
          <dl>
            <dt>Group</dt>
            <dd>{entry.group}</dd>
            <dt>Created</dt>
            <dd title={fullDate(entry.created)}>{relDate(entry.created)}</dd>
            {p.health?.score != null && (
              <>
                <dt>Strength</dt>
                <dd>
                  <span className={`strength s`}>{STRENGTH_LABELS[p.health.score]}</span>
                </dd>
              </>
            )}
            <dt>Last changed</dt>
            <dd title={fullDate(entry.modified)}>{relDate(entry.modified)}</dd>
          </dl>
          {entry.historyLen > 0 ? (
            <button className="history-line history-link" onClick={p.onHistory} title="View previous versions (read-only)">
              <ClockIcon size={16} />
              <span>
                {entry.historyLen} previous version{entry.historyLen === 1 ? "" : "s"}
              </span>
              <span className="history-view-link">View</span>
            </button>
          ) : (
            <div className="history-line">
              <ClockIcon size={16} />
              No previous versions
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}

function HealthCard({
  health,
  titleOf,
  onSelect,
  onEdit,
}: {
  health: PasswordHealth;
  titleOf: (id: string) => string;
  onSelect: (id: string) => void;
  onEdit: (() => void) | null;
}) {
  const others = health.reusedWith;
  return (
    <div className="health-card" role="note">
      <div className="health-head">
        <ShieldIcon size={17} />
        <strong>Password health</strong>
        {onEdit && (
          <button className="btn small-btn" onClick={onEdit}>
            Change password
          </button>
        )}
      </div>
      <ul>
        {health.issues.includes("empty") && <li>This entry has no password.</li>}
        {health.issues.includes("weak") && (
          <li>
            <strong>{STRENGTH_LABELS[health.score ?? 0]}.</strong> This password would be quick to guess. Use the generator
            for a long random one.
          </li>
        )}
        {health.issues.includes("reused") && (
          <li>
            <strong>Reused.</strong> The same password is used by {others.length} other entr
            {others.length === 1 ? "y" : "ies"}:{" "}
            {others.map((id, i) => (
              <span key={id}>
                {i > 0 && ", "}
                <button className="inline-link" onClick={() => onSelect(id)}>
                  {titleOf(id)}
                </button>
              </span>
            ))}
            . If one site leaks it, the others are at risk.
          </li>
        )}
        {health.issues.includes("old") && (
          <li>
            <strong>Old.</strong> Not changed in {Math.floor((health.ageDays ?? 0) / 365) > 1
              ? `${Math.floor((health.ageDays ?? 0) / 365)} years`
              : "over a year"}.
          </li>
        )}
      </ul>
    </div>
  );
}

function fullDate(secs: number | null): string {
  return secs ? new Date(secs * 1000).toLocaleString() : "";
}

/** "Today, 5:36 PM" / "Yesterday, ..." / "3 days ago" / a date. */
function relDate(secs: number | null): string {
  if (!secs) return "Unknown";
  const d = new Date(secs * 1000);
  const days = Math.floor((startOfDay(new Date()) - startOfDay(d)) / 86_400_000);
  const time = d.toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });
  if (days <= 0) return `Today, ${time}`;
  if (days === 1) return `Yesterday, ${time}`;
  if (days < 7) return `${days} days ago`;
  return d.toLocaleDateString([], { year: "numeric", month: "short", day: "numeric" });
}

function startOfDay(d: Date): number {
  return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
}
