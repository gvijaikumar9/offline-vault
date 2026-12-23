import { useState } from "react";
import { ChevronIcon, GearIcon, InfoIcon, ListIcon, ShieldIcon, StarIcon, SwapIcon, TagIcon, TrashIcon } from "./Icons";

export type View = { kind: "all" } | { kind: "favorites" } | { kind: "tag"; tag: string } | { kind: "trash" } | { kind: "health" };

export function viewTitle(v: View): string {
  return v.kind === "all"
    ? "All Entries"
    : v.kind === "favorites"
      ? "Favorites"
      : v.kind === "trash"
        ? "Recycle Bin"
        : v.kind === "health"
          ? "Password health"
        : `#${v.tag}`;
}

interface Props {
  view: View;
  onView: (v: View) => void;
  total: number;
  favorites: number;
  trash: number;
  issues: number; // entries with a password problem
  tags: [string, number][]; // sorted tag list with counts
  onAbout: () => void;
  onSettings: () => void;
  onTransfer: () => void;
  disabled: boolean;
}

export default function Sidebar({ view, onView, total, favorites, trash, issues, tags, onAbout, onSettings, onTransfer, disabled }: Props) {
  const [tagsOpen, setTagsOpen] = useState(true);
  const is = (k: View["kind"], tag?: string) => view.kind === k && (k !== "tag" || (view.kind === "tag" && view.tag === tag));

  return (
    <nav className={`sidebar ${disabled ? "dimmed" : ""}`} aria-label="Vault sections">
      <button className={`nav-item ${is("all") ? "active" : ""}`} onClick={() => onView({ kind: "all" })}>
        <ListIcon size={18} />
        <span className="nav-label">All Entries</span>
        <span className="count">{total}</span>
      </button>
      <button className={`nav-item ${is("favorites") ? "active" : ""}`} onClick={() => onView({ kind: "favorites" })}>
        <StarIcon size={18} />
        <span className="nav-label">Favorites</span>
        {favorites > 0 && <span className="count">{favorites}</span>}
      </button>

      <button className="nav-item" onClick={() => setTagsOpen(!tagsOpen)} aria-expanded={tagsOpen}>
        <TagIcon size={18} />
        <span className="nav-label">Tags</span>
        <ChevronIcon size={16} open={tagsOpen} />
      </button>
      {tagsOpen && (
        <div className="tag-nav">
          {tags.length === 0 && <div className="muted small tag-empty">No tags yet</div>}
          {tags.map(([tag, n]) => (
            <button
              key={tag}
              className={`nav-sub ${is("tag", tag) ? "active" : ""}`}
              onClick={() => onView({ kind: "tag", tag })}
              title={tag}
            >
              <span className="nav-label">{tag}</span>
              <span className="count small-count">{n}</span>
            </button>
          ))}
        </div>
      )}

      <button className={`nav-item ${is("health") ? "active" : ""}`} onClick={() => onView({ kind: "health" })}>
        <ShieldIcon size={18} />
        <span className="nav-label">Password health</span>
        {issues > 0 && <span className="count warn-count">{issues}</span>}
      </button>
      <button className={`nav-item ${is("trash") ? "active" : ""}`} onClick={() => onView({ kind: "trash" })}>
        <TrashIcon size={18} />
        <span className="nav-label">Recycle Bin</span>
        {trash > 0 && <span className="count">{trash}</span>}
      </button>

      <div className="nav-spacer" />
      <div className="nav-divider" />
      <button className="nav-item" onClick={onTransfer}>
        <SwapIcon size={18} />
        <span className="nav-label">Import &amp; export</span>
      </button>
      <button className="nav-item" onClick={onSettings}>
        <GearIcon size={18} />
        <span className="nav-label">Settings</span>
      </button>
      <button className="nav-item" onClick={onAbout}>
        <InfoIcon size={18} />
        <span className="nav-label">About</span>
      </button>
    </nav>
  );
}
