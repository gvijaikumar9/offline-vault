import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  api,
  ApiError,
  asApiError,
  CopyField,
  EntryDetail,
  EntryInput,
  EntryItem,
  isFavorite,
  HealthIssue,
  ISSUE_LABELS,
  PasswordHealth,
  Status,
  TrashItem,
  visibleTags,
} from "../api";
import AboutDialog from "./AboutDialog";
import Avatar from "./Avatar";
import EntryDetailPane from "./EntryDetailPane";
import EntryForm from "./EntryForm";
import HistoryDialog from "./HistoryDialog";
import { FilterIcon, LockIcon, PlusIcon, SearchIcon, ShieldIcon, SortIcon, StarIcon, TrashIcon } from "./Icons";
import Menu, { MenuHeading, MenuItem, MenuSeparator } from "./Menu";
import SettingsDialog from "./SettingsDialog";
import TransferDialog from "./TransferDialog";
import UpdatePill from "./UpdatePill";
import { useAppMeta } from "../appMeta";
import Sidebar, { View, viewTitle } from "./Sidebar";

type Mode = { kind: "view" } | { kind: "new" } | { kind: "edit"; entry: EntryDetail; password: string };

interface Props {
  status: Status;
  onStatusChange: () => void;
  onLocked: (reason: string | null) => void;
}

interface Toast {
  text: string;
  clearsAt: number | null; // clipboard countdown end (epoch ms), if any
  hideAt: number; // when to remove the toast
  action?: { label: string; run: () => void };
}

function plainToast(text: string): Toast {
  return { text, clearsAt: null, hideAt: Date.now() + 2500 };
}

const FIELD_NAMES: Record<CopyField, string> = { password: "Password", username: "User name", url: "URL" };
const REVEAL_SECONDS = 30;

/** Same matching rules as the Rust search: title, user name, URL, tags. */
function matches(e: EntryItem, q: string): boolean {
  if (!q) return true;
  return (
    e.title.toLowerCase().includes(q) ||
    e.username.toLowerCase().includes(q) ||
    e.url.toLowerCase().includes(q) ||
    e.tags.some((t) => t.toLowerCase().includes(q))
  );
}

// ---------------------------------------------------------- sort / filter

type SortKey = "title" | "title-desc" | "modified" | "created";
const SORTS: [SortKey, string][] = [
  ["title", "Title (A to Z)"],
  ["title-desc", "Title (Z to A)"],
  ["modified", "Last changed (newest first)"],
  ["created", "Created (newest first)"],
];
const SORT_STORE = "offline-vault.sort";

type FilterKey = "noPassword" | "noUsername" | "noUrl" | "untagged" | "stale";
const YEAR_SECS = 365 * 86_400;
const FILTERS: [FilterKey, string, (e: EntryItem) => boolean][] = [
  ["noPassword", "No password", (e) => !e.hasPassword],
  ["noUsername", "No user name", (e) => !e.username.trim()],
  ["noUrl", "No URL", (e) => !e.url.trim()],
  ["untagged", "No tags", (e) => visibleTags(e.tags).length === 0],
  ["stale", "Not changed in over a year", (e) => !!e.modified && Date.now() / 1000 - e.modified > YEAR_SECS],
];

const byTitle = (a: EntryItem, b: EntryItem) => a.title.localeCompare(b.title, undefined, { sensitivity: "base", numeric: true });
const newest = (k: "modified" | "created") => (a: EntryItem, b: EntryItem) =>
  (b[k] ?? -Infinity) - (a[k] ?? -Infinity) || byTitle(a, b);
const SORTERS: Record<SortKey, (a: EntryItem, b: EntryItem) => number> = {
  title: byTitle,
  "title-desc": (a, b) => byTitle(b, a),
  modified: newest("modified"),
  created: newest("created"),
};

function loadSort(): SortKey {
  const s = localStorage.getItem(SORT_STORE);
  return SORTS.some(([k]) => k === s) ? (s as SortKey) : "title";
}

function inView(e: EntryItem, v: View): boolean {
  if (v.kind === "favorites") return isFavorite(e);
  if (v.kind === "tag") return e.tags.some((t) => t.toLowerCase() === v.tag.toLowerCase());
  return true;
}

export default function VaultScreen({ status, onStatusChange, onLocked }: Props) {
  const [query, setQuery] = useState("");
  const [view, setView] = useState<View>({ kind: "all" });
  const [all, setAll] = useState<EntryItem[]>([]);
  const [trash, setTrash] = useState<TrashItem[]>([]);
  const [health, setHealth] = useState<PasswordHealth[] | null>(null);
  const [healthFilter, setHealthFilter] = useState<HealthIssue | "all">("all");
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [detail, setDetail] = useState<EntryDetail | null>(null);
  const [revealed, setRevealed] = useState<string | null>(null);
  const [toast, setToast] = useState<Toast | null>(null);
  const [now, setNow] = useState(Date.now());
  const [upgrading, setUpgrading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [mode, setMode] = useState<Mode>({ kind: "view" });
  const [reloadKey, setReloadKey] = useState(0);
  const [aboutOpen, setAboutOpen] = useState(false);
  const [settingsOpen, setSettingsOpen] = useState(false);
  const [historyOpen, setHistoryOpen] = useState(false);
  const [transferOpen, setTransferOpen] = useState(false);
  const [sort, setSort] = useState<SortKey>(loadSort);
  const [filters, setFilters] = useState<Set<FilterKey>>(new Set());
  // An entry we just created / duplicated: select it once it shows up in the list.
  /** An entry to select once it shows up in the list (after add / duplicate / undo). Expires, so it can't get stuck. */
  const pendingSelect = useRef<{ id: string; until: number } | null>(null);
  const selectLater = (id: string) => (pendingSelect.current = { id, until: Date.now() + 3000 });
  /** The selection right now, for async replies that may arrive after it changed. */
  const selectedRef = useRef<string | null>(null);
  selectedRef.current = selectedId;
  const { info: appInfo } = useAppMeta();
  const readOnly = status.needsUpgrade;
  const editing = mode.kind !== "view";
  const searchRef = useRef<HTMLInputElement>(null);
  const listRef = useRef<HTMLUListElement>(null);

  /** Any "locked" error (e.g. auto-lock raced us) sends us back to the unlock screen. */
  const handle = useCallback(
    (e: unknown): ApiError => {
      const ae = asApiError(e);
      if (ae.kind === "locked") onLocked(null);
      else setError(ae.message);
      return ae;
    },
    [onLocked],
  );

  // Load every entry summary (no secrets); sidebar views and search filter locally.
  useEffect(() => {
    api.listEntries("").then(setAll).catch(handle);
    api.listTrash().then(setTrash).catch(handle);
    api.passwordHealth().then(setHealth).catch(handle);
  }, [handle, reloadKey, status.entryCount]);

  const inTrash = view.kind === "trash";
  const inHealth = view.kind === "health";
  const healthById = useMemo(() => new Map((health ?? []).map((h) => [h.id, h])), [health]);
  const titleById = useMemo(() => new Map(all.map((e) => [e.id, e.title])), [all]);
  const issueCounts = useMemo(() => {
    const c: Record<HealthIssue | "all", number> = { all: 0, weak: 0, reused: 0, old: 0, empty: 0 };
    for (const h of health ?? []) {
      if (h.issues.length) c.all++;
      for (const i of h.issues) c[i]++;
    }
    return c;
  }, [health]);
  const inThisView = useMemo<EntryItem[]>(() => {
    if (view.kind === "trash") return trash;
    if (view.kind === "health")
      return all.filter((e) => {
        const issues = healthById.get(e.id)?.issues ?? [];
        return healthFilter === "all" ? issues.length > 0 : issues.includes(healthFilter);
      });
    return all.filter((e) => inView(e, view));
  }, [all, trash, view, healthById, healthFilter]);
  const entries = useMemo(() => {
    const q = query.trim().toLowerCase();
    const active = FILTERS.filter(([k]) => filters.has(k));
    const out = inThisView.filter((e) => matches(e, q) && active.every(([, , test]) => test(e)));
    // The Recycle Bin keeps its own order: most recently deleted first.
    return view.kind === "trash" ? out : out.sort(SORTERS[sort]);
  }, [inThisView, query, filters, sort, view]);
  const narrowed = !!query.trim() || filters.size > 0;

  function chooseSort(k: SortKey) {
    setSort(k);
    localStorage.setItem(SORT_STORE, k);
  }
  function toggleFilter(k: FilterKey) {
    setFilters((cur) => {
      const next = new Set(cur);
      if (!next.delete(k)) next.add(k);
      return next;
    });
  }

  const favoriteCount = useMemo(() => all.filter(isFavorite).length, [all]);
  const tagCounts = useMemo(() => {
    const m = new Map<string, [string, number]>();
    for (const e of all)
      for (const t of visibleTags(e.tags)) {
        const k = t.toLowerCase();
        const cur = m.get(k);
        m.set(k, [cur?.[0] ?? t, (cur?.[1] ?? 0) + 1]);
      }
    return [...m.values()].sort((a, b) => a[0].localeCompare(b[0]));
  }, [all]);

  // Keep a valid selection inside the visible list.
  useEffect(() => {
    const want = pendingSelect.current;
    if (want && entries.some((e) => e.id === want.id)) {
      pendingSelect.current = null;
      setSelectedId(want.id);
      listRef.current?.querySelector(`[data-id="${want.id}"]`)?.scrollIntoView({ block: "nearest" });
      return;
    }
    // Not in this list (filtered out, or not reloaded yet): keep a valid selection meanwhile.
    if (want && Date.now() > want.until) pendingSelect.current = null;
    setSelectedId((cur) => (cur && entries.some((e) => e.id === cur) ? cur : (entries[0]?.id ?? null)));
  }, [entries]);

  // Load the selected entry; hide any revealed password when selection changes.
  useEffect(() => {
    setRevealed(null);
    if (!selectedId) return setDetail(null);
    let live = true;
    api
      .getEntry(selectedId)
      .then((d) => live && setDetail(d))
      .catch((e) => live && handle(e));
    return () => {
      live = false;
    };
  }, [selectedId, handle, reloadKey]);

  // A health chip whose problems were all fixed would show an empty list: go back to "all".
  useEffect(() => {
    if (health && healthFilter !== "all" && issueCounts[healthFilter] === 0) setHealthFilter("all");
  }, [health, healthFilter, issueCounts]);

  // Auto-hide a revealed password.
  useEffect(() => {
    if (revealed === null) return;
    const t = setTimeout(() => setRevealed(null), REVEAL_SECONDS * 1000);
    return () => clearTimeout(t);
  }, [revealed]);

  // Toast countdown / auto-hide.
  useEffect(() => {
    if (!toast) return;
    const i = setInterval(() => {
      const n = Date.now();
      setNow(n);
      if (n >= toast.hideAt) setToast(null);
    }, 250);
    return () => clearInterval(i);
  }, [toast]);

  // Report activity (throttled) so auto-lock only fires when truly idle.
  useEffect(() => {
    let last = 0;
    const onActivity = () => {
      const n = Date.now();
      if (n - last > 15_000) {
        last = n;
        api.touch().catch(() => {});
      }
    };
    const events = ["mousemove", "mousedown", "keydown", "wheel"] as const;
    events.forEach((ev) => window.addEventListener(ev, onActivity, { passive: true }));
    return () => events.forEach((ev) => window.removeEventListener(ev, onActivity));
  }, []);

  const lock = useCallback(async () => {
    setRevealed(null);
    setDetail(null);
    setMode({ kind: "view" }); // an open form (and any password in it) is discarded
    try {
      await api.lockVault();
      onLocked("Vault locked.");
    } catch (e) {
      handle(e);
    }
  }, [onLocked, handle]);

  /** Toast for a copy; `secs` = seconds until the clipboard is cleared (0 = never). */
  const showCopied = useCallback((what: string, secs: number) => {
    if (secs === 0) return setToast(plainToast(`${what} copied`)); // not cleared on a timer
    const clearsAt = Date.now() + secs * 1000;
    // Keep the toast briefly after the clipboard is cleared, then hide it.
    setToast({ text: `${what} copied`, clearsAt, hideAt: clearsAt + 1500 });
    setNow(Date.now());
  }, []);

  const copy = useCallback(
    async (field: CopyField, id = selectedId) => {
      if (!id) return;
      try {
        showCopied(FIELD_NAMES[field], await api.copyField(id, field));
        setNow(Date.now());
      } catch (e) {
        handle(e);
      }
    },
    [selectedId, handle, showCopied],
  );

  const toggleReveal = useCallback(async () => {
    if (!selectedId) return;
    if (revealed !== null) return setRevealed(null);
    const id = selectedId;
    try {
      const pw = await api.revealPassword(id);
      // The user may have moved to another entry while this was on its way.
      if (selectedRef.current === id) setRevealed(pw);
    } catch (e) {
      handle(e);
    }
  }, [selectedId, revealed, handle]);

  async function toggleFavorite(id: string) {
    if (readOnly) return;
    try {
      const nowFav = await api.toggleFavorite(id);
      setToast(plainToast(nowFav ? "Added to favorites" : "Removed from favorites"));
      setReloadKey((k) => k + 1);
    } catch (e) {
      handle(e);
    }
  }

  async function openUrl() {
    if (!detail) return;
    try {
      await api.openUrl(detail.id);
    } catch (e) {
      handle(e);
    }
  }

  // ---------------------------------------------------------- add / edit / delete

  const startNew = useCallback(() => {
    if (readOnly) return;
    setRevealed(null);
    setMode({ kind: "new" });
  }, [readOnly]);

  const startEdit = useCallback(async () => {
    if (readOnly || !detail || detail.trashed) return;
    try {
      const password = detail.hasPassword ? await api.revealPassword(detail.id) : "";
      setRevealed(null);
      setMode({ kind: "edit", entry: detail, password });
    } catch (e) {
      handle(e);
    }
  }, [readOnly, detail, handle]);

  async function saveEntry(input: EntryInput) {
    // Errors propagate to the form, which shows them and stays open.
    if (mode.kind === "edit") {
      await api.updateEntry(mode.entry.id, input);
      setToast(plainToast("Saved"));
    } else {
      const id = await api.createEntry(input);
      setQuery(""); // make sure the new entry is visible
      setFilters(new Set());
      setView({ kind: "all" });
      selectLater(id);
      setToast(plainToast("Entry added"));
    }
    setMode({ kind: "view" });
    setReloadKey((k) => k + 1);
    onStatusChange();
  }

  const duplicateSelected = useCallback(async () => {
    if (readOnly || !detail || detail.trashed) return;
    try {
      const id = await api.duplicateEntry(detail.id);
      setQuery("");
      setFilters(new Set());
      if (view.kind === "favorites") setView({ kind: "all" }); // the copy isn't starred
      selectLater(id);
      setToast(plainToast(`Duplicated "${detail.title}"`));
      setReloadKey((k) => k + 1);
      onStatusChange();
    } catch (e) {
      handle(e);
    }
  }, [readOnly, detail, view, handle, onStatusChange]);

  /** The entry to select after `id` leaves the current list. */
  function neighbour(id: string) {
    const i = entries.findIndex((e) => e.id === id);
    return entries[i + 1] ?? entries[i - 1] ?? null;
  }

  const refreshAll = useCallback(() => {
    setReloadKey((k) => k + 1);
    onStatusChange();
  }, [onStatusChange]);

  async function restore(id: string, title: string) {
    try {
      await api.restoreEntry(id);
      setToast(plainToast(`Restored "${title}"`));
      refreshAll();
    } catch (e) {
      handle(e);
    }
  }

  /** Move to the Recycle Bin, with an Undo in the toast. */
  async function deleteSelected() {
    if (readOnly || !detail || detail.trashed) return;
    const { id, title } = detail;
    const next = neighbour(id);
    try {
      const recycled = await api.deleteEntry(id);
      setSelectedId(next?.id ?? null);
      setToast(
        recycled
          ? {
              text: `Moved "${title}" to the Recycle Bin`,
              clearsAt: null,
              hideAt: Date.now() + 6000,
              action: {
                label: "Undo",
                run: () => {
                  selectLater(id);
                  void restore(id, title);
                },
              },
            }
          : plainToast(`Deleted "${title}" permanently`),
      );
      refreshAll();
    } catch (e) {
      handle(e);
    }
  }

  async function restoreSelected() {
    if (!detail) return;
    setSelectedId(neighbour(detail.id)?.id ?? null);
    await restore(detail.id, detail.title);
  }

  async function purgeSelected() {
    if (!detail) return;
    const next = neighbour(detail.id);
    try {
      await api.purgeEntry(detail.id);
      setSelectedId(next?.id ?? null);
      setToast(plainToast(`Deleted "${detail.title}" permanently`));
      refreshAll();
    } catch (e) {
      handle(e);
    }
  }

  async function emptyTrash() {
    try {
      const n = await api.emptyTrash();
      setToast(plainToast(`Deleted ${n} entr${n === 1 ? "y" : "ies"} permanently`));
      refreshAll();
    } catch (e) {
      handle(e);
    }
  }
  async function upgrade() {
    setUpgrading(true);
    try {
      await api.upgradeVault();
      onStatusChange();
    } catch (e) {
      handle(e);
    } finally {
      setUpgrading(false);
    }
  }

  function move(delta: number) {
    if (!entries.length) return;
    const i = entries.findIndex((e) => e.id === selectedId);
    const next = entries[Math.min(entries.length - 1, Math.max(0, i + delta))];
    setSelectedId(next.id);
    listRef.current?.querySelector(`[data-id="${next.id}"]`)?.scrollIntoView({ block: "nearest" });
  }

  // Keyboard shortcuts.
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const mod = e.ctrlKey || e.metaKey;
      const k = e.key.toLowerCase();
      // Lock works everywhere, dialogs and forms included.
      if (mod && k === "l") return e.preventDefault(), void lock();
      if (aboutOpen || settingsOpen || historyOpen || transferOpen) return;
      const inField = e.target instanceof HTMLInputElement || e.target instanceof HTMLTextAreaElement;
      // While the form is open it handles its own keys (Ctrl+S, Esc).
      if (editing) return;
      if (mod && k === "n") return e.preventDefault(), startNew();
      if (mod && k === "e") return e.preventDefault(), void startEdit();
      if (mod && k === "d") return e.preventDefault(), void duplicateSelected();
      if (e.key === "Delete" && !inField && !mod) return e.preventDefault(), void deleteSelected();
      if ((mod && k === "f") || (!inField && e.key === "/")) {
        e.preventDefault();
        searchRef.current?.focus();
        searchRef.current?.select();
        return;
      }
      if (e.key === "ArrowDown" && (!inField || e.target === searchRef.current)) return e.preventDefault(), move(1);
      if (e.key === "ArrowUp" && (!inField || e.target === searchRef.current)) return e.preventDefault(), move(-1);
      if (e.key === "Escape" && e.target === searchRef.current) return setQuery("");
      const t = e.target;
      const fieldSelection =
        (t instanceof HTMLInputElement || t instanceof HTMLTextAreaElement) && t.selectionStart !== t.selectionEnd;
      const hasSelection = fieldSelection || !!window.getSelection()?.toString();
      if (mod && k === "c" && (!inField || e.target === searchRef.current) && !hasSelection) {
        e.preventDefault();
        return void copy("password");
      }
      if (mod && k === "b") return e.preventDefault(), void copy("username");
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  });

  const secondsLeft = toast?.clearsAt ? Math.max(0, Math.ceil((toast.clearsAt - now) / 1000)) : null;
  const emptyText = inHealth && !query
    ? health === null
      ? "Checking passwords..."
      : "No problems found. Every password is strong, unique and recent."
    : inTrash && !query
    ? "The Recycle Bin is empty. Deleted entries wait here until you restore them or delete them for good."
    : query
    ? "No entries match your search."
    : view.kind === "favorites"
      ? "No favorites yet. Use the star on an entry to add it here."
      : view.kind === "tag"
        ? "No entries with this tag."
        : null;

  return (
    <div className="vault">
      <header className="topbar">
        <div className="brand">
          <div className="logo-badge">
            <ShieldIcon size={18} />
          </div>
          <span>Offline Vault</span>
        </div>
        <div className="search">
          <SearchIcon size={17} />
          <input
            ref={searchRef}
            className="search-input"
            placeholder="Search title, user name, URL, tag   (Ctrl+F)"
            value={query}
            spellCheck={false}
            onChange={(e) => setQuery(e.target.value)}
            disabled={editing}
          />
        </div>
        {!readOnly && (
          <button className="btn primary" onClick={startNew} disabled={editing} title="New entry (Ctrl+N)">
            <PlusIcon /> New Entry
          </button>
        )}
        <button className="btn" onClick={lock} title="Lock (Ctrl+L)">
          <LockIcon /> Lock
        </button>
      </header>

      {status.needsUpgrade && (
        <div className="banner">
          <span>
            This vault uses the older KeePass format (KDBX 3). You can view it, but changes can't be saved until it's
            upgraded to KDBX 4 with Argon2id. The current file is kept as a backup.
          </span>
          <button className="btn primary" onClick={upgrade} disabled={upgrading}>
            {upgrading ? "Upgrading..." : "Upgrade"}
          </button>
        </div>
      )}
      {error && (
        <div className="banner banner-error" onClick={() => setError(null)}>
          {error} <small>(click to dismiss)</small>
        </div>
      )}

      <div className="panes">
        <Sidebar
          view={view}
          onView={(v) => {
            setView(v);
            setQuery("");
          }}
          total={all.length}
          favorites={favoriteCount}
          trash={trash.length}
          issues={issueCounts.all}
          tags={tagCounts}
          onAbout={() => setAboutOpen(true)}
          onSettings={() => setSettingsOpen(true)}
          onTransfer={() => setTransferOpen(true)}
          disabled={editing}
        />

        <section className={`list-pane ${editing ? "dimmed" : ""}`} aria-disabled={editing}>
          <div className="list-head">
            <span className="list-title">{viewTitle(view)}</span>
            <span className="muted">{narrowed ? `${entries.length} of ${inThisView.length}` : entries.length}</span>
            <div className="list-tools">
              <Menu icon={<FilterIcon size={17} />} label="Filter" active={filters.size > 0} badge={filters.size} disabled={editing}>
                {() => (
                  <>
                    <MenuHeading>Show only entries with</MenuHeading>
                    {FILTERS.map(([k, label]) => (
                      <MenuItem key={k} checked={filters.has(k)} onClick={() => toggleFilter(k)}>
                        {label}
                      </MenuItem>
                    ))}
                    <MenuSeparator />
                    <MenuItem onClick={() => setFilters(new Set())} disabled={filters.size === 0}>
                      Clear filters
                    </MenuItem>
                  </>
                )}
              </Menu>
              {inTrash ? (
                <Menu icon={<TrashIcon size={17} />} label="Empty Recycle Bin" disabled={editing || readOnly || trash.length === 0}>
                  {(close) => (
                    <>
                      <MenuHeading>
                        Delete all {trash.length} entr{trash.length === 1 ? "y" : "ies"} permanently?
                      </MenuHeading>
                      <MenuItem
                        danger
                        onClick={() => {
                          close();
                          void emptyTrash();
                        }}
                      >
                        Empty Recycle Bin
                      </MenuItem>
                      <MenuItem onClick={close}>Cancel</MenuItem>
                    </>
                  )}
                </Menu>
              ) : (
              <Menu icon={<SortIcon size={17} />} label="Sort" active={sort !== "title"} disabled={editing}>
                {(close) => (
                  <>
                    <MenuHeading>Sort by</MenuHeading>
                    {SORTS.map(([k, label]) => (
                      <MenuItem
                        key={k}
                        checked={sort === k}
                        onClick={() => {
                          chooseSort(k);
                          close();
                        }}
                      >
                        {label}
                      </MenuItem>
                    ))}
                  </>
                )}
              </Menu>
              )}
            </div>
          </div>
          {inHealth && (
            <div className="health-chips" role="radiogroup" aria-label="Show">
              {(["all", "weak", "reused", "old", "empty"] as const).map((k) => (
                <button
                  key={k}
                  role="radio"
                  aria-checked={healthFilter === k}
                  className={`chip ${healthFilter === k ? "on" : ""}`}
                  onClick={() => setHealthFilter(k)}
                  disabled={k !== "all" && issueCounts[k] === 0}
                >
                  {k === "all" ? "All issues" : ISSUE_LABELS[k]} <span className="chip-count">{issueCounts[k]}</span>
                </button>
              ))}
            </div>
          )}
          <ul
            ref={listRef}
            className="entry-list"
            role="listbox"
            tabIndex={0}
            aria-label="Entries"
            aria-activedescendant={selectedId ? `opt-${selectedId}` : undefined}
          >
            {entries.map((e) => {
              const fav = isFavorite(e);
              return (
                <li
                  key={e.id}
                  data-id={e.id}
                  role="option"
                  id={`opt-${e.id}`}
                  aria-selected={e.id === selectedId}
                  className={e.id === selectedId ? "selected" : ""}
                  onClick={() => setSelectedId(e.id)}
                  onDoubleClick={() => copy("password", e.id)}
                  title="Double-click to copy password"
                >
                  <Avatar title={e.title} size={38} />
                  <div className="entry-text">
                    <div className="entry-title">{e.title || "(untitled)"}</div>
                    {inHealth ? (
                      <div className="entry-sub issue-tags">
                        {(healthById.get(e.id)?.issues ?? []).map((i) => (
                          <span key={i} className={`issue issue-${i}`}>
                            {ISSUE_LABELS[i]}
                          </span>
                        ))}
                      </div>
                    ) : (
                      <div className="entry-sub">{e.username || e.url || "\u00a0"}</div>
                    )}
                  </div>
                  {!readOnly && !inTrash && (
                    <button
                      className={`row-star ${fav ? "on" : ""}`}
                      onClick={(ev) => {
                        ev.stopPropagation();
                        toggleFavorite(e.id);
                      }}
                      title={fav ? "Remove from favorites" : "Add to favorites"}
                      aria-pressed={fav}
                    >
                      <StarIcon size={16} filled={fav} />
                    </button>
                  )}
                </li>
              );
            })}
          </ul>
          {entries.length === 0 && (
            <div className="empty muted">
              {filters.size > 0 && !query ? (
                <>
                  No entries match the filters.
                  <br />
                  <button className="btn empty-btn" onClick={() => setFilters(new Set())}>
                    Clear filters
                  </button>
                </>
              ) : (emptyText ??
                (readOnly ? (
                  "This vault is empty."
                ) : (
                  <>
                    This vault is empty.
                    <br />
                    <button className="btn primary empty-btn" onClick={startNew}>
                      <PlusIcon /> Add your first entry
                    </button>
                  </>
                )))}
            </div>
          )}
        </section>

        <main className="detail-pane">
          {mode.kind === "new" ? (
            <EntryForm entry={null} currentPassword="" onSave={saveEntry} onCancel={() => setMode({ kind: "view" })} />
          ) : mode.kind === "edit" ? (
            <EntryForm
              key={mode.entry.id}
              entry={mode.entry}
              currentPassword={mode.password}
              onSave={saveEntry}
              onCancel={() => setMode({ kind: "view" })}
            />
          ) : detail ? (
            <EntryDetailPane
              entry={detail}
              revealed={revealed}
              readOnly={readOnly}
              onToggleReveal={toggleReveal}
              onCopy={(f) => copy(f)}
              onOpenUrl={openUrl}
              onToggleFavorite={() => toggleFavorite(detail.id)}
              onEdit={startEdit}
              onDuplicate={duplicateSelected}
              onDelete={deleteSelected}
              onRestore={restoreSelected}
              onPurge={purgeSelected}
              onHistory={() => setHistoryOpen(true)}
              health={healthById.get(detail.id) ?? null}
              titleOf={(id) => titleById.get(id) ?? "(untitled)"}
              onSelect={(id) => {
                setSelectedId(id);
                listRef.current?.querySelector(`[data-id="${id}"]`)?.scrollIntoView({ block: "nearest" });
              }}
            />
          ) : entries.length > 0 ? (
            <div className="empty muted">Select an entry.</div>
          ) : null}
        </main>
      </div>

      <footer className="statusbar muted">
        <span title={status.path ?? ""}>{status.path}</span>
        <span className="status-right">
          <UpdatePill />
          <span>v{appInfo?.version}{appInfo?.portable ? " portable" : ""}</span>
          <span>·</span>
          {status.autoLockMinutes ? `Auto-lock ${status.autoLockMinutes} min` : "Auto-lock off"} ·{" "}
          {status.clipboardClearSeconds ? `Clipboard clears after ${status.clipboardClearSeconds}s` : "Clipboard not auto-cleared"}
        </span>
      </footer>

      {toast && (
        <div className="toast" role="status">
          {toast.text}
          {secondsLeft !== null && (secondsLeft > 0 ? ` · clipboard clears in ${secondsLeft}s` : " · clipboard cleared")}
          {toast.action && (
            <button
              className="toast-action"
              onClick={() => {
                toast.action?.run();
                setToast(null);
              }}
            >
              {toast.action.label}
            </button>
          )}
        </div>
      )}
      {aboutOpen && <AboutDialog onClose={() => setAboutOpen(false)} />}
      {historyOpen && detail && (
        <HistoryDialog entry={detail} onClose={() => setHistoryOpen(false)} onCopied={showCopied} onError={handle} />
      )}
      {transferOpen && (
        <TransferDialog
          readOnly={readOnly}
          onClose={() => setTransferOpen(false)}
          onImported={() => {
            setQuery("");
            setFilters(new Set());
            setView({ kind: "all" });
            refreshAll();
          }}
          onToast={(t) => setToast({ ...plainToast(t), hideAt: Date.now() + 5000 })}
        />
      )}
      {settingsOpen && <SettingsDialog onClose={() => setSettingsOpen(false)} onChanged={onStatusChange} />}
    </div>
  );
}
