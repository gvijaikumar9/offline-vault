// Typed wrappers around the Rust commands. Every vault operation goes through here.
import { invoke } from "@tauri-apps/api/core";

export type ErrorKind = "wrong_password" | "locked" | "not_found" | "needs_upgrade" | "invalid" | "error";
export interface ApiError {
  kind: ErrorKind;
  message: string;
}

export function asApiError(e: unknown): ApiError {
  if (e && typeof e === "object" && "kind" in e && "message" in e) return e as ApiError;
  return { kind: "error", message: String(e) };
}

export interface StartInfo {
  lastVault: string | null;
  lastVaultExists: boolean;
  defaultPath: string;
}

export interface Status {
  unlocked: boolean;
  path: string | null;
  needsUpgrade: boolean;
  entryCount: number;
  autoLockMinutes: number;
  clipboardClearSeconds: number;
}

export interface EntryItem {
  id: string;
  title: string;
  username: string;
  url: string;
  group: string;
  tags: string[];
  hasPassword: boolean;
  created: number | null; // Unix seconds, UTC
  modified: number | null;
}

export interface EntryDetail extends EntryItem {
  notes: string;
  historyLen: number;
  trashed: boolean;
  deleted: number | null; // when moved to the Recycle Bin (Unix seconds)
  fromGroup: string | null;
}

/** A previous version of an entry (read-only; no password). */
export interface EntryVersion {
  index: number;
  modified: number | null;
  title: string;
  username: string;
  url: string;
  tags: string[];
  notes: string;
  hasPassword: boolean;
  /** Fields changed in the version that replaced this one. */
  changed: ("title" | "username" | "password" | "url" | "notes" | "tags")[];
}

export type HealthIssue = "empty" | "weak" | "reused" | "old";
/** Password health of one entry (worked out in Rust; no password included). */
export interface PasswordHealth {
  id: string;
  score: number | null; // zxcvbn 0-4, null = no password
  reusedWith: string[];
  ageDays: number | null;
  issues: HealthIssue[];
}
export const STRENGTH_LABELS = ["Very weak", "Weak", "Fair", "Good", "Strong"];
export const ISSUE_LABELS: Record<HealthIssue, string> = {
  weak: "Weak",
  reused: "Reused",
  old: "Old",
  empty: "No password",
};

export interface ImportPreviewRow {
  title: string;
  username: string;
  url: string;
  hasPassword: boolean;
  hasOtp: boolean;
  duplicate: boolean;
}
export interface ImportPreview {
  format: string;
  rows: ImportPreviewRow[];
  duplicates: number;
  skipped: number;
}
export type ExportFormat = "keepassxc" | "bitwarden" | "chrome";

/** An entry in the Recycle Bin. */
export interface TrashItem extends EntryItem {
  deleted: number | null;
  fromGroup: string;
}

export type Theme = "system" | "light" | "dark";
/** For both timeouts, 0 means "never". */
export interface AppSettings {
  autoLockMinutes: number;
  clipboardClearSeconds: number;
  theme: Theme;
  /** Opt-in weekly update check (off by default). */
  checkUpdates: boolean;
}

export interface AppInfo {
  version: string;
  portable: boolean;
  releasesUrl: string;
}
export interface UpdateInfo {
  current: string;
  latest: string;
  newer: boolean;
  url: string;
}

export type CopyField = "password" | "username" | "url";

/** Favorites are stored as this ordinary KeePass tag (portable to KeePassXC). */
export const FAVORITE_TAG = "favorite";
export const isFavoriteTag = (t: string) => t.toLowerCase() === FAVORITE_TAG;
export const isFavorite = (e: { tags: string[] }) => e.tags.some(isFavoriteTag);
/** Tags to display: everything except the favorite marker. */
export const visibleTags = (tags: string[]) => tags.filter((t) => !isFavoriteTag(t));

/** Edit-form payload. `password: null` keeps the current password. */
export interface EntryInput {
  title: string;
  username: string;
  password: string | null;
  url: string;
  notes: string;
  tags: string[];
}

export interface GeneratorSpec {
  length: number;
  lowercase: boolean;
  uppercase: boolean;
  digits: boolean;
  symbols: boolean;
  excludeAmbiguous: boolean;
}

export const DEFAULT_GENERATOR: GeneratorSpec = {
  length: 20,
  lowercase: true,
  uppercase: true,
  digits: true,
  symbols: true,
  excludeAmbiguous: false,
};

export const api = {
  startInfo: () => invoke<StartInfo>("get_start_info"),
  status: () => invoke<Status>("get_status"),
  /** Native file dialogs run in Rust; only paths they return are accepted back. Null = cancelled. */
  pickVaultFile: () => invoke<string | null>("pick_vault_file"),
  pickNewVaultFile: () => invoke<string | null>("pick_new_vault_file"),
  pickImportFile: () => invoke<string | null>("pick_import_file"),
  pickExportFile: (format: ExportFormat) => invoke<string | null>("pick_export_file", { format }),
  pathExists: (path: string) => invoke<boolean>("path_exists", { path }),
  createVault: (path: string, password: string) => invoke<void>("create_vault", { path, password }),
  unlockVault: (path: string, password: string) => invoke<void>("unlock_vault", { path, password }),
  lockVault: () => invoke<void>("lock_vault"),
  upgradeVault: () => invoke<void>("upgrade_vault"),
  listEntries: (query: string) => invoke<EntryItem[]>("list_entries", { query }),
  getEntry: (id: string) => invoke<EntryDetail>("get_entry", { id }),
  revealPassword: (id: string) => invoke<string>("reveal_password", { id }),
  copyField: (id: string, field: CopyField) => invoke<number>("copy_field", { id, field }),
  getHistory: (id: string) => invoke<EntryVersion[]>("get_history", { id }),
  revealHistoryPassword: (id: string, index: number) => invoke<string>("reveal_history_password", { id, index }),
  copyHistoryPassword: (id: string, index: number) => invoke<number>("copy_history_password", { id, index }),
  createEntry: (input: EntryInput) => invoke<string>("create_entry", { input }),
  updateEntry: (id: string, input: EntryInput) => invoke<void>("update_entry", { id, input }),
  /** Moves to the Recycle Bin; resolves false if it was deleted permanently instead. */
  deleteEntry: (id: string) => invoke<boolean>("delete_entry", { id }),
  listTrash: () => invoke<TrashItem[]>("list_trash"),
  restoreEntry: (id: string) => invoke<void>("restore_entry", { id }),
  purgeEntry: (id: string) => invoke<void>("purge_entry", { id }),
  emptyTrash: () => invoke<number>("empty_trash"),
  duplicateEntry: (id: string) => invoke<string>("duplicate_entry", { id }),
  getSettings: () => invoke<AppSettings>("get_settings"),
  setSettings: (settings: AppSettings) => invoke<void>("set_settings", { settings }),
  changeMasterPassword: (current: string, next: string) =>
    invoke<void>("change_master_password", { current, new: next }),
  generatePassword: (spec: GeneratorSpec) =>
    invoke<{ password: string; bits: number }>("generate_password", { spec }),
  importPreview: (path: string) => invoke<ImportPreview>("import_preview", { path }),
  importCommit: (skipDuplicates: boolean) =>
    invoke<{ added: number; skippedDuplicates: number }>("import_commit", { skipDuplicates }),
  importCancel: () => invoke<void>("import_cancel"),
  /** Needs the master password and a path from pickExportFile (usable once). */
  exportCsv: (path: string, format: ExportFormat, password: string) =>
    invoke<number>("export_csv", { path, format, password }),
  passwordHealth: () => invoke<PasswordHealth[]>("get_password_health"),
  toggleFavorite: (id: string) => invoke<boolean>("toggle_favorite", { id }),
  openUrl: (id: string) => invoke<void>("open_url", { id }),
  touch: () => invoke<void>("touch"),
  appInfo: () => invoke<AppInfo>("get_app_info"),
  /** force=false only goes online if the user enabled weekly checks and one is due. */
  checkForUpdates: (force: boolean) => invoke<UpdateInfo | null>("check_for_updates", { force }),
  openReleasePage: (url: string) => invoke<void>("open_release_page", { url }),
};
