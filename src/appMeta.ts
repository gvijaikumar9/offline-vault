// App version, portable flag and update status, shared by every screen.
import { useSyncExternalStore } from "react";
import { api, AppInfo, UpdateInfo } from "./api";

interface Meta {
  info: AppInfo | null;
  update: UpdateInfo | null; // set only when a newer release exists
}

let meta: Meta = { info: null, update: null };
const subs = new Set<() => void>();

function set(patch: Partial<Meta>) {
  meta = { ...meta, ...patch };
  subs.forEach((f) => f());
}

export function useAppMeta(): Meta {
  return useSyncExternalStore(
    (f) => {
      subs.add(f);
      return () => subs.delete(f);
    },
    () => meta,
  );
}

/** Load the version, then run the weekly check if the user turned it on. */
export async function initAppMeta() {
  try {
    set({ info: await api.appInfo() });
  } catch {
    return;
  }
  try {
    const u = await api.checkForUpdates(false);
    if (u?.newer) set({ update: u });
  } catch {
    // Offline or GitHub unreachable: stay quiet for automatic checks.
  }
}

/** "Check now": always goes online, returns the result (or throws). */
export async function checkNow(): Promise<UpdateInfo> {
  const u = await api.checkForUpdates(true);
  if (!u) throw new Error("No answer from the update check.");
  set({ update: u.newer ? u : null });
  return u;
}
