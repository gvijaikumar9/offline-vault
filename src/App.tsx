import { useCallback, useEffect, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { api, Status } from "./api";
import UnlockScreen from "./components/UnlockScreen";
import VaultScreen from "./components/VaultScreen";
import { setTheme } from "./theme";
import { initAppMeta } from "./appMeta";

export default function App() {
  const [status, setStatus] = useState<Status | null>(null);
  const [lockReason, setLockReason] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      setStatus(await api.status());
    } catch {
      // Status is read from memory in Rust and cannot really fail; keep the last one.
    }
  }, []);

  useEffect(() => {
    api.getSettings().then((s) => setTheme(s.theme)).catch(() => {});
    void initAppMeta();
    void refresh();
    const unlisten = listen<string>("vault-locked", (e) => {
      setLockReason(e.payload === "idle" ? "Locked automatically after inactivity." : "Vault locked.");
      refresh();
    });
    return () => {
      unlisten.then((f) => f());
    };
  }, [refresh]);

  if (!status) return null;

  if (!status.unlocked) {
    return (
      <UnlockScreen
        notice={lockReason}
        onUnlocked={() => {
          setLockReason(null);
          refresh();
        }}
      />
    );
  }

  return (
    <VaultScreen
      status={status}
      onStatusChange={refresh}
      onLocked={(reason) => {
        setLockReason(reason);
        refresh();
      }}
    />
  );
}
