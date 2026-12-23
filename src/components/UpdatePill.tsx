import { api } from "../api";
import { useAppMeta } from "../appMeta";

/** "Update available" link; renders nothing unless a newer release was found. */
export default function UpdatePill() {
  const { update, info } = useAppMeta();
  if (!update) return null;
  const portable = info?.portable;
  return (
    <button
      className="update-pill"
      onClick={() => api.openReleasePage(update.url).catch(() => {})}
      title={`Open the release page to download version ${update.latest}${portable ? " (portable .zip)" : ""}`}
    >
      Update available: v{update.latest}
    </button>
  );
}
