import { useCallback, useEffect, useRef, useState } from "react";
import { AdminApiError, safeAdminError, type AdminApi } from "./api";
import { PAGE_SIZE, useCataloguePage } from "../../shared-ui/CataloguePage";
import type { ProfileSummary } from "./types";

export function useOwnerProfilePage(api: AdminApi, selectedId?: string | null) {
  const page = useCataloguePage();
  const [rows, setRows] = useState<ProfileSummary[]>([]);
  const [selected, setSelected] = useState<ProfileSummary>();
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string>();
  const version = useRef(0);
  const reload = useCallback(async () => {
    const request = ++version.current;
    setLoading(true);
    setError(undefined);
    try {
      const items = await api.listProfiles(undefined, true, 0, PAGE_SIZE, page.search, page.after);
      if (version.current === request) setRows(items);
    } catch (reason) {
      if (version.current === request) setError(safeAdminError(reason, "Could not load profiles."));
    } finally {
      if (version.current === request) setLoading(false);
    }
  }, [api, page.search, page.after]);
  useEffect(() => {
    setRows([]);
    void reload();
    const active = version;
    return () => { active.current++; };
  }, [reload]);
  const onPage = rows.find(row => row.id === selectedId);
  const pinned = onPage ?? (selected?.id === selectedId ? selected : undefined);
  useEffect(() => {
    if (onPage || !selectedId) { setSelected(onPage); return; }
    if (loading) return;
    let current = true;
    api.getProfile(selectedId).then(profile => { if (current) setSelected(profile); }).catch(reason => {
      if (!current) return;
      setSelected(undefined);
      if (!(reason instanceof AdminApiError && reason.status === 404))
        setError(safeAdminError(reason, "Could not load the selected profile."));
    });
    return () => { current = false; };
  }, [api, selectedId, onPage, loading]);
  const options = pinned && !onPage ? [pinned, ...rows] : rows;
  return { page, rows, setRows, pinned, options, reload, loading, error };
}
