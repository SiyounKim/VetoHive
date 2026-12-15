"use client";

import { useCallback, useEffect, useState } from "react";
import { api, type Query } from "./api";
import { useApi } from "./use-api";

/**
 * A newest-first list with "Load older" pagination. The first page refreshes on an interval
 * until older pages are loaded (then refreshing would open a gap between the pages).
 */
export function usePaged<T, R>(
  path: string | null,
  query: Query,
  opts: {
    items: (response: R) => T[];
    cursor: (response: R) => string | number | null;
    cursorParam: string;
    refreshMs?: number;
  },
) {
  const [older, setOlder] = useState<T[]>([]);
  const [olderCursor, setOlderCursor] = useState<string | number | null | undefined>(undefined);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderError, setOlderError] = useState<unknown>(null);
  const queryKey = JSON.stringify(query);
  const first = useApi<R>(path, query, { refreshMs: older.length ? undefined : opts.refreshMs });

  useEffect(() => {
    // New filters: drop pages loaded for the previous ones.
    // eslint-disable-next-line react-hooks/set-state-in-effect
    setOlder([]);
    setOlderCursor(undefined);
  }, [path, queryKey]);

  const { items: pick, cursor: cursorOf, cursorParam } = opts;
  const cursor = olderCursor !== undefined ? olderCursor : first.data ? cursorOf(first.data) : null;

  const loadOlder = useCallback(async () => {
    if (!path || cursor === null || cursor === undefined) return;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      const response = await api.get<R>(path, { ...(JSON.parse(queryKey) as Query), [cursorParam]: cursor });
      setOlder((prev) => [...prev, ...pick(response)]);
      setOlderCursor(cursorOf(response));
    } catch (err) {
      setOlderError(err);
    } finally {
      setLoadingOlder(false);
    }
  }, [path, cursor, queryKey, cursorParam, pick, cursorOf]);

  const items = first.data ? [...pick(first.data), ...older] : [];
  return {
    items,
    data: first.data,
    error: first.error ?? olderError,
    loading: first.loading,
    reload: first.reload,
    hasMore: cursor !== null && cursor !== undefined,
    loadOlder,
    loadingOlder,
  };
}
