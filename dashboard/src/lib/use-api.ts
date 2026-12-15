"use client";

import { useCallback, useEffect, useState } from "react";
import { api, ApiError, type Query } from "./api";

interface Loaded<T> {
  key: string;
  data: T | undefined;
  error: ApiError | undefined;
}

export interface ApiState<T> {
  data: T | undefined;
  error: ApiError | undefined;
  /** True while the current request is in flight; `data` still holds the previous result. */
  loading: boolean;
  reload: () => void;
}

/**
 * GET an admin API resource. Refetches keep the previous data (the caller dims it) instead of
 * flashing a skeleton. Optional polling pauses while the tab is hidden.
 */
export function useApi<T>(path: string | null, query?: Query, opts?: { refreshMs?: number }): ApiState<T> {
  const [generation, setGeneration] = useState(0);
  const [loaded, setLoaded] = useState<Loaded<T>>({ key: "", data: undefined, error: undefined });
  const queryKey = JSON.stringify(query ?? {});
  const key = path ? `${path}?${queryKey}#${generation}` : "";

  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    const parsedQuery = JSON.parse(queryKey) as Query;
    api.get<T>(path, parsedQuery, controller.signal).then(
      (data) => setLoaded({ key, data, error: undefined }),
      (error: unknown) => {
        if (controller.signal.aborted) return;
        const apiError =
          error instanceof ApiError ? error : new ApiError(0, "client_error", "Unexpected client error");
        setLoaded((prev) => ({ key, data: prev.data, error: apiError }));
      },
    );
    return () => controller.abort();
  }, [path, queryKey, key]);

  const refreshMs = opts?.refreshMs;
  useEffect(() => {
    if (!refreshMs) return;
    const id = window.setInterval(() => {
      if (document.visibilityState === "visible") setGeneration((g) => g + 1);
    }, refreshMs);
    return () => window.clearInterval(id);
  }, [refreshMs]);

  const reload = useCallback(() => setGeneration((g) => g + 1), []);
  return {
    data: loaded.data,
    error: loaded.key === key ? loaded.error : undefined,
    loading: path !== null && loaded.key !== key,
    reload,
  };
}
