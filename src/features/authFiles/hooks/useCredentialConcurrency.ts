import { useEffect, useState } from 'react';
import { authFilesApi } from '@/services/api/authFiles';
import { apiClient } from '@/services/api/client';

// Only the visible, connected vault polls. A failed observation is distinct from idle.
export function useCredentialConcurrency(enabled: boolean) {
  const revision = apiClient.getConnectionRevision();
  const [snapshot, setSnapshot] = useState<{
    revision: number;
    active: Map<string, number> | null;
  }>();
  useEffect(() => {
    if (!enabled) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    let pending = false;
    const poll = async () => {
      if (document.hidden || pending || controller.signal.aborted) return;
      clearTimeout(timer);
      pending = true;
      try {
        const active = await authFilesApi.getConcurrency(controller.signal);
        if (!controller.signal.aborted && revision === apiClient.getConnectionRevision()) {
          setSnapshot({ revision, active });
        }
      } catch {
        if (!controller.signal.aborted && revision === apiClient.getConnectionRevision()) {
          setSnapshot({ revision, active: null });
        }
      } finally {
        pending = false;
        if (!controller.signal.aborted) timer = setTimeout(poll, 3000);
      }
    };
    void poll();
    document.addEventListener('visibilitychange', poll);
    return () => {
      controller.abort();
      clearTimeout(timer);
      document.removeEventListener('visibilitychange', poll);
    };
  }, [enabled, revision]);
  return enabled && snapshot?.revision === revision ? snapshot.active : undefined;
}
