import type { ReceiptEvent, ServiceSpec } from '../types/sluice';

export interface ClusterHealthResponse {
  ok: boolean;
  version?: string;
  services?: string[];
  error?: string;
}

export function normalizeClusterUrl(input: string): string | null {
  const trimmed = input.trim().replace(/\/+$/, '');
  if (!trimmed) return null;
  try {
    const parsed = new URL(trimmed);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
      return null;
    }
    return parsed.origin + parsed.pathname.replace(/\/+$/, '');
  } catch {
    return null;
  }
}

export async function probeSluicedCluster(
  baseUrl: string,
  bearerToken?: string,
  signal?: AbortSignal,
): Promise<ClusterHealthResponse> {
  const normalized = normalizeClusterUrl(baseUrl);
  if (!normalized) {
    return {
      ok: false,
      error: 'Enter a valid http:// or https:// sluiced endpoint URL.',
    };
  }

  const headers: Record<string, string> = {
    Accept: 'application/json',
  };
  if (bearerToken && bearerToken.trim()) {
    headers.Authorization = `Bearer ${bearerToken.trim()}`;
  }

  try {
    const res = await fetch(`${normalized}/v1/health`, {
      method: 'GET',
      headers,
      signal,
    });
    if (!res.ok) {
      return {
        ok: false,
        error: `sluiced responded with HTTP ${res.status}. Verify the API URL and token.`,
      };
    }
    const payload = (await res.json().catch(() => ({}))) as Record<string, unknown>;
    return {
      ok: true,
      version: typeof payload.virtax_version === 'string' ? payload.virtax_version : undefined,
      services: Array.isArray(payload.services)
        ? payload.services.filter((s): s is string => typeof s === 'string')
        : undefined,
    };
  } catch (err) {
    if (err instanceof DOMException && err.name === 'AbortError') {
      return { ok: false, error: 'Connection request cancelled.' };
    }
    return {
      ok: false,
      error: `Could not reach ${normalized}/v1/health. Verify sluiced is running with CORS enabled or continue with fixture data.`,
    };
  }
}

export async function pushServiceSpecToCluster(
  baseUrl: string,
  spec: ServiceSpec,
  bearerToken?: string,
): Promise<{ ok: boolean; error?: string }> {
  const normalized = normalizeClusterUrl(baseUrl);
  if (!normalized) {
    return { ok: false, error: 'Invalid sluiced cluster URL.' };
  }
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    Accept: 'application/json',
  };
  if (bearerToken && bearerToken.trim()) {
    headers.Authorization = `Bearer ${bearerToken.trim()}`;
  }

  try {
    const res = await fetch(`${normalized}/v1/services/${encodeURIComponent(spec.name)}`, {
      method: 'PUT',
      headers,
      body: JSON.stringify(spec),
    });
    if (!res.ok) {
      const body = await res.text().catch(() => '');
      return {
        ok: false,
        error: `Cluster rejected ServiceSpec (HTTP ${res.status})${body ? `: ${body.slice(0, 120)}` : ''}`,
      };
    }
    return { ok: true };
  } catch {
    return {
      ok: false,
      error: `Failed to push ServiceSpec to ${normalized}. Connection dropped.`,
    };
  }
}

export function openSluicedEventStream(
  baseUrl: string,
  onEvent: (event: ReceiptEvent) => void,
  onError: (message: string) => void,
): () => void {
  const normalized = normalizeClusterUrl(baseUrl);
  if (!normalized || typeof EventSource === 'undefined') {
    onError('Browser EventSource is unavailable for this endpoint.');
    return () => {};
  }

  const es = new EventSource(`${normalized}/v1/stream`);
  es.onmessage = (msg) => {
    try {
      const parsed = JSON.parse(msg.data) as ReceiptEvent;
      if (parsed && typeof parsed.kind === 'string' && typeof parsed.seq === 'number') {
        onEvent(parsed);
      }
    } catch {
      // Ignore malformed heartbeat comments or non-JSON frames.
    }
  };
  es.onerror = () => {
    onError('SSE /v1/stream disconnected. Reconnecting or switch back to fixture mode.');
  };

  return () => {
    es.close();
  };
}
