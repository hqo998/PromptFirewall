import { useEffect, useState, useRef } from 'react';
import { SecurityEvent } from '../types';
import { api } from './client';

export function useEventStream(
  onEvent: (event: SecurityEvent) => void,
  enabled: boolean = true,
  options?: { onLagged?: () => void; onUnauthorized?: () => void }
) {
  const [isConnected, setIsConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;
  const onLaggedRef = useRef(options?.onLagged);
  onLaggedRef.current = options?.onLagged;
  const onUnauthorizedRef = useRef(options?.onUnauthorized);
  onUnauthorizedRef.current = options?.onUnauthorized;

  useEffect(() => {
    if (!enabled) {
      setIsConnected(false);
      setError(null);
      return;
    }

    let es: EventSource | null = null;
    let reconnectTimeout: number | undefined;
    let isDisposed = false;
    let attempt = 0;

    const scheduleReconnect = () => {
      if (isDisposed || !enabled) return;
      const baseMs = Math.min(30000, 1000 * Math.pow(2, attempt));
      const jitterMs = Math.floor(Math.random() * 400);
      attempt = Math.min(attempt + 1, 6);
      reconnectTimeout = window.setTimeout(connect, baseMs + jitterMs);
    };

    const connect = () => {
      if (isDisposed || !enabled) return;
      try {
        es = new EventSource('/api/events/stream', { withCredentials: true });

        es.onopen = () => {
          if (isDisposed) {
            es?.close();
            return;
          }
          attempt = 0;
          setIsConnected(true);
          setError(null);
        };

        es.addEventListener('lagged', () => {
          if (isDisposed) return;
          onLaggedRef.current?.();
        });

        es.onmessage = (e) => {
          if (isDisposed) return;
          try {
            const parsed = JSON.parse(e.data);
            if (parsed && typeof parsed === 'object' && parsed.id && typeof parsed.raw_prompt === 'string') {
              onEventRef.current(parsed as SecurityEvent);
            }
          } catch (err) {
            console.error('Failed to parse SSE event data', err);
          }
        };

        es.onerror = () => {
          if (isDisposed) return;
          setIsConnected(false);
          setError('Live stream disconnected, reconnecting...');
          es?.close();
          es = null;

          // Probe auth session so expired cookies trigger LoginGate instead of infinite 401 loops
          api
            .getAuthSession()
            .then((status) => {
              if (isDisposed) return;
              if (status.auth_required && !status.authenticated) {
                setError('Session expired. Please sign in again.');
                onUnauthorizedRef.current?.();
                return;
              }
              scheduleReconnect();
            })
            .catch(() => {
              if (!isDisposed) scheduleReconnect();
            });
        };
      } catch (err) {
        if (isDisposed) return;
        setIsConnected(false);
        setError(`Failed to connect: ${String(err)}`);
        scheduleReconnect();
      }
    };

    connect();

    return () => {
      isDisposed = true;
      if (reconnectTimeout !== undefined) {
        clearTimeout(reconnectTimeout);
      }
      es?.close();
      es = null;
    };
  }, [enabled]);

  return { isConnected, error };
}
