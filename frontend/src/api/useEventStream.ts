import { useEffect, useState, useRef } from 'react';
import { SecurityEvent } from '../types';

export function useEventStream(onEvent: (event: SecurityEvent) => void, enabled: boolean = true) {
  const [isConnected, setIsConnected] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const onEventRef = useRef(onEvent);
  onEventRef.current = onEvent;

  useEffect(() => {
    if (!enabled) {
      setIsConnected(false);
      setError(null);
      return;
    }

    let es: EventSource | null = null;
    let reconnectTimeout: number | undefined;
    let isDisposed = false;

    const connect = () => {
      if (isDisposed || !enabled) return;
      try {
        es = new EventSource('/api/events/stream', { withCredentials: true });

        es.onopen = () => {
          if (isDisposed) {
            es?.close();
            return;
          }
          setIsConnected(true);
          setError(null);
        };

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
          reconnectTimeout = window.setTimeout(connect, 3000);
        };
      } catch (err) {
        if (isDisposed) return;
        setIsConnected(false);
        setError(`Failed to connect: ${String(err)}`);
        reconnectTimeout = window.setTimeout(connect, 3000);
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
