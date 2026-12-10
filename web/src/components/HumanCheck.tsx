import { useEffect, useRef, useState } from 'react';
import { ApiError } from '../lib/api';
import { serverConfig, type ServerConfig } from '../lib/config';
import { loadTurnstile, TURNSTILE_HEADER } from '../lib/turnstile';

export function useServerConfig(): ServerConfig | null {
  const [config, setConfig] = useState<ServerConfig | null>(null);
  useEffect(() => {
    let live = true;
    serverConfig().then((c) => live && setConfig(c));
    return () => {
      live = false;
    };
  }, []);
  return config;
}

const FAILED = "The human check didn't load. Reload the page and try again.";
const TIMEOUT_MS = 30_000;

/**
 * Cloudflare Turnstile, when the server turns it on. `headers()` waits for a token if the
 * check is still running. Tokens work once, so call `reset` after each request.
 * 
 * Uses invisible mode by default, or managed (interactive) mode when `forceInteractive` is true.
 * When forceInteractive changes from false to true, the widget is re-rendered in managed mode.
 */
export function useHumanCheck(siteKey: string | null | undefined, forceInteractive = false) {
  const box = useRef<HTMLDivElement>(null);
  const widget = useRef<string | undefined>(undefined);
  const token = useRef<string | null>(null);
  const waiting = useRef<((t: string | null) => void)[]>([]);
  const [failed, setFailed] = useState(false);
  const [currentMode, setCurrentMode] = useState<'interaction-only' | 'always'>('interaction-only');

  useEffect(() => {
    if (!siteKey || !box.current) return;
    
    // Determine target mode
    const targetMode = forceInteractive ? 'always' : 'interaction-only';
    
    // If widget exists and mode hasn't changed, do nothing
    if (widget.current && targetMode === currentMode) return;
    
    // Mode changed: remove old widget and re-render in new mode
    if (widget.current && targetMode !== currentMode) {
      window.turnstile?.remove(widget.current);
      widget.current = undefined;
      token.current = null;
    }
    
    // Render widget in target mode
    let live = true;
    const settle = (t: string | null) => {
      token.current = t;
      if (t) waiting.current.splice(0).forEach((resolve) => resolve(t));
    };
    const fail = () => {
      setFailed(true);
      waiting.current.splice(0).forEach((resolve) => resolve(null));
    };
    loadTurnstile()
      .then((t) => {
        if (!live || !box.current) return;
        widget.current = t.render(box.current, {
          sitekey: siteKey,
          appearance: targetMode,
          callback: settle,
          'expired-callback': () => settle(null),
          'error-callback': fail,
        });
        setCurrentMode(targetMode);
      })
      .catch(() => live && fail());
    return () => {
      live = false;
      if (widget.current) window.turnstile?.remove(widget.current);
      widget.current = undefined;
    };
  }, [siteKey, forceInteractive]); // Removed currentMode from deps to prevent double render

  async function headers(): Promise<Record<string, string>> {
    if (!siteKey) return {};
    if (failed) throw new ApiError(0, 'turnstile', FAILED);
    const t =
      token.current ??
      (await new Promise<string | null>((resolve) => {
        waiting.current.push(resolve);
        window.setTimeout(() => resolve(null), TIMEOUT_MS);
      }));
    if (!t) throw new ApiError(0, 'turnstile', FAILED);
    return { [TURNSTILE_HEADER]: t };
  }

  return {
    element: siteKey ? <div ref={box} className="empty:hidden" /> : null,
    headers,
    reset() {
      token.current = null;
      if (widget.current) window.turnstile?.reset(widget.current);
    },
  };
}
