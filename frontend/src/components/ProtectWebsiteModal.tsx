"use client";

import { useState } from "react";
import { type AuthUser, type ConnectedWebsite, addWebsite, verifyWebsite } from "@/lib/api";

const STORE_URL = "http://localhost:3001";

function deriveName(url: string): string {
  try {
    const parsed = new URL(url);
    if (parsed.hostname === "localhost" || parsed.hostname === "127.0.0.1") {
      return "NexusMart Demo Ecommerce Store";
    }
    return parsed.hostname.slice(0, 100);
  } catch {
    return "Protected Website";
  }
}

export default function ProtectWebsiteModal({
  open,
  onClose,
  authUser,
  onRequireAuth,
  websites,
  onReload,
}: {
  open: boolean;
  onClose: () => void;
  authUser: AuthUser | null;
  onRequireAuth: () => void;
  websites: ConnectedWebsite[];
  onReload: () => Promise<void>;
}) {
  const [url, setUrl] = useState(STORE_URL);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);
  const [connectedUrl, setConnectedUrl] = useState<string | null>(null);

  if (!open) return null;

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setErr(null);
    setMsg(null);
    setConnectedUrl(null);
    if (!authUser || authUser.role === "viewer") {
      onRequireAuth();
      setErr("Sign in as analyst, approver or admin to connect and protect a website.");
      return;
    }
    let normalized = url.trim();
    if (!/^https?:\/\//i.test(normalized)) normalized = `http://${normalized}`;
    normalized = normalized.replace(/\/+$/, "");
    try {
      const parsed = new URL(normalized);
      if (!["http:", "https:"].includes(parsed.protocol)) throw new Error("bad scheme");
    } catch {
      setErr("Enter a valid website URL, for example http://localhost:3001.");
      return;
    }
    setBusy(true);
    try {
      const existing = websites.find((w) => w.url.replace(/\/+$/, "") === normalized);
      const site = existing
        ? await verifyWebsite(existing.site_id)
        : await addWebsite({
            name: deriveName(normalized),
            url: normalized,
            env_type: "isolated_lab",
            monitoring_enabled: true,
          });
      await onReload();
      if (site.status === "connected") {
        setMsg(`${site.name} is connected and protected. Real requests now stream to ARMAR agents.`);
        setConnectedUrl(site.url);
      } else {
        setErr(`Site saved, but the ARMAR sensor check failed: ${site.last_error ?? site.status}`);
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Could not connect the website.");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4 backdrop-blur-sm" role="dialog" aria-modal="true">
      <div className="cmd-card relative w-full max-w-md rounded-2xl border border-edge-bright bg-[#07120f] p-6 shadow-2xl">
        <button
          type="button"
          onClick={onClose}
          className="absolute top-3 right-4 font-mono text-sm text-fog hover:text-ice"
          aria-label="Close"
        >
          ✕
        </button>

        <div className="flex items-center gap-3">
          <div className="flex h-11 w-11 items-center justify-center rounded-xl border border-mint/60 bg-[#0c2b22]">
            <svg viewBox="0 0 24 24" className="h-6 w-6 text-mint" fill="none" stroke="currentColor" strokeWidth="2">
              <path d="M12 3l8 3.5v5.5c0 4.8-3.4 8.2-8 9.5-4.6-1.3-8-4.7-8-9.5V6.5L12 3z" />
              <path d="M9 12l2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
            </svg>
          </div>
          <div>
            <div className="font-display text-2xl font-extrabold tracking-[0.12em] text-ice">ARMAR</div>
            <div className="font-mono text-[10.5px] tracking-[0.16em] text-fog uppercase">Deceive. Detect. Defend.</div>
          </div>
        </div>

        <div className="my-5 h-px bg-edge/70" />

        <h2 className="text-center font-display text-2xl font-extrabold text-ice">Protect your website</h2>
        <p className="mt-2 text-center text-sm text-fog">Connect your website to your AI security team.</p>

        <form onSubmit={(e) => void handleSubmit(e)} className="mt-5 space-y-3">
          <div className="flex items-center gap-2 rounded-xl border border-edge-bright bg-[#04110e] px-3 py-2.5 focus-within:border-mint">
            <svg viewBox="0 0 24 24" className="h-5 w-5 shrink-0 text-fog" fill="none" stroke="currentColor" strokeWidth="1.8">
              <circle cx="12" cy="12" r="9" />
              <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
            </svg>
            <input
              value={url}
              onChange={(e) => setUrl(e.target.value)}
              placeholder="https://mywebsite.com"
              className="w-full bg-transparent font-mono text-sm text-ice placeholder:text-fog/70 focus:outline-none"
              aria-label="Website URL"
            />
          </div>
          <button
            type="submit"
            disabled={busy}
            className="w-full rounded-xl border border-mint/70 bg-[#1d4ed8] px-4 py-3 font-display text-sm font-bold tracking-wide text-white transition-colors hover:bg-[#1e40af] disabled:opacity-50"
          >
            {busy ? "Connecting..." : "Connect & Protect"}
          </button>
        </form>

        <div className="mt-3 flex flex-wrap items-center justify-between gap-2 font-mono text-[10px] text-fog">
          <span>Demo target: <button type="button" onClick={() => setUrl(STORE_URL)} className="text-mint underline">http://localhost:3001</button></span>
          <a href={STORE_URL} target="_blank" rel="noreferrer" className="text-mint hover:underline">Open demo store ↗</a>
        </div>

        {msg && (
          <div className="mt-3 rounded-lg border border-emerald/50 bg-emerald/15 px-3 py-2 font-mono text-[10.5px] text-mint">
            {msg}{" "}
            {connectedUrl && (
              <a href={connectedUrl} target="_blank" rel="noreferrer" className="underline">Open store ↗</a>
            )}
          </div>
        )}
        {err && (
          <div className="mt-3 rounded-lg border border-red/50 bg-red/10 px-3 py-2 font-mono text-[10.5px] text-red-bright">
            {err}
          </div>
        )}

        <p className="mt-4 text-center font-mono text-[9.5px] text-fog">
          Real HTTP reachability &amp; heartbeat verification required · isolated synthetic lab only
        </p>
      </div>
    </div>
  );
}
