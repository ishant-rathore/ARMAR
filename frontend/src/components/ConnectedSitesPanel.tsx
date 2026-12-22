"use client";

import { useState } from "react";
import {
  type AuthUser,
  type ConnectedWebsite,
  addWebsite,
  toggleWebsiteMonitoring,
  verifyWebsite,
} from "@/lib/api";

function fmtTime(ts: string | null): string {
  if (!ts) return "never";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toISOString().replace("T", " ").slice(11, 19) + "Z";
}

export default function ConnectedSitesPanel({
  websites,
  onReload,
  authUser,
  onRequireAuth,
}: {
  websites: ConnectedWebsite[];
  onReload: () => Promise<void>;
  authUser: AuthUser | null;
  onRequireAuth: () => void;
}) {
  const [open, setOpen] = useState(false);
  const [showAdd, setShowAdd] = useState(false);
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [url, setUrl] = useState("");
  const [envType, setEnvType] = useState("isolated_lab");
  const [authToken, setAuthToken] = useState("");
  const [msg, setMsg] = useState<string | null>(null);

  const connectedCount = websites.filter((w) => w.status === "connected").length;

  const handleVerify = async (siteId: string) => {
    setVerifyingId(siteId);
    setMsg(null);
    try {
      const res = await verifyWebsite(siteId);
      setMsg(res.status === "connected" ? `Connected: ${res.name}` : `Check failed: ${res.last_error ?? res.status}`);
      await onReload();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Verify failed");
    } finally {
      setVerifyingId(null);
    }
  };

  const handleToggle = async (site: ConnectedWebsite) => {
    if (!authUser || authUser.role === "viewer") {
      onRequireAuth();
      return;
    }
    try {
      await toggleWebsiteMonitoring(site.site_id, !site.monitoring_enabled);
      await onReload();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Failed to toggle monitoring");
    }
  };

  const handleAdd = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authUser || authUser.role === "viewer") {
      onRequireAuth();
      return;
    }
    setMsg(null);
    try {
      await addWebsite({ name, url, env_type: envType, auth_token: authToken || undefined });
      setName("");
      setUrl("");
      setAuthToken("");
      setShowAdd(false);
      setMsg("Website registered and real connectivity check executed.");
      await onReload();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Add website failed");
    }
  };

  return (
    <div className="relative">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        title="Connected Websites & Assets"
        className={`flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 font-mono text-[10.5px] font-bold transition-colors ${
          connectedCount > 0
            ? "border-emerald/80 bg-emerald/15 text-mint cmd-glow-emerald"
            : "border-edge-bright bg-[#061c17] text-ice hover:border-emerald"
        }`}
      >
        <svg viewBox="0 0 24 24" className="h-4 w-4" fill="none" stroke="currentColor" strokeWidth="1.9">
          <circle cx="12" cy="12" r="9" />
          <path d="M3 12h18M12 3a14 14 0 0 1 0 18M12 3a14 14 0 0 0 0 18" />
        </svg>
        <span className="hidden sm:inline">Assets</span>
        <span
          className={`rounded-full px-1.5 py-0.2 text-[9px] ${
            connectedCount > 0 ? "bg-emerald text-[#03120e]" : "bg-hull text-fog"
          }`}
        >
          {connectedCount}/{websites.length}
        </span>
      </button>

      {open && (
        <div className="cmd-card absolute right-0 z-50 mt-2 w-[360px] max-w-[92vw] rounded-xl p-3.5 shadow-2xl">
          <div className="mb-2.5 flex items-center justify-between border-b border-edge/60 pb-2">
            <div>
              <h3 className="font-display text-xs font-bold tracking-widest text-mint uppercase">
                ARMAR Connected Assets
              </h3>
              <p className="font-mono text-[9.5px] text-fog">Real HTTP reachability &amp; heartbeat verification</p>
            </div>
            <button type="button" onClick={() => setOpen(false)} className="font-mono text-xs text-fog hover:text-ice">
              ✕
            </button>
          </div>

          {msg && (
            <div className="mb-2 rounded border border-emerald/40 bg-[#051a15] px-2 py-1 font-mono text-[9.5px] text-mint">
              {msg}
            </div>
          )}

          <div className="max-h-64 space-y-2 overflow-y-auto pr-0.5">
            {websites.map((w, idx) => (
              <div key={w.site_id} className="rounded-lg border border-edge/70 bg-[#051612] p-2.5 font-mono text-[10px]">
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="truncate font-bold text-ice">
                      {idx + 1}. {w.name}
                    </div>
                    <div className="truncate text-fog">{w.url}</div>
                  </div>
                  <span
                    className={`shrink-0 rounded border px-1.5 py-0.5 text-[9px] font-bold uppercase ${
                      w.status === "connected"
                        ? "border-emerald/70 bg-emerald/15 text-mint"
                        : "border-red/50 bg-red/15 text-red-bright"
                    }`}
                  >
                    {w.status}
                  </span>
                </div>
                <div className="mt-1.5 flex flex-wrap gap-x-3 gap-y-0.5 text-[9.5px] text-fog">
                  <span>Threats: <strong className="text-amber-bright">{w.detected_threats}</strong></span>
                  <span>Heartbeat: {fmtTime(w.last_heartbeat_at)}</span>
                  <span>Mon: <strong className={w.monitoring_enabled ? "text-mint" : "text-fog"}>{w.monitoring_enabled ? "Active" : "Paused"}</strong></span>
                </div>
                {w.last_error && w.status !== "connected" && (
                  <div className="mt-1 truncate text-[9px] text-red-bright/90" title={w.last_error}>
                    {w.last_error}
                  </div>
                )}
                <div className="mt-2 flex flex-wrap gap-2">
                  <button
                    type="button"
                    disabled={verifyingId === w.site_id}
                    onClick={() => void handleVerify(w.site_id)}
                    className="rounded border border-emerald/70 bg-emerald/15 px-2 py-0.5 text-[9.5px] text-mint hover:bg-emerald/30 disabled:opacity-50"
                  >
                    {verifyingId === w.site_id ? "Checking..." : "Verify Connection"}
                  </button>
                  <button
                    type="button"
                    onClick={() => void handleToggle(w)}
                    className="rounded border border-edge bg-hull/50 px-2 py-0.5 text-[9.5px] text-ice hover:border-emerald"
                  >
                    {w.monitoring_enabled ? "Pause" : "Enable"}
                  </button>
                  <a
                    href={w.url}
                    target="_blank"
                    rel="noreferrer"
                    className="rounded border border-teal/60 bg-teal/10 px-2 py-0.5 text-[9.5px] text-ice hover:border-mint"
                  >
                    Open Site ↗
                  </a>
                </div>
              </div>
            ))}
          </div>

          <div className="mt-2.5 border-t border-edge/60 pt-2.5">
            {!showAdd ? (
              <button
                type="button"
                onClick={() => setShowAdd(true)}
                className="w-full rounded-lg border border-emerald/70 bg-emerald/15 py-1.5 font-mono text-[10.5px] font-bold text-mint hover:bg-emerald/30"
              >
                + Add Website
              </button>
            ) : (
              <form onSubmit={(e) => void handleAdd(e)} className="space-y-2 font-mono text-[10px]">
                <input
                  required
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  placeholder="Website name"
                  className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice focus:border-emerald focus:outline-none"
                />
                <input
                  required
                  value={url}
                  onChange={(e) => setUrl(e.target.value)}
                  placeholder="http://localhost:3001"
                  className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice focus:border-emerald focus:outline-none"
                />
                <select
                  value={envType}
                  onChange={(e) => setEnvType(e.target.value)}
                  className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice"
                >
                  <option value="isolated_lab">Isolated Test Lab</option>
                  <option value="staging">Authorized Staging</option>
                  <option value="internal">Internal Service</option>
                </select>
                <input
                  type="password"
                  value={authToken}
                  onChange={(e) => setAuthToken(e.target.value)}
                  placeholder="Optional integration token (encrypted)"
                  className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice"
                />
                <div className="flex gap-2">
                  <button type="submit" className="flex-1 rounded border border-emerald bg-emerald/25 py-1 font-bold text-mint hover:bg-emerald/40">
                    Connect &amp; Verify
                  </button>
                  <button type="button" onClick={() => setShowAdd(false)} className="rounded border border-edge px-2.5 py-1 text-fog hover:text-ice">
                    Cancel
                  </button>
                </div>
              </form>
            )}
          </div>
        </div>
      )}
    </div>
  );
}
