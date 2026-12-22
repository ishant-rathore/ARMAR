"use client";

import { useEffect, useState } from "react";
import { type AuthUser, type DemoRole, fetchDemoRoles, loginDemo } from "@/lib/api";

export default function AuthModal({
  open,
  onClose,
  onAuthenticated,
}: {
  open: boolean;
  onClose: () => void;
  onAuthenticated: (user: AuthUser) => void;
}) {
  const [roles, setRoles] = useState<DemoRole[]>([]);
  const [username, setUsername] = useState("approver");
  const [passcode, setPasscode] = useState("armar-approver");
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    if (!open) return;
    fetchDemoRoles()
      .then((res) => setRoles(res.roles))
      .catch(() => setRoles([]));
  }, [open]);

  if (!open) return null;

  const submit = async (u = username, p = passcode) => {
    setBusy(true);
    setError(null);
    try {
      const res = await loginDemo(u, p);
      onAuthenticated(res.user);
      onClose();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Login failed");
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-black/75 p-4 backdrop-blur-sm">
      <div className="cmd-card w-full max-w-md rounded-xl p-5">
        <div className="mb-3 flex items-center justify-between">
          <div>
            <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
              Scoped RBAC Sign-In
            </h2>
            <p className="font-mono text-[10px] text-fog">
              Local synthetic demo identities · enforced server-side
            </p>
          </div>
          <button type="button" onClick={onClose} className="font-mono text-xs text-fog hover:text-ice">
            ✕
          </button>
        </div>

        <div className="mb-4 grid grid-cols-2 gap-2">
          {roles.map((r) => (
            <button
              key={r.username}
              type="button"
              onClick={() => {
                setUsername(r.username);
                setPasscode(r.hint_passcode);
              }}
              className={`rounded-lg border px-2.5 py-2 text-left font-mono text-[10px] transition-colors ${
                username === r.username
                  ? "border-emerald bg-emerald/20 text-mint"
                  : "border-edge bg-[#051612] text-fog hover:border-edge-bright"
              }`}
            >
              <div className="font-bold uppercase text-ice">{r.role}</div>
              <div className="truncate">{r.username}</div>
            </button>
          ))}
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void submit();
          }}
          className="space-y-3"
        >
          <div>
            <label className="mb-1 block font-mono text-[10px] text-fog uppercase">Username</label>
            <input
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              className="w-full rounded-lg border border-edge bg-[#04110e] px-3 py-2 font-mono text-xs text-ice focus:border-emerald focus:outline-none"
            />
          </div>
          <div>
            <label className="mb-1 block font-mono text-[10px] text-fog uppercase">Passcode</label>
            <input
              type="password"
              value={passcode}
              onChange={(e) => setPasscode(e.target.value)}
              className="w-full rounded-lg border border-edge bg-[#04110e] px-3 py-2 font-mono text-xs text-ice focus:border-emerald focus:outline-none"
            />
          </div>
          {error && <p className="font-mono text-[11px] text-red-bright">{error}</p>}
          <div className="flex justify-end gap-2 pt-1">
            <button
              type="button"
              onClick={onClose}
              className="rounded-lg border border-edge px-3 py-1.5 font-mono text-xs text-fog hover:text-ice"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="rounded-lg border border-emerald bg-emerald/25 px-4 py-1.5 font-mono text-xs font-bold text-mint hover:bg-emerald/40 disabled:opacity-50"
            >
              {busy ? "Signing in..." : "Sign In"}
            </button>
          </div>
        </form>
      </div>
    </div>
  );
}
