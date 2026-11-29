"use client";

import { useEffect, useState } from "react";
import { btn } from "@/components/ui";

/**
 * Registers the service worker (production builds only: in development it
 * would fight hot reload), offers a new version instead of swapping it under
 * the user, and says when the device is offline.
 */
export function Pwa() {
  const [waiting, setWaiting] = useState<ServiceWorker | null>(null);
  const [offline, setOffline] = useState(false);

  useEffect(() => {
    const sync = () => setOffline(!navigator.onLine);
    sync();
    window.addEventListener("online", sync);
    window.addEventListener("offline", sync);
    return () => {
      window.removeEventListener("online", sync);
      window.removeEventListener("offline", sync);
    };
  }, []);

  useEffect(() => {
    if (!("serviceWorker" in navigator)) return;
    if (process.env.NODE_ENV !== "production" && process.env.NEXT_PUBLIC_PWA_DEV !== "1") return;

    let reloading = false;
    let timer: number | undefined;
    const onControllerChange = () => {
      // The new version took over after the user accepted it: load it once.
      if (reloading) return;
      reloading = true;
      window.location.reload();
    };
    navigator.serviceWorker.addEventListener("controllerchange", onControllerChange);

    navigator.serviceWorker
      .register("/sw.js", { scope: "/" })
      .then((reg) => {
        // A version already waiting (installed while the tab was closed).
        if (reg.waiting && navigator.serviceWorker.controller) setWaiting(reg.waiting);
        reg.addEventListener("updatefound", () => {
          const next = reg.installing;
          next?.addEventListener("statechange", () => {
            // First install: nothing to replace. Otherwise: a new version is ready.
            if (next.state === "installed" && navigator.serviceWorker.controller) setWaiting(next);
          });
        });
        // Long-lived tabs check for a new deploy every hour.
        timer = window.setInterval(() => void reg.update().catch(() => undefined), 3_600_000);
      })
      .catch(() => undefined);

    return () => {
      window.clearInterval(timer);
      navigator.serviceWorker.removeEventListener("controllerchange", onControllerChange);
    };
  }, []);

  if (!waiting && !offline) return null;
  return (
    <div
      role="status"
      className="fixed inset-x-4 bottom-4 z-50 mx-auto flex max-w-md items-center justify-between gap-3 rounded-lg border border-border bg-background px-4 py-3 text-sm shadow-lg"
    >
      {offline ? (
        <span>Hors ligne : les données affichées peuvent ne plus être à jour.</span>
      ) : (
        <>
          <span>Une nouvelle version de CodeGate est disponible.</span>
          <button
            onClick={() => waiting?.postMessage("SKIP_WAITING")}
            className={`shrink-0 ${btn("primary", "sm")}`}
          >
            Mettre à jour
          </button>
        </>
      )}
    </div>
  );
}
