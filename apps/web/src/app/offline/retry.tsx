"use client";

import { useEffect } from "react";
import { btn } from "@/components/ui";

/** Retry now, or automatically when the connection comes back. */
export function RetryButton() {
  useEffect(() => {
    const back = () => window.location.reload();
    window.addEventListener("online", back);
    return () => window.removeEventListener("online", back);
  }, []);
  return (
    <button onClick={() => window.location.reload()} className={btn("primary", "sm")}>
      Réessayer
    </button>
  );
}
