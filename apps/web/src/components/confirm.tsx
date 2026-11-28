"use client";

import { createContext, useCallback, useContext, useEffect, useRef, useState, type ReactNode } from "react";
import { Button } from "@/components/ui";

type ConfirmOptions = {
  title?: string;
  message: ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  /** "danger" for irreversible or destructive actions. */
  tone?: "default" | "danger";
};

type ConfirmFn = (options: ConfirmOptions | string) => Promise<boolean>;

const ConfirmContext = createContext<ConfirmFn | null>(null);

/** Replaces window.confirm() with an accessible modal dialog (native <dialog>). */
export function ConfirmProvider({ children }: { children: ReactNode }) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const resolver = useRef<((ok: boolean) => void) | null>(null);
  const [options, setOptions] = useState<ConfirmOptions | null>(null);

  const confirm = useCallback<ConfirmFn>((input) => {
    const next = typeof input === "string" ? { message: input } : input;
    resolver.current?.(false);
    setOptions(next);
    return new Promise<boolean>((resolve) => {
      resolver.current = resolve;
    });
  }, []);

  useEffect(() => {
    const d = dialogRef.current;
    if (options && d && !d.open) d.showModal();
  }, [options]);

  function close(ok: boolean) {
    resolver.current?.(ok);
    resolver.current = null;
    dialogRef.current?.close();
    setOptions(null);
  }

  return (
    <ConfirmContext.Provider value={confirm}>
      {children}
      <dialog
        ref={dialogRef}
        onCancel={(e) => {
          e.preventDefault();
          close(false);
        }}
        onClick={(e) => {
          if (e.target === e.currentTarget) close(false);
        }}
        aria-labelledby="confirm-title"
        className="m-auto w-[calc(100%-2rem)] max-w-md rounded-lg border border-border bg-card p-0 text-card-foreground shadow-xl backdrop:bg-black/50"
      >
        {options ? (
          <div className="p-5">
            <h2 id="confirm-title" className="text-base font-semibold">
              {options.title ?? (options.tone === "danger" ? "Confirmer l'action" : "Confirmation")}
            </h2>
            <div className="mt-2 text-sm text-muted-foreground">{options.message}</div>
            <div className="mt-5 flex justify-end gap-2">
              <Button variant="secondary" onClick={() => close(false)} autoFocus>
                {options.cancelLabel ?? "Annuler"}
              </Button>
              <Button
                variant={options.tone === "danger" ? "danger" : "primary"}
                className={options.tone === "danger" ? "border-destructive/50" : ""}
                onClick={() => close(true)}
              >
                {options.confirmLabel ?? "Confirmer"}
              </Button>
            </div>
          </div>
        ) : null}
      </dialog>
    </ConfirmContext.Provider>
  );
}

/** Returns an async confirm(): resolves true when the user accepts. */
export function useConfirm(): ConfirmFn {
  const fn = useContext(ConfirmContext);
  if (!fn) throw new Error("useConfirm must be used inside <ConfirmProvider> (provided by <Shell>).");
  return fn;
}
