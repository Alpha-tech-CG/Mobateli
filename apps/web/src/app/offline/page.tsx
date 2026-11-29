import type { Metadata } from "next";
import { RetryButton } from "./retry";

export const metadata: Metadata = { title: "Hors ligne · CodeGate" };

/**
 * Shown by the service worker when a page is opened without network. Static:
 * it needs no session and shows no data, so nothing stale is ever presented
 * as current.
 */
export default function OfflinePage() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-background px-4 text-foreground">
      <div className="w-full max-w-md space-y-4 text-center">
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src="/logo.webp" alt="" width={64} height={64} className="mx-auto" />
        <h1 className="text-xl font-semibold">Vous êtes hors ligne</h1>
        <p className="text-sm text-muted-foreground">
          CodeGate a besoin du réseau pour afficher des résultats à jour : aucune analyse, vulnérabilité ou rapport n&apos;est
          conservé sur cet appareil. La page se recharge dès que la connexion revient.
        </p>
        <RetryButton />
      </div>
    </main>
  );
}
