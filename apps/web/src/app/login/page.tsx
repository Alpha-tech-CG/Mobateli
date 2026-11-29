"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { api, setToken, ApiError } from "@/lib/api";
import { AuthShell, AuthField, AuthSubmit, authInput } from "@/components/auth-shell";
import { Turnstile } from "@/components/turnstile";

const SSO_ERRORS: Record<string, string> = {
  user_not_provisioned: "Votre compte n'existe pas encore dans CodeGate : demandez à un administrateur de vous inviter.",
  domain_not_allowed: "Votre adresse e-mail n'appartient pas à un domaine autorisé par votre organisation.",
  email_not_verified: "Votre fournisseur d'identité n'a pas confirmé votre adresse e-mail.",
  account_disabled: "Ce compte a été désactivé.",
  user_in_other_org: "Ce compte appartient à une autre organisation.",
  plan_limit_reached: "Votre organisation a atteint le nombre de membres de son plan : demandez à un administrateur de libérer un siège ou de changer de plan.",
  state_expired: "La connexion a pris trop de temps : recommencez.",
  browser_mismatch: "La connexion doit être terminée dans le navigateur où elle a commencé.",
  idp_refused: "Le fournisseur d'identité a refusé la connexion.",
  idp_unreachable: "Le fournisseur d'identité ne répond pas.",
};

export default function LoginPage() {
  const router = useRouter();
  const [email, setEmail] = useState("");
  const [password, setPassword] = useState("");
  const [totp, setTotp] = useState("");
  const [mfa, setMfa] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  // Set once the API asks for a CAPTCHA (after several failures).
  const [captchaSiteKey, setCaptchaSiteKey] = useState<string | null>(null);
  const [captchaToken, setCaptchaToken] = useState<string | null>(null);
  const [captchaRound, setCaptchaRound] = useState(0);

  // Return from the SSO (OIDC): the session arrives in the URL fragment,
  // which is never sent to a server. It is removed from the address bar at once.
  useEffect(() => {
    const params = new URLSearchParams(window.location.hash.slice(1));
    const token = params.get("sso_token");
    const ssoError = params.get("sso_error");
    if (!token && !ssoError) return;
    window.history.replaceState(null, "", window.location.pathname);
    if (token) {
      setToken(token);
      router.replace("/dashboard");
      return;
    }
    setError(SSO_ERRORS[ssoError ?? ""] ?? "La connexion via votre fournisseur d'identité a échoué.");
  }, [router]);

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const body = {
        email,
        password,
        ...(mfa && totp ? { totp } : {}),
        ...(captchaToken ? { captchaToken } : {}),
      };
      const res = await api<{ token: string }>("/api/v1/auth/login", {
        method: "POST",
        body: JSON.stringify(body),
      });
      setToken(res.token);
      router.replace("/dashboard");
    } catch (err) {
      const code = err instanceof ApiError ? err.code : "";
      const captcha = err instanceof ApiError ? (err.body?.captcha as { siteKey?: string } | undefined) : undefined;
      if (captcha?.siteKey) {
        setCaptchaSiteKey(captcha.siteKey);
        // A Turnstile token is single-use: every new attempt needs a new one.
        setCaptchaToken(null);
        setCaptchaRound((n) => n + 1);
      }
      if (code === "captcha_required") {
        setError("Après plusieurs échecs, confirmez que vous n'êtes pas un robot, puis réessayez.");
      } else if (code === "captcha_invalid") {
        setError("La vérification anti-robot a échoué. Recommencez-la.");
      } else if (code === "too_many_attempts") {
        setError("Trop de tentatives. Réessayez dans quelques minutes.");
      } else if (code === "mfa_required") {
        setMfa(true);
        setError("Saisissez le code à 6 chiffres de votre application d'authentification.");
      } else if (code === "invalid_credentials") {
        setError("Email ou mot de passe incorrect.");
      } else if (code === "invalid_totp") {
        setError("Code MFA invalide.");
      } else if (code === "account_disabled") {
        setError("Ce compte a été désactivé.");
      } else {
        setError("Connexion impossible pour le moment. Réessayez dans un instant.");
      }
    } finally {
      setBusy(false);
    }
  }

  return (
    <AuthShell
      title="Connexion"
      subtitle="Accédez à votre espace pour auditer votre code."
      footer={
        <>
          Pas encore de compte ?{" "}
          <Link href="/signup" className="text-white underline-offset-4 hover:underline">
            Créer un compte
          </Link>
        </>
      }
    >
      <form onSubmit={submit} className="space-y-4">
        <AuthField label="Email">
          <input
            type="email"
            required
            autoComplete="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            className={authInput}
          />
        </AuthField>
        <AuthField label="Mot de passe">
          <input
            type="password"
            required
            autoComplete="current-password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            className={authInput}
          />
        </AuthField>
        {mfa ? (
          <AuthField label="Code MFA">
            <input
              inputMode="numeric"
              pattern="\d{6}"
              autoComplete="one-time-code"
              value={totp}
              onChange={(e) => setTotp(e.target.value)}
              className={`${authInput} font-mono tracking-[0.3em]`}
            />
          </AuthField>
        ) : null}
        <p className="-mt-1 text-right text-[13px]">
          <Link href="/forgot-password" className="text-[#9aa3a8] underline-offset-4 hover:text-white hover:underline">
            Mot de passe oublié ?
          </Link>
        </p>
        {captchaSiteKey ? (
          <Turnstile
            siteKey={captchaSiteKey}
            resetKey={captchaRound}
            onToken={setCaptchaToken}
            onError={() => setError("Impossible d'afficher la vérification anti-robot. Rechargez la page.")}
          />
        ) : null}
        {error ? <p className="text-[13px] text-[#e8836f]">{error}</p> : null}
        <AuthSubmit busy={busy || (!!captchaSiteKey && !captchaToken)}>{busy ? "Connexion…" : "Se connecter"}</AuthSubmit>
      </form>
    </AuthShell>
  );
}
