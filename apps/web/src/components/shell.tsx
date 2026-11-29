"use client";

import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import { useEffect, useState, type ReactNode } from "react";
import {
  LayoutDashboard,
  GitPullRequest,
  ScrollText,
  Plug,
  FileClock,
  Bot,
  Rocket,
  Server,
  KeyRound,
  DatabaseBackup,
  ShieldCheck,
  ClipboardCheck,
  ScanSearch,
  Users,
  LogOut,
  Bug,
  Boxes,
  KeySquare,
  Globe,
  LogIn,
  ListChecks,
  Siren,
  Gauge,
  UserRound,
  CreditCard,
  FolderGit2,
  SlidersHorizontal,
  Menu,
  X,
  ChevronUp,
  ChevronRight,
  Code2,
  Network,
  Landmark,
  Settings,
  BookOpen,
  type LucideIcon,
} from "lucide-react";
import { api, clearToken, getSession, getToken } from "@/lib/api";
import { ConfirmProvider } from "@/components/confirm";

type NavItem = { href: string; label: string; icon: LucideIcon };
type NavGroup = { id: string; title: string; icon: LucideIcon; items: NavItem[] };

/**
 * What most people open every day: always visible, at the top.
 * Everything else sits in a few groups that unfold on demand, so the menu
 * reads in one glance instead of a long list of 27 links.
 */
const ESSENTIALS: NavItem[] = [
  { href: "/dashboard", label: "Vue d'ensemble", icon: LayoutDashboard },
  { href: "/vulnerabilities", label: "Vulnérabilités", icon: Bug },
  { href: "/pull-requests", label: "Pull requests", icon: GitPullRequest },
  { href: "/incidents", label: "Incidents", icon: Siren },
  { href: "/approvals", label: "Approbations", icon: ClipboardCheck },
];

const GROUPS: NavGroup[] = [
  {
    id: "code",
    title: "Code",
    icon: Code2,
    items: [
      { href: "/repositories", label: "Dépôts", icon: FolderGit2 },
      { href: "/scans", label: "Analyser un dépôt", icon: ScanSearch },
      { href: "/policies", label: "Politiques", icon: ScrollText },
      { href: "/deployments", label: "Déploiements", icon: Rocket },
      { href: "/agent-guard", label: "Agents IA", icon: Bot },
    ],
  },
  {
    id: "infra",
    title: "Infrastructure",
    icon: Network,
    items: [
      { href: "/web-targets", label: "Applications web", icon: Globe },
      { href: "/servers", label: "Serveurs", icon: Server },
      { href: "/backups", label: "Sauvegardes", icon: DatabaseBackup },
      { href: "/bruteforce", label: "Tests de connexion", icon: KeyRound },
      { href: "/assets", label: "Inventaire des actifs", icon: Boxes },
    ],
  },
  {
    id: "governance",
    title: "Pilotage et conformité",
    icon: Landmark,
    items: [
      { href: "/executive", label: "Vue direction", icon: Gauge },
      { href: "/compliance", label: "Conformité", icon: ListChecks },
      { href: "/audit", label: "Journal d'audit", icon: FileClock },
    ],
  },
  {
    id: "settings",
    title: "Paramètres",
    icon: Settings,
    items: [
      { href: "/integrations", label: "Intégrations", icon: Plug },
      { href: "/members", label: "Membres", icon: Users },
      { href: "/settings/analysis", label: "Règles d'analyse", icon: SlidersHorizontal },
      { href: "/settings/api-keys", label: "Clés d'API", icon: KeySquare },
      { href: "/settings/sso", label: "Connexion SSO", icon: LogIn },
      { href: "/settings/billing", label: "Facturation", icon: CreditCard },
    ],
  },
];

const OPEN_GROUPS_KEY = "codegate.nav.open";

/** Groups the viewer opened last time (a per-browser convenience, never required). */
function readOpenGroups(): string[] {
  try {
    const v: unknown = JSON.parse(window.localStorage.getItem(OPEN_GROUPS_KEY) ?? "[]");
    return Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : [];
  } catch {
    return [];
  }
}

function writeOpenGroups(ids: string[]) {
  try {
    window.localStorage.setItem(OPEN_GROUPS_KEY, JSON.stringify(ids));
  } catch {
    /* private mode, blocked storage: the menu still works */
  }
}

const ACCOUNT_NAV: NavItem[] = [
  { href: "/account", label: "Mon compte", icon: UserRound },
  { href: "/settings/security", label: "Sécurité du compte", icon: ShieldCheck },
  { href: "/guide", label: "Guide d'utilisation", icon: BookOpen },
];

function isActive(pathname: string, href: string): boolean {
  return pathname === href || pathname.startsWith(`${href}/`);
}

function NavGroupSection({
  group,
  pathname,
  open,
  onToggle,
}: {
  group: NavGroup;
  pathname: string;
  open: boolean;
  onToggle: () => void;
}) {
  const Icon = group.icon;
  const hasActive = group.items.some((i) => isActive(pathname, i.href));
  return (
    <li>
      <button
        type="button"
        onClick={onToggle}
        aria-expanded={open}
        className={`flex w-full cursor-pointer items-center gap-3 rounded-md px-3 py-2 text-left text-sm transition-colors duration-150 hover:bg-muted ${
          hasActive && !open ? "font-medium text-foreground" : "text-foreground/80"
        }`}
      >
        <Icon className="size-4 shrink-0" aria-hidden />
        <span className="flex-1 truncate">{group.title}</span>
        {hasActive && !open ? <span className="size-1.5 rounded-full bg-primary" aria-label="contient la page en cours" /> : null}
        <ChevronRight
          className={`size-4 shrink-0 text-muted-foreground transition-transform ${open ? "rotate-90" : ""}`}
          aria-hidden
        />
      </button>
      {open ? (
        <ul className="ml-[1.375rem] mt-0.5 space-y-0.5 border-l border-border pl-2">
          {group.items.map((item) => (
            <li key={item.href}>
              <NavLink item={item} pathname={pathname} />
            </li>
          ))}
        </ul>
      ) : null}
    </li>
  );
}

function NavLink({ item, pathname }: { item: NavItem; pathname: string }) {
  const active = isActive(pathname, item.href);
  const Icon = item.icon;
  return (
    <Link
      href={item.href}
      aria-current={active ? "page" : undefined}
      className={`flex items-center gap-3 rounded-md px-3 py-2 text-sm transition-colors duration-150 ${
        active ? "bg-primary font-medium text-on-primary" : "text-foreground/80 hover:bg-muted hover:text-foreground"
      }`}
    >
      <Icon className="size-4 shrink-0" aria-hidden />
      <span className="truncate">{item.label}</span>
    </Link>
  );
}

/** App shell with sidebar nav + client-side auth guard. */
export function Shell({ children }: { children: ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [ready, setReady] = useState(false);

  const [needsMfa, setNeedsMfa] = useState(false);
  const [unverified, setUnverified] = useState<string | null>(null);
  const [resend, setResend] = useState<"idle" | "sending" | "sent" | "error">("idle");
  const [email, setEmail] = useState<string | null>(null);
  const [role, setRole] = useState<string | null>(null);
  const [menuOpen, setMenuOpen] = useState(false);
  const [userMenu, setUserMenu] = useState(false);
  const [openGroups, setOpenGroups] = useState<string[] | null>(null);

  // Remembered groups, plus the one holding the current page.
  useEffect(() => {
    const current = GROUPS.find((g) => g.items.some((i) => isActive(pathname, i.href)))?.id;
    setOpenGroups((prev) => {
      const base = prev ?? readOpenGroups();
      return current && !base.includes(current) ? [...base, current] : base;
    });
  }, [pathname]);

  function toggleGroup(id: string) {
    setOpenGroups((prev) => {
      const list = prev ?? [];
      const next = list.includes(id) ? list.filter((g) => g !== id) : [...list, id];
      writeOpenGroups(next);
      return next;
    });
  }

  // Close the mobile drawer whenever the route changes.
  useEffect(() => {
    setMenuOpen(false);
  }, [pathname]);

  useEffect(() => {
    const session = getSession();
    // Expired sessions (cahier §10.2) go back to login.
    if (!getToken() || !session || (session.exp && session.exp * 1000 < Date.now())) {
      clearToken();
      router.replace("/login");
      return;
    }
    setNeedsMfa((session.role === "owner" || session.role === "admin") && !session.mfa);
    setRole(session.role ?? null);
    setReady(true);
    api<{ user: { email: string; emailVerified: boolean } }>("/api/v1/me")
      .then((r) => {
        setEmail(r.user.email);
        setUnverified(r.user.emailVerified ? null : r.user.email);
      })
      .catch(() => undefined);
  }, [router]);

  async function resendVerification() {
    setResend("sending");
    try {
      const r = await api<{ sent: boolean; alreadyVerified: boolean }>("/api/v1/auth/verify-email/resend", { method: "POST" });
      if (r.alreadyVerified) setUnverified(null);
      setResend(r.sent || r.alreadyVerified ? "sent" : "error");
    } catch {
      setResend("error");
    }
  }

  if (!ready) return null;

  function logout() {
    clearToken();
    router.replace("/login");
  }

  const sidebar = (
    <>
      <div className="flex items-center justify-between gap-2 px-5 py-4">
        <Link href="/dashboard" className="flex items-center gap-2">
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/logo.webp" alt="" className="size-7" />
          <span className="font-mono text-lg font-semibold">CodeGate</span>
        </Link>
        <button
          type="button"
          onClick={() => setMenuOpen(false)}
          className="cursor-pointer rounded-md p-1.5 text-muted-foreground hover:bg-muted lg:hidden"
          aria-label="Fermer le menu"
        >
          <X className="size-5" aria-hidden />
        </button>
      </div>
      <nav className="flex-1 overflow-y-auto px-2 pb-4" aria-label="Navigation principale">
        <ul className="space-y-0.5">
          {ESSENTIALS.map((item) => (
            <li key={item.href}>
              <NavLink item={item} pathname={pathname} />
            </li>
          ))}
        </ul>
        <div className="mx-3 my-3 border-t border-border" />
        <ul className="space-y-0.5">
          {GROUPS.map((group) => (
            <NavGroupSection
              key={group.id}
              group={group}
              pathname={pathname}
              open={(openGroups ?? []).includes(group.id)}
              onToggle={() => toggleGroup(group.id)}
            />
          ))}
        </ul>
      </nav>
      <div className="border-t border-border p-2">
        {userMenu ? (
          <ul className="mb-1 space-y-0.5">
            {ACCOUNT_NAV.map((item) => (
              <li key={item.href}>
                <NavLink item={item} pathname={pathname} />
              </li>
            ))}
            <li>
              <button
                type="button"
                onClick={logout}
                className="flex w-full cursor-pointer items-center gap-3 rounded-md px-3 py-1.5 text-sm text-muted-foreground transition-colors duration-150 hover:bg-muted hover:text-foreground"
              >
                <LogOut className="size-4" aria-hidden />
                Se déconnecter
              </button>
            </li>
          </ul>
        ) : null}
        <button
          type="button"
          onClick={() => setUserMenu((v) => !v)}
          aria-expanded={userMenu}
          className="flex w-full cursor-pointer items-center gap-3 rounded-md px-3 py-2 text-left text-sm transition-colors duration-150 hover:bg-muted"
        >
          <span className="flex size-7 shrink-0 items-center justify-center rounded-full bg-muted font-mono text-xs font-semibold uppercase">
            {(email ?? "?").slice(0, 1)}
          </span>
          <span className="min-w-0 flex-1">
            <span className="block truncate font-medium">{email ?? "Mon compte"}</span>
            {role ? <span className="block text-xs capitalize text-muted-foreground">{role}</span> : null}
          </span>
          <ChevronUp
            className={`size-4 text-muted-foreground transition-transform ${userMenu ? "" : "rotate-180"}`}
            aria-hidden
          />
        </button>
      </div>
    </>
  );

  return (
    <ConfirmProvider>
      <div className="flex min-h-screen">
        {/* Desktop sidebar */}
        <aside className="sticky top-0 hidden h-screen w-64 shrink-0 flex-col border-r border-border bg-card lg:flex">
          {sidebar}
        </aside>

        {/* Mobile drawer */}
        {menuOpen ? (
          <div className="fixed inset-0 z-40 lg:hidden" role="dialog" aria-modal="true" aria-label="Menu">
            <button
              type="button"
              className="absolute inset-0 cursor-default bg-black/50"
              aria-label="Fermer le menu"
              onClick={() => setMenuOpen(false)}
            />
            <aside className="relative flex h-full w-72 max-w-[85%] flex-col border-r border-border bg-card shadow-xl">
              {sidebar}
            </aside>
          </div>
        ) : null}

        <div className="flex min-w-0 flex-1 flex-col">
          <div className="sticky top-0 z-30 flex items-center gap-3 border-b border-border bg-card/95 px-4 py-3 backdrop-blur lg:hidden">
            <button
              type="button"
              onClick={() => setMenuOpen(true)}
              className="cursor-pointer rounded-md p-1.5 hover:bg-muted"
              aria-label="Ouvrir le menu"
              aria-expanded={menuOpen}
            >
              <Menu className="size-5" aria-hidden />
            </button>
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/logo.webp" alt="" className="size-6" />
            <span className="font-mono font-semibold">CodeGate</span>
          </div>
          <main className="min-w-0 flex-1 overflow-x-hidden px-4 py-6 sm:px-6 lg:px-8">
            <div className="mx-auto max-w-7xl">
              {unverified ? (
                <div
                  className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-muted/60 px-4 py-3 text-sm"
                  role="status"
                >
                  <span>
                    Confirmez votre adresse <span className="font-medium">{unverified}</span> avec le lien reçu par
                    email pour recevoir les alertes de sécurité.
                    {resend === "sent"
                      ? " Nouveau lien envoyé."
                      : resend === "error"
                        ? " Envoi impossible, réessayez plus tard."
                        : ""}
                  </span>
                  <button
                    type="button"
                    onClick={() => void resendVerification()}
                    disabled={resend === "sending" || resend === "sent"}
                    className="cursor-pointer rounded-md border border-border px-3 py-1.5 text-sm font-medium hover:bg-muted disabled:cursor-default disabled:opacity-60"
                  >
                    {resend === "sending" ? "Envoi…" : "Renvoyer le lien"}
                  </button>
                </div>
              ) : null}
              {needsMfa && pathname !== "/settings/security" ? (
                <div className="mb-6 flex flex-wrap items-center justify-between gap-3 rounded-lg border border-warning/40 bg-warning/10 px-4 py-3 text-sm">
                  <span>
                    La double authentification (MFA) est obligatoire pour les administrateurs : les actions
                    d&apos;administration restent bloquées jusqu&apos;à son activation.
                  </span>
                  <Link
                    href="/settings/security"
                    className="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-on-primary hover:opacity-90"
                  >
                    Activer la MFA
                  </Link>
                </div>
              ) : null}
              {children}
            </div>
          </main>
        </div>
      </div>
    </ConfirmProvider>
  );
}
