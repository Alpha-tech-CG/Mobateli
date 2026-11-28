import type { Severity } from "@codegate/shared";
import type { AddedLine } from "./diff.js";
import type { FindingResult } from "./types.js";

/**
 * Infrastructure as Code rules (extension plateforme §4.5, phase B):
 * Terraform, Kubernetes manifests and Helm templates, CloudFormation. Each
 * rule targets one concrete misconfiguration and points at the file and line;
 * a clean file produces nothing. Rules that depend on a neighbouring setting
 * (an open CIDR is only critical on an admin port) look at the lines around
 * the match in the same file, which works on a PR diff and on a full file.
 */

const TERRAFORM = /\.tf$/i;
const YAML = /\.ya?ml$/i;
const HELM_TEMPLATE = /(^|\/)templates\/[^/]+\.(ya?ml|tpl)$/i;
const K8S_DIR = /(^|\/)(k8s|kubernetes|manifests?|deploy(ment)?s?|charts?|helm|kustomize|overlays|base)\//i;
const CFN_FILE = /(^|\/)[^/]*(cloudformation|cfn|template|stack)[^/]*\.(ya?ml|json)$/i;

/** Ports that must never be open to the whole Internet. */
const ADMIN_PORTS = new Map<number, string>([
  [22, "SSH"],
  [3389, "RDP"],
  [5432, "PostgreSQL"],
  [3306, "MySQL"],
  [1433, "SQL Server"],
  [6379, "Redis"],
  [27017, "MongoDB"],
  [9200, "Elasticsearch"],
  [2375, "Docker API"],
  [2376, "Docker API"],
  [6443, "API Kubernetes"],
  [10250, "kubelet"],
  [5601, "Kibana"],
  [11211, "Memcached"],
]);

interface Rule {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  cwe: string;
  owasp: string;
}

const R = {
  sgOpenAdmin: {
    id: "IAC_OPEN_ADMIN_PORT",
    severity: "critical",
    title: "Port d'administration ouvert à tout Internet",
    description: "Une règle réseau autorise 0.0.0.0/0 (ou ::/0) sur un port d'administration ou de base de données : il devient joignable par n'importe qui.",
    remediation: "Limitez la source à vos adresses (VPN, bastion, plage de l'entreprise) ou passez par un accès sans port public (SSM, IAP, tunnel).",
    cwe: "CWE-284",
    owasp: "A05",
  },
  sgOpenAny: {
    id: "IAC_OPEN_INGRESS",
    severity: "medium",
    title: "Règle d'entrée ouverte à tout Internet",
    description: "Une règle réseau autorise 0.0.0.0/0 (ou ::/0). Acceptable pour 80/443 derrière un équilibreur ; à justifier pour tout autre port.",
    remediation: "Vérifiez que ce port doit être public ; sinon restreignez la source.",
    cwe: "CWE-284",
    owasp: "A05",
  },
  publicBucket: {
    id: "IAC_PUBLIC_BUCKET",
    severity: "high",
    title: "Stockage objet public",
    description: "Le bucket est lisible (voire modifiable) par n'importe qui sur Internet.",
    remediation: "Retirez l'ACL publique, activez le blocage d'accès public, et servez les fichiers publics via un CDN avec une origine privée.",
    cwe: "CWE-732",
    owasp: "A01",
  },
  publicAccessBlockOff: {
    id: "IAC_PUBLIC_ACCESS_BLOCK_DISABLED",
    severity: "high",
    title: "Blocage d'accès public du bucket désactivé",
    description: "Une option du blocage d'accès public S3 est à false : une ACL ou une politique peut rendre les objets publics.",
    remediation: "Mettez `block_public_acls`, `block_public_policy`, `ignore_public_acls` et `restrict_public_buckets` à true.",
    cwe: "CWE-732",
    owasp: "A01",
  },
  unencrypted: {
    id: "IAC_UNENCRYPTED_STORAGE",
    severity: "high",
    title: "Stockage non chiffré au repos",
    description: "Une base, un disque ou un volume est déclaré sans chiffrement : une copie (snapshot, disque réaffecté) expose les données en clair.",
    remediation: "Activez le chiffrement (`storage_encrypted = true`, `encrypted = true`) avec une clé KMS gérée.",
    cwe: "CWE-311",
    owasp: "A02",
  },
  publicDb: {
    id: "IAC_PUBLIC_DATABASE",
    severity: "high",
    title: "Base de données accessible publiquement",
    description: "`publicly_accessible = true` donne à l'instance une adresse publique.",
    remediation: "Mettez `publicly_accessible = false` et accédez à la base depuis le réseau privé.",
    cwe: "CWE-284",
    owasp: "A05",
  },
  iamWildcard: {
    id: "IAC_IAM_WILDCARD_ACTION",
    severity: "high",
    title: "Politique IAM avec toutes les actions (*)",
    description: "Une politique autorise `*` : le moindre accès compromis donne tous les droits sur le service ou le compte.",
    remediation: "Listez uniquement les actions nécessaires (moindre privilège) et restreignez les ressources.",
    cwe: "CWE-269",
    owasp: "A01",
  },
  iamPublicPrincipal: {
    id: "IAC_PUBLIC_PRINCIPAL",
    severity: "high",
    title: "Politique ouverte à n'importe quel principal (*)",
    description: "`Principal: *` autorise n'importe quel compte AWS, voire un anonyme, à utiliser la ressource ou à assumer le rôle.",
    remediation: "Nommez les comptes ou rôles autorisés et ajoutez des conditions (aws:PrincipalOrgID, aws:SourceArn…).",
    cwe: "CWE-284",
    owasp: "A01",
  },
  hardcodedSecret: {
    id: "IAC_HARDCODED_SECRET",
    severity: "high",
    title: "Secret écrit en clair dans l'IaC",
    description: "Un mot de passe ou une clé est une valeur littérale : il finit dans le dépôt, le state Terraform et les journaux de plan.",
    remediation: "Passez par une variable sensible, un gestionnaire de secrets (Vault, Secrets Manager) ou un mot de passe généré et géré par le fournisseur.",
    cwe: "CWE-798",
    owasp: "A07",
  },
  imdsv1: {
    id: "IAC_IMDSV1_ALLOWED",
    severity: "medium",
    title: "Métadonnées d'instance v1 autorisées",
    description: "`http_tokens = \"optional\"` laisse l'IMDSv1 actif : une faille SSRF suffit à voler les identifiants de l'instance.",
    remediation: "Imposez IMDSv2 : `http_tokens = \"required\"`.",
    cwe: "CWE-918",
    owasp: "A10",
  },
  privileged: {
    id: "K8S_PRIVILEGED_CONTAINER",
    severity: "critical",
    title: "Conteneur Kubernetes privilégié",
    description: "Un conteneur privilégié a un accès quasi complet au nœud : sa compromission compromet le nœud et ses voisins.",
    remediation: "Retirez `privileged: true` ; accordez au besoin une capacité précise.",
    cwe: "CWE-250",
    owasp: "A05",
  },
  privEscalation: {
    id: "K8S_ALLOW_PRIVILEGE_ESCALATION",
    severity: "high",
    title: "Élévation de privilèges autorisée dans le conteneur",
    description: "`allowPrivilegeEscalation: true` permet à un processus de gagner plus de droits que son parent (setuid).",
    remediation: "Mettez `allowPrivilegeEscalation: false` dans le securityContext.",
    cwe: "CWE-269",
    owasp: "A05",
  },
  hostNamespace: {
    id: "K8S_HOST_NAMESPACE",
    severity: "high",
    title: "Pod partageant un espace de noms de l'hôte",
    description: "hostNetwork / hostPID / hostIPC donne au pod la vue réseau ou processus du nœud.",
    remediation: "Retirez ces options sauf pour un composant système qui l'exige (CNI, agent de supervision) et documentez-le.",
    cwe: "CWE-668",
    owasp: "A05",
  },
  hostPath: {
    id: "K8S_HOSTPATH_MOUNT",
    severity: "medium",
    title: "Volume hostPath monté",
    description: "Monter un chemin du nœud expose ses fichiers au conteneur ; certains chemins (/, /var/run/docker.sock, /etc) permettent d'en prendre le contrôle.",
    remediation: "Préférez des volumes persistants ou emptyDir ; si hostPath est nécessaire, en lecture seule et sur un chemin précis.",
    cwe: "CWE-668",
    owasp: "A05",
  },
  runAsRoot: {
    id: "K8S_RUN_AS_ROOT",
    severity: "high",
    title: "Conteneur exécuté en root",
    description: "`runAsUser: 0` ou `runAsNonRoot: false` : une faille dans l'application s'exécute avec l'UID 0.",
    remediation: "Mettez `runAsNonRoot: true` et un `runAsUser` non nul.",
    cwe: "CWE-250",
    owasp: "A05",
  },
  dangerousCap: {
    id: "K8S_DANGEROUS_CAPABILITY",
    severity: "high",
    title: "Capacité Linux dangereuse ajoutée",
    description: "SYS_ADMIN, NET_ADMIN, SYS_PTRACE ou ALL donnent au conteneur des moyens de s'échapper ou d'espionner le nœud.",
    remediation: "Retirez cette capacité ; partez de `drop: [\"ALL\"]` et n'ajoutez que le strict nécessaire (ex. NET_BIND_SERVICE).",
    cwe: "CWE-250",
    owasp: "A05",
  },
  latestImage: {
    id: "K8S_UNPINNED_IMAGE",
    severity: "low",
    title: "Image de conteneur non épinglée",
    description: "Le tag `latest` (ou l'absence de tag) change sans prévenir : un déploiement peut tirer une image différente de celle testée.",
    remediation: "Épinglez une version précise, idéalement par digest (`image@sha256:…`).",
    cwe: "CWE-1104",
    owasp: "A06",
  },
  envSecret: {
    id: "K8S_SECRET_IN_ENV_VALUE",
    severity: "high",
    title: "Secret en clair dans une variable d'environnement",
    description: "Une variable dont le nom évoque un secret reçoit une valeur littérale dans le manifeste.",
    remediation: "Utilisez `valueFrom.secretKeyRef` (Secret Kubernetes, idéalement géré par External Secrets / Sealed Secrets).",
    cwe: "CWE-798",
    owasp: "A07",
  },
  clusterAdmin: {
    id: "K8S_CLUSTER_ADMIN_BINDING",
    severity: "high",
    title: "Liaison au rôle cluster-admin",
    description: "Ce compte reçoit tous les droits sur tout le cluster.",
    remediation: "Créez un rôle limité aux ressources et verbes nécessaires, dans un namespace si possible.",
    cwe: "CWE-269",
    owasp: "A01",
  },
} satisfies Record<string, Rule>;

type FileKind = "terraform" | "kubernetes" | "cloudformation" | null;

function kindOf(file: string, lines: string[]): FileKind {
  if (TERRAFORM.test(file)) return "terraform";
  const text = lines.join("\n");
  if (/AWSTemplateFormatVersion|^\s*Type:\s*['"]?AWS::/m.test(text) || (CFN_FILE.test(file) && /AWS::/.test(text))) return "cloudformation";
  if (YAML.test(file) || HELM_TEMPLATE.test(file)) {
    if (HELM_TEMPLATE.test(file) || K8S_DIR.test(file)) return "kubernetes";
    if (/^\s*apiVersion:\s*\S+/m.test(text) && /^\s*kind:\s*\S+/m.test(text)) return "kubernetes";
    // A diff may only contain the changed container block.
    if (/^\s*(securityContext|containers|initContainers|hostNetwork):/m.test(text)) return "kubernetes";
  }
  return null;
}

const strip = (l: string) => l.replace(/\s+#.*$/, "").replace(/\s+\/\/.*$/, "");
const literalValue = (l: string) => /=\s*"([^"$]*)"\s*$/.exec(l)?.[1] ?? null;

const indentOf = (l: string) => /^\s*/.exec(l)![0].length;

/**
 * Lines of the block that contains line i: the enclosing `{ … }` for HCL /
 * JSON, the enclosing list item or mapping (by indentation) for YAML. Bounded
 * so a diff fragment without its opening line still gives a small window.
 */
function blockAround(lines: AddedLine[], i: number): string[] {
  const text = lines.map((l) => strip(l.content));
  const braces = text[i]!.includes("=") || text.some((t) => /\{\s*$/.test(t));
  if (braces) {
    let depth = 0;
    let start = Math.max(0, i - 15);
    for (let k = i; k >= Math.max(0, i - 15); k--) {
      depth += (text[k]!.match(/\}/g)?.length ?? 0) - (text[k]!.match(/\{/g)?.length ?? 0);
      if (depth < 0) {
        start = k;
        break;
      }
    }
    depth = 0;
    let end = Math.min(text.length - 1, i + 15);
    for (let k = start; k <= Math.min(text.length - 1, i + 15); k++) {
      depth += (text[k]!.match(/\{/g)?.length ?? 0) - (text[k]!.match(/\}/g)?.length ?? 0);
      if (k > start && depth <= 0) {
        end = k;
        break;
      }
    }
    return text.slice(start, end + 1);
  }
  const own = indentOf(text[i]!);
  let start = i;
  for (let k = i - 1; k >= Math.max(0, i - 15); k--) {
    if (!text[k]!.trim()) continue;
    if (indentOf(text[k]!) < own || /^\s*-\s/.test(text[k]!)) {
      start = k;
      if (indentOf(text[k]!) < own) break;
    }
  }
  const base = indentOf(text[start]!);
  let end = i;
  for (let k = i + 1; k <= Math.min(text.length - 1, i + 15); k++) {
    if (!text[k]!.trim()) continue;
    if (indentOf(text[k]!) <= base) break;
    end = k;
  }
  return text.slice(start, end + 1);
}

/** Ports declared in the block of line i (from/to ranges). */
function portsAround(lines: AddedLine[], i: number): { from: number; to: number }[] {
  const window = blockAround(lines, i);
  const nums = (re: RegExp) => window.flatMap((l) => { const m = re.exec(l); return m ? [Number(m[1])] : []; });
  const from = nums(/\b(?:from_port|FromPort|port)\b["']?\s*[:=]\s*["']?(\d+)/);
  const to = nums(/\b(?:to_port|ToPort)\b["']?\s*[:=]\s*["']?(\d+)/);
  if (!from.length) return [];
  return from.map((f, k) => ({ from: f, to: to[k] ?? f }));
}

function adminPortIn(range: { from: number; to: number }[]): string | null {
  for (const r of range) {
    // from_port = 0, to_port = 0 with protocol -1 means "every port".
    if (r.from === 0 && (r.to === 0 || r.to === 65535)) return "tous les ports";
    for (const [port, name] of ADMIN_PORTS) if (port >= r.from && port <= r.to) return `${name} (${port})`;
  }
  return null;
}

function finding(rule: Rule, file: string, line: number, extra?: { title?: string; description?: string; severity?: Severity }): FindingResult {
  return {
    type: "config",
    severity: extra?.severity ?? rule.severity,
    title: extra?.title ?? rule.title,
    description: extra?.description ?? rule.description,
    filePath: file,
    line,
    ruleId: rule.id,
    remediation: rule.remediation,
    cwe: rule.cwe,
    owasp: rule.owasp,
    confidence: "high",
  };
}

const SECRET_NAME = /(password|passwd|secret|token|api[_-]?key|private[_-]?key|access[_-]?key)/i;
const SECRET_PLACEHOLDER = /^(|changeme|change-me|xxx+|todo|<[^>]*>|\$\{.*\}|\{\{.*\}\})$/i;

export function analyzeIac(addedLines: AddedLine[]): FindingResult[] {
  const byFile = new Map<string, AddedLine[]>();
  for (const l of addedLines) byFile.set(l.file, [...(byFile.get(l.file) ?? []), l]);

  const out: FindingResult[] = [];
  for (const [file, lines] of byFile) {
    const kind = kindOf(file, lines.map((l) => l.content));
    if (!kind) continue;
    let lastEnvName: string | null = null;
    const fileText = lines.map((l) => l.content).join("\n");

    lines.forEach((l, i) => {
      const c = strip(l.content);
      if (!c.trim()) return;

      // ── Network: open to the world ──
      if (/(cidr_blocks|ipv6_cidr_blocks|CidrIp|CidrIpv6|source_ranges|sourceRanges)\b.*(0\.0\.0\.0\/0|::\/0)/.test(c)) {
        const admin = adminPortIn(portsAround(lines, i));
        if (admin) {
          out.push(finding(R.sgOpenAdmin, file, l.line, { title: `Port d'administration ouvert à tout Internet : ${admin}` }));
        } else {
          const ports = portsAround(lines, i);
          const webOnly = ports.length > 0 && ports.every((p) => [80, 443].includes(p.from) && p.from === p.to);
          if (!webOnly) out.push(finding(R.sgOpenAny, file, l.line));
        }
      }

      if (kind === "terraform" || kind === "cloudformation") {
        if (/\bacl\s*=\s*"public-read(-write)?"/.test(c) || /AccessControl:\s*['"]?Public(Read|ReadWrite)/.test(c)) {
          out.push(finding(R.publicBucket, file, l.line, /write/i.test(c) ? { severity: "critical", title: "Stockage objet public en écriture" } : undefined));
        }
        if (/\b(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets|BlockPublicAcls|BlockPublicPolicy|IgnorePublicAcls|RestrictPublicBuckets)\b\s*[:=]\s*false\b/.test(c)) {
          out.push(finding(R.publicAccessBlockOff, file, l.line));
        }
        if (/\b(storage_encrypted|encrypted|StorageEncrypted|Encrypted)\b\s*[:=]\s*['"]?false\b/.test(c)) out.push(finding(R.unencrypted, file, l.line));
        if (/\b(publicly_accessible|PubliclyAccessible)\b\s*[:=]\s*['"]?true\b/.test(c)) out.push(finding(R.publicDb, file, l.line));
        if (/"?Action"?\s*[:=]\s*(\[\s*)?"\*"/.test(c) || /\bactions\s*=\s*\[\s*"\*"\s*\]/.test(c) || /^\s*Action:\s*['"]\*['"]/.test(c)) {
          out.push(finding(R.iamWildcard, file, l.line));
        }
        if (/"?Principal"?\s*[:=]\s*"\*"/.test(c) || /"AWS"\s*[:=]\s*"\*"/.test(c) || /^\s*Principal:\s*['"]\*['"]/.test(c) || (/\bidentifiers\s*=\s*\[\s*"\*"\s*\]/.test(c) && kind === "terraform")) {
          out.push(finding(R.iamPublicPrincipal, file, l.line));
        }
        if (kind === "terraform") {
          const m = /^\s*(password|master_password|admin_password|secret_key|access_key|client_secret|token)\s*=\s*"/.exec(c);
          const value = literalValue(c);
          if (m && value !== null && !SECRET_PLACEHOLDER.test(value)) out.push(finding(R.hardcodedSecret, file, l.line));
          if (/\bhttp_tokens\s*=\s*"optional"/.test(c)) out.push(finding(R.imdsv1, file, l.line));
        }
      }

      if (kind === "kubernetes") {
        if (/^\s*privileged:\s*true\b/.test(c)) out.push(finding(R.privileged, file, l.line));
        if (/^\s*allowPrivilegeEscalation:\s*true\b/.test(c)) out.push(finding(R.privEscalation, file, l.line));
        const ns = /^\s*(hostNetwork|hostPID|hostIPC):\s*true\b/.exec(c);
        if (ns) out.push(finding(R.hostNamespace, file, l.line, { title: `Pod partageant l'espace de noms de l'hôte (${ns[1]})` }));
        if (/^\s*hostPath:\s*$/.test(c) || /^\s*hostPath:\s*\{/.test(c)) {
          const next = lines.slice(i + 1, i + 4).map((x) => x.content).join(" ");
          const path = /path:\s*['"]?([^\s'"]+)/.exec(next)?.[1] ?? /path:\s*['"]?([^\s'"},]+)/.exec(c)?.[1];
          const dangerous = path ? /^(\/|\/etc\/?|\/var\/run\/docker\.sock|\/run\/containerd.*|\/proc|\/root|\/var\/lib\/kubelet.*)$/.test(path) : false;
          out.push(finding(R.hostPath, file, l.line, dangerous ? { severity: "high", title: `Volume hostPath sensible monté : ${path}` } : path ? { title: `Volume hostPath monté : ${path}` } : undefined));
        }
        if (/^\s*runAsUser:\s*0\s*$/.test(c) || /^\s*runAsNonRoot:\s*false\b/.test(c)) out.push(finding(R.runAsRoot, file, l.line));
        const capInline = /^\s*add:\s*\[([^\]]*)\]/.exec(c)?.[1];
        const caps = capInline ? capInline.split(",").map((x) => x.replace(/['"\s]/g, "")) : /^\s*-\s*['"]?(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|ALL)['"]?\s*$/.test(c) && /capabilities|add:/.test(lines.slice(Math.max(0, i - 4), i).map((x) => x.content).join(" ")) ? [c.replace(/[-'"\s]/g, "")] : [];
        const bad = caps.filter((cap) => /^(SYS_ADMIN|NET_ADMIN|SYS_PTRACE|SYS_MODULE|DAC_READ_SEARCH|ALL)$/.test(cap));
        if (bad.length) out.push(finding(R.dangerousCap, file, l.line, { title: `Capacité Linux dangereuse ajoutée : ${bad.join(", ")}` }));
        const image = /^\s*-?\s*image:\s*['"]?([^\s'"{]+)['"]?\s*$/.exec(c)?.[1];
        if (image && !image.includes("@sha256:")) {
          const lastSegment = image.split("/").pop() ?? image;
          if (!lastSegment.includes(":") || /:latest$/.test(image)) out.push(finding(R.latestImage, file, l.line, { title: `Image de conteneur non épinglée : ${image}` }));
        }
        const envName = /^\s*-\s*name:\s*['"]?([A-Za-z_][\w.-]*)['"]?\s*$/.exec(c)?.[1];
        if (envName) lastEnvName = envName;
        const envValue = /^\s*value:\s*['"]?([^'"#]*)['"]?\s*$/.exec(c)?.[1]?.trim();
        if (envValue !== undefined && lastEnvName && SECRET_NAME.test(lastEnvName) && !SECRET_PLACEHOLDER.test(envValue) && envValue.length >= 6) {
          out.push(finding(R.envSecret, file, l.line, { title: `Secret en clair dans la variable ${lastEnvName}` }));
          lastEnvName = null;
        }
        if (/^\s*name:\s*['"]?cluster-admin['"]?\s*$/.test(c) && /kind:\s*ClusterRoleBinding|kind:\s*RoleBinding/.test(fileText) && /roleRef:/.test(lines.slice(Math.max(0, i - 4), i).map((x) => x.content).join(" "))) {
          out.push(finding(R.clusterAdmin, file, l.line));
        }
      }
    });
  }
  return out;
}
