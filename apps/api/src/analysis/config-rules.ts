import type { AddedLine } from "./diff.js";
import type { FindingResult } from "./types.js";
import type { Severity } from "@codegate/shared";

/**
 * Security analysis of sensitive configuration files (cahier §5.1: .env,
 * docker-compose.yml, vercel.json, GitHub Actions workflows). Instead of
 * flagging every change to these files, each rule targets one concrete risk;
 * a clean change produces no finding at all.
 */

interface ConfigRule {
  id: string;
  severity: Severity;
  title: string;
  description: string;
  remediation: string;
  /** Which files the rule applies to. */
  file: RegExp;
  test: (line: string) => boolean;
}

const WORKFLOW = /(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/;
const COMPOSE = /(^|\/)(docker-)?compose(\.[\w-]+)?\.ya?ml$/;
const DOCKERFILE = /(^|\/)(Dockerfile|[\w.-]+\.Dockerfile|Containerfile)$/;
const VERCEL = /(^|\/)vercel\.json$/;

const RULES: ConfigRule[] = [
  {
    id: "GHA_WRITE_ALL",
    severity: "high",
    title: "Workflow avec toutes les permissions en écriture",
    description: "`permissions: write-all` donne au jeton du workflow un accès en écriture à tout le dépôt.",
    remediation: "Déclarez des permissions minimales, ex. `permissions: { contents: read }`, et élevez-les par job si besoin.",
    file: WORKFLOW,
    test: (l) => /^\s*permissions:\s*write-all\s*(?:#.*)?$/.test(l),
  },
  {
    id: "GHA_SECRET_ECHO",
    severity: "high",
    title: "Secret affiché dans les journaux du workflow",
    description: "Un secret est passé à `echo`/`printf` : il peut apparaître en clair dans les logs ou un fichier d'artefact.",
    remediation: "Ne jamais afficher un secret ; passez-le en variable d'environnement au seul outil qui en a besoin.",
    file: WORKFLOW,
    test: (l) => /\b(echo|printf)\b[^\n]*\$\{\{\s*secrets\./.test(l),
  },
  {
    id: "GHA_UNPINNED_ACTION",
    severity: "medium",
    title: "Action distante non figée",
    description: "Une action distante est référencée par une branche (`@main`, `@master`) : son code peut changer à tout moment sans relecture, y compris si elle vient d'un éditeur officiel.",
    remediation: "Référencez une version (`@v4`) ou, mieux, un commit SHA complet.",
    file: WORKFLOW,
    test: (l) => {
      const action = l.match(/^\s*-?\s*uses:\s*(?!\.\/)[\w.-]+\/[\w./-]+@([^\s#]+)\s*$/);
      return action !== null && !PINNED_ACTION_REF.test(action[1] ?? "");
    },
  },
  {
    id: "REMOTE_SCRIPT_PIPE",
    severity: "medium",
    title: "Script distant exécuté sans vérification",
    description: "`curl … | sh` exécute du code téléchargé sans contrôle d'intégrité.",
    remediation: "Téléchargez, vérifiez l'empreinte (sha256) ou la signature, puis exécutez ; ou utilisez un paquet officiel.",
    file: /(^|\/)(\.github\/workflows\/[^/]+\.ya?ml|Dockerfile|[\w.-]+\.Dockerfile|Containerfile|[\w.-]+\.sh)$/,
    test: (l) => /\b(curl|wget)\b[^|#\n]*\|\s*(sudo\s+)?(ba|z)?sh\b/.test(l),
  },
  {
    id: "COMPOSE_PRIVILEGED",
    severity: "high",
    title: "Conteneur privilégié (docker-compose)",
    description: "`privileged: true` donne au conteneur un accès quasi complet au noyau de l'hôte.",
    remediation: "Retirez `privileged` ; ajoutez seulement les capacités nécessaires (`cap_add`).",
    file: COMPOSE,
    test: (l) => /^\s*privileged:\s*true\s*$/.test(l),
  },
  {
    id: "COMPOSE_DOCKER_SOCKET",
    severity: "critical",
    title: "Socket Docker monté (docker-compose)",
    description: "Monter `/var/run/docker.sock` permet au conteneur de piloter Docker, donc de prendre le contrôle de l'hôte.",
    remediation: "Retirez ce volume, ou passez par un proxy de socket en lecture seule.",
    file: COMPOSE,
    test: (l) => /docker\.sock/.test(l) && /^\s*-/.test(l),
  },
  {
    id: "COMPOSE_DB_EXPOSED",
    severity: "medium",
    title: "Base de données publiée sur toutes les interfaces",
    description: "Le port d'une base de données (Postgres, MySQL, Redis, MongoDB…) est publié sans adresse : il est joignable depuis le réseau.",
    remediation: "Publiez sur la boucle locale : `\"127.0.0.1:5432:5432\"`, ou ne publiez pas le port (réseau Docker interne).",
    file: COMPOSE,
    test: (l) => /^\s*-\s*["']?(\d{2,5}:)?(5432|3306|6379|27017|9200|11211)["']?\s*$/.test(l),
  },
  {
    id: "COMPOSE_HOST_NETWORK",
    severity: "medium",
    title: "Conteneur sur le réseau de l'hôte",
    description: "`network_mode: host` supprime l'isolation réseau du conteneur.",
    remediation: "Utilisez un réseau Docker dédié et publiez uniquement les ports nécessaires.",
    file: COMPOSE,
    test: (l) => /^\s*network_mode:\s*["']?host["']?\s*$/.test(l),
  },
  {
    id: "DOCKER_LATEST_TAG",
    severity: "low",
    title: "Image de base non figée (`latest`)",
    description: "`FROM …:latest` (ou sans tag) change sans prévenir : build non reproductible et image non auditée.",
    remediation: "Figez une version, idéalement par digest (`image@sha256:…`).",
    file: DOCKERFILE,
    test: (l) => /^\s*FROM\s+(?!scratch\b)[^\s:@]+(:latest)?(\s+AS\s+\w+)?\s*$/i.test(l),
  },
  {
    id: "VERCEL_CORS_WILDCARD",
    severity: "medium",
    title: "CORS ouvert à tous les sites",
    description: "`Access-Control-Allow-Origin: *` autorise n'importe quel site à lire les réponses de vos routes.",
    remediation: "Listez explicitement les origines autorisées.",
    file: VERCEL,
    test: (l) => /"Access-Control-Allow-Origin"[^}]*"\*"/i.test(l) || /"value"\s*:\s*"\*"/.test(l),
  },
];

/** A committed `.env` (not an example/template) almost always holds real secrets. */
const ENV_FILE = /(^|\/)\.env(\.(local|production|prod|development|dev|staging))?$/;
const UNTRUSTED_GITHUB_CONTEXT =
  /\$\{\{\s*(?:github\.(?:ref|head_ref|ref_name|event\.(?:(?:pull_request|issue|comment|review|head_commit|discussion)\.[\w.]*(?:title|body|ref|label|message|name|email)|inputs\.[\w.]+|client_payload\.[\w.]+|workflow_run\.head_branch|release\.(?:body|name)|commits\.\d+\.message))|inputs\.[\w.]+)\b[^}]*\}\}/;
const PINNED_ACTION_REF = /^(?:v?\d+(?:\.\d+){0,2}|[a-f0-9]{40})$/i;

function workflowLinesByFile(addedLines: AddedLine[]): Map<string, AddedLine[]> {
  const workflows = new Map<string, AddedLine[]>();
  for (const addedLine of addedLines) {
    if (!WORKFLOW.test(addedLine.file)) continue;
    const lines = workflows.get(addedLine.file) ?? [];
    lines.push(addedLine);
    workflows.set(addedLine.file, lines);
  }
  return workflows;
}

function workflowScriptInjectionLines(lines: AddedLine[]): AddedLine[] {
  const ordered = [...lines].sort((a, b) => a.line - b.line);
  const findings = new Set<AddedLine>();

  for (let i = 0; i < ordered.length; i++) {
    const header = ordered[i];
    if (!header) continue;
    const content = header.content.replace(/\s+#.*$/, "");
    const inlineRun = content.match(/^\s*-?\s*run\s*:\s*(.*)$/);
    if (!inlineRun) continue;

    const value = inlineRun[1] ?? "";
    if (UNTRUSTED_GITHUB_CONTEXT.test(value)) {
      findings.add(header);
      continue;
    }

    if (!/^[|>][+-]?\s*$/.test(value.trim())) continue;
    const runIndent = content.length - content.trimStart().length;
    for (let j = i + 1; j < ordered.length; j++) {
      const scriptLine = ordered[j];
      if (!scriptLine) continue;
      const script = scriptLine.content.replace(/\s+#.*$/, "");
      if (!script.trim()) continue;
      const indent = script.length - script.trimStart().length;
      if (indent <= runIndent) break;
      if (UNTRUSTED_GITHUB_CONTEXT.test(script)) findings.add(scriptLine);
    }
  }
  return [...findings];
}

function rootWorkflowWritePermissions(lines: AddedLine[]): AddedLine[] {
  const permissions = new Set<AddedLine>();
  const ordered = [...lines].sort((a, b) => a.line - b.line);
  for (let i = 0; i < ordered.length; i++) {
    const header = ordered[i];
    if (!header) continue;
    const headerContent = header.content.replace(/\s+#.*$/, "");
    const permissionHeader = headerContent.match(/^permissions\s*:\s*(.*)$/);
    if (!permissionHeader) continue;

    const inline = permissionHeader[1] ?? "";
    if (/\{\s*["']?[\w-]+["']?\s*:\s*write(?:\s*[,}])/.test(inline)) {
      permissions.add(header);
    }

    const children: { line: AddedLine; indent: number }[] = [];
    for (let j = i + 1; j < ordered.length; j++) {
      const current = ordered[j];
      if (!current) continue;
      const content = current.content.replace(/\s+#.*$/, "");
      if (!content.trim()) continue;
      if (!/^\s/.test(content)) break;
      const indent = content.length - content.trimStart().length;
      children.push({ line: current, indent });
    }
    const childIndent = children.reduce<number | undefined>(
      (minimum, child) => minimum === undefined ? child.indent : Math.min(minimum, child.indent),
      undefined,
    );
    for (const child of children) {
      if (
        child.indent === childIndent &&
        /^\s+["']?[\w-]+["']?\s*:\s*write\s*$/.test(child.line.content.replace(/\s+#.*$/, ""))
      ) {
        permissions.add(child.line);
      }
    }
  }
  return [...permissions];
}

function isPullRequestTarget(lines: string[]): boolean {
  let eventSectionIndent: number | undefined;
  for (const rawLine of lines) {
    const line = rawLine.replace(/\s+#.*$/, "");
    if (!line.trim()) continue;
    const indent = line.length - line.trimStart().length;
    if (eventSectionIndent !== undefined && indent <= eventSectionIndent) {
      eventSectionIndent = undefined;
    }
    if (eventSectionIndent !== undefined && /^\s*["']?pull_request_target["']?\s*:/.test(line)) {
      return true;
    }
    const on = line.match(/^\s*["']?on["']?\s*:\s*(.*)$/);
    if (on) {
      eventSectionIndent = indent;
      if (/\bpull_request_target\b/.test(on[1] ?? "")) return true;
    }
  }
  return false;
}

function prHeadCheckoutIndex(lines: string[]): number {
  for (let i = 0; i < lines.length; i++) {
    const checkoutLine = lines[i];
    if (!checkoutLine || !/^\s*-?\s*uses:\s*actions\/checkout(?:@|$)/.test(checkoutLine)) continue;
    const stepIndent = checkoutLine.length - checkoutLine.trimStart().length;
    for (let j = i + 1; j < lines.length; j++) {
      const line = lines[j];
      if (!line) continue;
      const lineIndent = line.length - line.trimStart().length;
      if (/^\s*-?\s*uses:/.test(line) && lineIndent <= stepIndent) break;
      if (/^\s*ref:\s*["']?\$\{\{\s*github\.(?:event\.pull_request\.head\.(?:sha|ref)|head_ref)\s*\}\}["']?\s*$/.test(line)) {
        return j;
      }
    }
  }
  return -1;
}

function executesCheckedOutCode(command: string): boolean {
  const shell = command.trim().replace(/^(?:-\s*)+/, "");
  return /(?:^|[;&|]\s*|\b)(?:npm|pnpm|yarn|bun)\s+(?:install|ci|test|run|exec|start|build)\b/i.test(shell) ||
    /(?:^|[;&|]\s*|\b)(?:make|cargo\s+(?:build|test|run)|go\s+(?:run|test)|docker\s+build)\b/i.test(shell) ||
    /(?:^|[;&|]\s*|\b)(?:node|python(?:3)?|ruby|perl)\s+(?:-[ec]\b|[\w./-]+\.(?:[cm]?js|tsx?|py|rb|pl)\b)/i.test(shell) ||
    /(?:^|[;&|]\s*|\b)(?:bash|sh)\s+(?:[\w./-]+|-[ec]\b)/i.test(shell) ||
    /(?:^|[;&|]\s*|\b)\.\/[\w./-]+/.test(shell);
}

function hasCodeExecutionAfterCheckoutInSameJob(lines: string[], checkoutIndex: number): boolean {
  let jobsIndent: number | undefined;
  for (let i = 0; i < checkoutIndex; i++) {
    const line = lines[i];
    if (!line || !/^\s*jobs\s*:\s*$/.test(line)) continue;
    jobsIndent = line.length - line.trimStart().length;
  }
  if (jobsIndent === undefined) return false;

  let jobIndent: number | undefined;
  for (let i = 0; i <= checkoutIndex; i++) {
    const line = lines[i];
    if (!line) continue;
    const indent = line.length - line.trimStart().length;
    if (indent > jobsIndent && /^\s*[\w.-]+\s*:\s*$/.test(line)) {
      jobIndent = jobIndent === undefined ? indent : Math.min(jobIndent, indent);
    }
  }
  if (jobIndent === undefined) return false;

  const remaining = lines.slice(checkoutIndex + 1);
  for (let i = 0; i < remaining.length; i++) {
    const line = remaining[i];
    if (!line) continue;
    const indent = line.length - line.trimStart().length;
    if (indent <= jobIndent && /^\s*[\w.-]+\s*:\s*$/.test(line)) return false;
    if (indent <= jobIndent) continue;
    const run = line.match(/^\s*-?\s*run\s*:\s*(.*)$/i);
    if (!run) continue;
    const value = (run[1] ?? "").trim();
    if (executesCheckedOutCode(value)) return true;
    if (!/^[|>][+-]?\s*$/.test(value)) continue;

    const runIndent = indent;
    for (let j = i + 1; j < remaining.length; j++) {
      const scriptLine = remaining[j];
      if (!scriptLine) continue;
      const scriptIndent = scriptLine.length - scriptLine.trimStart().length;
      if (scriptLine.trim() && scriptIndent <= runIndent) break;
      if (executesCheckedOutCode(scriptLine)) return true;
    }
  }
  return false;
}

export function analyzeConfig(addedLines: AddedLine[], files: string[]): FindingResult[] {
  const findings: FindingResult[] = [];
  const seen = new Set<string>();
  for (const { file, line, content } of addedLines) {
    for (const rule of RULES) {
      if (!rule.file.test(file) || !rule.test(content)) continue;
      const key = `${rule.id}:${file}:${line}`;
      if (seen.has(key)) continue;
      seen.add(key);
      findings.push({
        type: "config",
        severity: rule.severity,
        title: rule.title,
        description: rule.description,
        filePath: file,
        line,
        ruleId: rule.id,
        remediation: rule.remediation,
      });
    }
  }
  for (const [file, added] of workflowLinesByFile(addedLines)) {
    const lines = added.map(({ content }) => content.replace(/\s+#.*$/, ""));
    for (const injection of workflowScriptInjectionLines(added)) {
      findings.push({
        type: "config",
        severity: "high",
        title: "Injection de script dans un workflow",
        description:
          "Une donnée contrôlée par l'auteur d'une PR ou d'une issue est interpolée directement dans une commande shell. Des caractères spéciaux peuvent modifier la commande et exécuter du code.",
        filePath: file,
        line: injection.line,
        ruleId: "GHA_SCRIPT_INJECTION",
        remediation:
          "Passez la valeur dans une variable d'environnement de l'étape (`env: TITLE: ${{ … }}`), puis utilisez `\"$TITLE\"` dans le script sans interpolation GitHub directe.",
      });
    }
    for (const permission of rootWorkflowWritePermissions(added)) {
      const scope = permission.content.replace(/\s+#.*$/, "").trim().match(/^["']?([\w-]+)["']?\s*:/)?.[1];
      if (!scope) continue;
      findings.push({
        type: "config",
        severity: "medium",
        title: "Permission d'écriture définie au niveau global du workflow",
        description:
          `Le jeton du workflow reçoit la permission \`${scope}: write\` au niveau global. Elle peut être disponible dans tous les jobs qui ne la restreignent pas, y compris ceux qui traitent du code non fiable.`,
        filePath: file,
        line: permission.line,
        ruleId: "GHA_GLOBAL_WRITE_PERMISSION",
        remediation:
          "Gardez les permissions globales en lecture seule et accordez cette permission uniquement au job qui en a besoin.",
      });
    }
    const checkoutIndex = prHeadCheckoutIndex(lines);
    if (checkoutIndex < 0) continue;

    const hasPrTarget = isPullRequestTarget(lines);
    const executesCode = hasCodeExecutionAfterCheckoutInSameJob(lines, checkoutIndex);
    const line = added[checkoutIndex];
    if (!line) continue;
    const dangerousExecution = hasPrTarget && executesCode;
    findings.push({
      type: "config",
      severity: dangerousExecution ? "high" : "medium",
      title: dangerousExecution
        ? "Code non fiable exécuté dans un workflow pull_request_target"
        : "Checkout du code d'une pull request",
      description: dangerousExecution
        ? "Le workflow déclenché par `pull_request_target` récupère le commit fourni par la PR puis exécute une commande. Ce code peut être contrôlé par un contributeur externe et s'exécuter dans un contexte disposant potentiellement des secrets ou d'un jeton du dépôt."
        : "Le workflow récupère le commit ou la branche fournis par une pull request. Le risque dépend du déclencheur et des étapes qui exécutent ensuite ce code ; les seules lignes ajoutées ne prouvent pas que le contexte privilégié est exploitable.",
      filePath: file,
      line: line.line,
      ruleId: dangerousExecution ? "GHA_PR_TARGET_UNTRUSTED_EXECUTION" : "GHA_PR_HEAD_CHECKOUT",
      remediation: dangerousExecution
        ? "Utilisez `pull_request` pour construire du code non fiable. Si `pull_request_target` est nécessaire, ne récupérez ni n'exécutez jamais le code de la PR dans ce workflow privilégié."
        : "Vérifiez le déclencheur du workflow et les étapes suivantes. N'exécutez pas le code de la PR dans un contexte `pull_request_target` ; préférez `pull_request`.",
    });
  }
  for (const file of files) {
    if (ENV_FILE.test(file)) {
      findings.push({
        type: "config",
        severity: "high",
        title: "Fichier .env versionné",
        description: "Un fichier d'environnement est ajouté au dépôt : il contient en général des secrets réels.",
        filePath: file,
        ruleId: "ENV_FILE_COMMITTED",
        remediation: "Retirez-le (`git rm --cached`), ajoutez-le au .gitignore, faites tourner les secrets qu'il contenait ; gardez un `.env.example` sans valeurs.",
      });
    }
    // Widening it exempts code from analysis: a reviewer must see it. (The
    // analysis reads it from the default branch, never from this PR.)
    if (/(^|\/)\.codegateignore$/.test(file)) {
      findings.push({
        type: "config",
        severity: "low",
        confidence: "high",
        cwe: "CWE-732",
        owasp: "A05:2021-Security Misconfiguration",
        title: "Fichier sensible modifié : .codegateignore",
        description:
          "Cette PR modifie la liste des chemins exclus de l'analyse. Une fois fusionnée, le code de ces chemins ne sera plus analysé (les secrets, si).",
        filePath: file,
        ruleId: "SENSITIVE_FILE_CHANGED",
        remediation: "Vérifiez que chaque chemin ajouté est vraiment du code de test, généré ou tiers — jamais du code de production.",
      });
    }
  }
  return findings;
}
