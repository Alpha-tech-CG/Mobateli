/**
 * Remediation PR beyond npm (extension plateforme §9, phase D): find every
 * manifest of the repository that declares a vulnerable dependency, and raise
 * its version with the smallest possible textual edit.
 *
 * Why textual edits instead of parse + re-serialise: a remediation PR must be
 * reviewable at a glance. Re-serialising a pom.xml or a pyproject.toml would
 * reorder keys, drop comments and change quoting — a diff nobody can trust.
 * So each editor locates the exact characters of the version and replaces
 * only them; everything else in the file is byte-for-byte identical.
 *
 * Every editor refuses rather than guesses: ranges with several bounds it
 * cannot satisfy, versions inherited from a parent POM or a BOM, hash-pinned
 * requirements, Go major-version changes (a different module path)… Each
 * refusal has a stable code the UI explains in French.
 */
import { bumpPackageJson, compareSemver, parseSemver } from "./remediation.js";

export type Ecosystem = "npm" | "PyPI" | "Maven" | "Go";

export type EditRefusal =
  | "invalid_manifest"
  | "not_direct_dependency"
  | "unsupported_range"
  | "already_fixed"
  | "version_from_parent"
  | "version_managed_elsewhere"
  | "hashes_pinned"
  | "major_version_change"
  | "replaced_module";

export type EditResult =
  | { ok: true; text: string; from: string; to: string; section: string; notes: string[] }
  | { ok: false; reason: EditRefusal };

/** OSV / SCA ecosystem names vary in case ("pypi", "maven", "golang"). */
export function normalizeEcosystem(e: string | undefined | null): Ecosystem | null {
  switch ((e ?? "").trim().toLowerCase()) {
    case "npm":
      return "npm";
    case "pypi":
    case "pip":
    case "python":
      return "PyPI";
    case "maven":
    case "java":
      return "Maven";
    case "go":
    case "golang":
      return "Go";
    default:
      return null;
  }
}

// ─── Versions ──────────────────────────────────────────────────────────────

// Dotted numeric release plus an optional qualifier ("2.0", "1.0rc1",
// "5.3.18.RELEASE", "31.1-jre"). Python and Maven versions are rarely strict
// semver, so npm's parser would reject most of them.
const LOOSE = /^v?(\d+(?:\.\d+)*)(?:[.+_-]?([A-Za-z][\w.+-]*))?$/;

export function parseLooseVersion(v: string): { nums: number[]; qualifier: string | null } | null {
  const m = LOOSE.exec(v.trim());
  if (!m) return null;
  return { nums: m[1]!.split(".").map(Number), qualifier: m[2] ?? null };
}

/** Pre-releases sort before the release, post-releases / service packs after. */
function qualifierRank(q: string | null): number {
  if (q === null) return 0;
  if (/^(dev|snapshot|a|alpha|b|beta|m|milestone|rc|cr|c|pre|preview)[\d.]*$/i.test(q)) return -1;
  if (/^(post|sp|patch|p)[\d.]*$/i.test(q)) return 1;
  return 0; // RELEASE, FINAL, GA, jre, android…: same release line.
}

export function compareLoose(a: string, b: string): number {
  const x = parseLooseVersion(a);
  const y = parseLooseVersion(b);
  if (!x || !y) return 0;
  const len = Math.max(x.nums.length, y.nums.length);
  for (let i = 0; i < len; i++) {
    const d = (x.nums[i] ?? 0) - (y.nums[i] ?? 0);
    if (d !== 0) return d;
  }
  const r = qualifierRank(x.qualifier) - qualifierRank(y.qualifier);
  if (r !== 0) return r;
  if (x.qualifier === y.qualifier || qualifierRank(x.qualifier) === 0) return 0;
  return (x.qualifier ?? "") < (y.qualifier ?? "") ? -1 : 1;
}

/** Version syntax and ordering of each ecosystem (npm and Go are semver). */
export function isVersion(eco: Ecosystem, v: string): boolean {
  return eco === "npm" || eco === "Go" ? parseSemver(v) !== null : parseLooseVersion(v) !== null;
}

export function compareVersions(eco: Ecosystem, a: string, b: string): number {
  return eco === "npm" || eco === "Go" ? compareSemver(a, b) : compareLoose(a, b);
}

// ─── Manifests of a repository ────────────────────────────────────────────

/** Directories whose manifests are not the project's own (copies, builds, test data). */
const SKIPPED_DIR = /(^|\/)(node_modules|bower_components|vendor|third_party|\.venv|venv|site-packages|\.git|dist|build|target|out|\.next|testdata|fixtures|__fixtures__)\//;

export function isManifestFor(eco: Ecosystem, path: string): boolean {
  if (SKIPPED_DIR.test(path)) return false;
  const base = path.split("/").pop() ?? path;
  switch (eco) {
    case "npm":
      return base === "package.json";
    case "PyPI":
      return base === "pyproject.toml" || /^requirements[\w.-]*\.txt$/.test(base);
    case "Maven":
      return base === "pom.xml";
    case "Go":
      return base === "go.mod";
  }
}

/** Root first, then shallower paths, then alphabetical: a deterministic order. */
export function sortManifestPaths(paths: string[]): string[] {
  const depth = (p: string) => p.split("/").length;
  return [...paths].sort((a, b) => depth(a) - depth(b) || (a < b ? -1 : a > b ? 1 : 0));
}

/** Upper bound of manifests read per PR: a huge monorepo is not crawled whole. */
export const MAX_MANIFESTS = 40;

export function bumpManifest(eco: Ecosystem, path: string, text: string, name: string, fixed: string): EditResult {
  const base = path.split("/").pop() ?? path;
  switch (eco) {
    case "npm": {
      const r = bumpPackageJson(text, name, fixed);
      return r.ok ? { ...r, notes: [] } : r;
    }
    case "PyPI":
      return base === "pyproject.toml" ? bumpPyproject(text, name, fixed) : bumpRequirementsTxt(text, name, fixed);
    case "Maven":
      return bumpPom(text, name, fixed);
    case "Go":
      return bumpGoMod(text, name, fixed);
  }
}

export interface ManifestEdit {
  path: string;
  text: string;
  from: string;
  to: string;
  section: string;
  notes: string[];
}

export type ManifestPlan =
  | { ok: true; edits: ManifestEdit[]; skipped: { path: string; reason: EditRefusal }[] }
  | { ok: false; reason: EditRefusal | "manifest_not_found" };

/**
 * Edit every manifest that declares the dependency. Manifests that declare it
 * but cannot be edited are reported (listed in the PR body for a human) as
 * long as at least one edit succeeds; with none, the most specific refusal
 * wins over "not_direct_dependency".
 */
export function planManifestEdits(eco: Ecosystem, files: { path: string; text: string }[], name: string, fixed: string): ManifestPlan {
  const relevant = sortManifestPaths(files.map((f) => f.path).filter((p) => isManifestFor(eco, p)));
  if (!relevant.length) return { ok: false, reason: "manifest_not_found" };
  const byPath = new Map(files.map((f) => [f.path, f.text]));
  const edits: ManifestEdit[] = [];
  const skipped: { path: string; reason: EditRefusal }[] = [];
  for (const path of relevant) {
    const r = bumpManifest(eco, path, byPath.get(path)!, name, fixed);
    if (r.ok) edits.push({ path, text: r.text, from: r.from, to: r.to, section: r.section, notes: r.notes });
    else if (r.reason !== "not_direct_dependency") skipped.push({ path, reason: r.reason });
  }
  if (edits.length) return { ok: true, edits, skipped: skipped.filter((s) => s.reason !== "already_fixed") };
  const specific = skipped.find((s) => s.reason !== "already_fixed" && s.reason !== "invalid_manifest") ?? skipped[0];
  return { ok: false, reason: specific?.reason ?? "not_direct_dependency" };
}

/** Lockfiles next to (or above, for npm workspaces) each edited manifest, with the command that regenerates them. */
export function lockfileHints(eco: Ecosystem, editedPaths: string[], allPaths: string[]): string[] {
  const all = new Set(allPaths);
  const dirOf = (p: string) => (p.includes("/") ? p.slice(0, p.lastIndexOf("/") + 1) : "");
  const ancestors = (dir: string) => {
    const out = [dir];
    while (dir) {
      dir = dir.slice(0, dir.slice(0, -1).lastIndexOf("/") + 1);
      out.push(dir);
    }
    return out;
  };
  const LOCKS: Record<Ecosystem, [string, string][]> = {
    npm: [["package-lock.json", "npm install"], ["pnpm-lock.yaml", "pnpm install"], ["yarn.lock", "yarn install"], ["bun.lockb", "bun install"], ["bun.lock", "bun install"]],
    PyPI: [["poetry.lock", "poetry lock"], ["uv.lock", "uv lock"], ["Pipfile.lock", "pipenv lock"], ["pdm.lock", "pdm lock"]],
    Maven: [],
    Go: [["go.sum", "go mod tidy"]],
  };
  const hints = new Set<string>();
  for (const p of editedPaths) {
    // npm workspaces keep one lockfile at the workspace root: look upwards.
    const dirs = eco === "npm" ? ancestors(dirOf(p)) : [dirOf(p)];
    let found = false;
    for (const dir of dirs) {
      for (const [file, cmd] of LOCKS[eco]) {
        if (all.has(`${dir}${file}`)) {
          hints.add(`\`${dir}${file}\` : \`${cmd}\`${dir ? ` dans \`${dir.slice(0, -1)}\`` : ""}`);
          found = true;
        }
      }
      if (found) break;
    }
  }
  return [...hints];
}

// ─── PEP 440 specifiers (requirements.txt, PEP 621) ───────────────────────

/** PEP 503 normalisation: "Django", "django_" and "DJANGO." are one project. */
export const pypiName = (n: string) => n.toLowerCase().replace(/[-_.]+/g, "-");

type SpecEdit = { ok: true; spec: string; from: string; to: string } | { ok: false; reason: EditRefusal };

/**
 * Edit a PEP 440 specifier set: `==X`, `>=X`, `~=X`, or `>=X,<Y` (raised
 * only when the fix stays under the upper bound). Anything else — `!=`,
 * wildcards, `<` alone, several lower bounds — is left to a human.
 */
function editPep440(spec: string, fixed: string): SpecEdit {
  const clauses = spec.split(",").map((c) => c.trim());
  if (!spec.trim()) return { ok: false, reason: "unsupported_range" }; // unpinned
  const parsed = clauses.map((c) => /^(===|==|~=|>=|<=|!=|<|>)\s*(\S+)$/.exec(c));
  if (parsed.some((p) => !p || p[2]!.includes("*") || !parseLooseVersion(p[2]!))) return { ok: false, reason: "unsupported_range" };
  const lows = parsed.filter((p) => ["==", "~=", ">="].includes(p![1]!));
  const highs = parsed.filter((p) => p![1] === "<" || p![1] === "<=");
  if (lows.length !== 1 || lows.length + highs.length !== parsed.length || highs.length > 1) return { ok: false, reason: "unsupported_range" };
  const low = lows[0]!;
  if (low[1] === "==" && highs.length) return { ok: false, reason: "unsupported_range" };
  const from = low[2]!;
  if (compareLoose(from, fixed) >= 0) return { ok: false, reason: "already_fixed" };
  const high = highs[0];
  if (high) {
    const c = compareLoose(fixed, high[2]!);
    if (high[1] === "<" ? c >= 0 : c > 0) return { ok: false, reason: "unsupported_range" };
  }
  // Splice the version inside the original text (spacing kept).
  const at = spec.indexOf(low[0]!);
  const versionAt = at + low[0]!.lastIndexOf(from);
  return { ok: true, spec: spec.slice(0, versionAt) + fixed + spec.slice(versionAt + from.length), from: `${low[1]}${from}`, to: `${low[1]}${fixed}` };
}

/** Requirement string "name[extras] spec ; marker" → positions of the spec. */
function splitRequirement(req: string): { name: string; specStart: number; specEnd: number } | null {
  const m = /^(\s*)([A-Za-z0-9][A-Za-z0-9._-]*)(\s*\[[^\]]*\])?/.exec(req);
  if (!m) return null;
  const specStart = m[0].length;
  const rest = req.slice(specStart);
  if (/^\s*@/.test(rest)) return null; // direct URL reference
  let end = rest.length;
  for (const stop of [";", "#", " \\", "--"]) {
    const i = rest.indexOf(stop);
    if (i >= 0 && i < end) end = i;
  }
  return { name: m[2]!, specStart, specEnd: specStart + end };
}

/** Combine the per-line outcomes of one manifest. */
function combine(results: (SpecEdit & { section?: string })[]): { ok: true; from: string; to: string; section: string } | { ok: false; reason: EditRefusal } {
  if (!results.length) return { ok: false, reason: "not_direct_dependency" };
  // One declaration we cannot edit makes the whole file a human's job: a
  // half-raised manifest would still install the vulnerable version.
  const bad = results.find((r) => !r.ok && r.reason !== "already_fixed");
  if (bad && !bad.ok) return { ok: false, reason: bad.reason };
  const good = results.find((r) => r.ok);
  if (!good || !good.ok) return { ok: false, reason: "already_fixed" };
  return { ok: true, from: good.from, to: good.to, section: good.section ?? "" };
}

export function bumpRequirementsTxt(text: string, name: string, fixed: string): EditResult {
  const lines = text.split("\n");
  const target = pypiName(name);
  const results: (SpecEdit & { section?: string })[] = [];
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    if (/^\s*(-|#|$)/.test(line) || line.includes("://")) continue;
    const req = splitRequirement(line);
    if (!req || pypiName(req.name) !== target) continue;
    // Hash-checking mode: a new version needs new hashes, which only the
    // resolver (pip-compile --generate-hashes) can produce.
    if (/--hash[=\s]/.test(line) || /\\\s*$/.test(line) || /^\s*--hash/.test(lines[i + 1] ?? "")) {
      results.push({ ok: false, reason: "hashes_pinned" });
      continue;
    }
    const r = editPep440(line.slice(req.specStart, req.specEnd), fixed);
    if (r.ok) lines[i] = line.slice(0, req.specStart) + r.spec + line.slice(req.specEnd);
    results.push({ ...r, section: "requirements" });
  }
  const c = combine(results);
  if (!c.ok) return c;
  const notes = /pip-compile|uv pip compile/.test(text)
    ? ["Ce fichier est généré (pip-compile / uv) : reportez la contrainte dans le fichier source (.in) avant de le régénérer."]
    : [];
  return { ...c, text: lines.join("\n"), notes };
}

// ─── pyproject.toml (PEP 621 and Poetry) ──────────────────────────────────

const POETRY_TABLE = /^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)$/;
const POETRY_SUBTABLE = /^tool\.poetry\.(?:dependencies|dev-dependencies|group\.[^.]+\.dependencies)\.(.+)$/;
const STRING = /"((?:[^"\\]|\\.)*)"|'([^']*)'/g;

/** Poetry constraint: `^X`, `~X`, `~=X`, `==X`, `>=X` or a bare `X` (exact). */
function editPoetry(spec: string, fixed: string): SpecEdit {
  const m = /^(\s*)(\^|~=|~|==|>=)?(\s*)([^\s,|]+)(\s*)$/.exec(spec);
  if (!m || !parseLooseVersion(m[4]!)) return { ok: false, reason: "unsupported_range" };
  const from = m[4]!;
  if (compareLoose(from, fixed) >= 0) return { ok: false, reason: "already_fixed" };
  const op = m[2] ?? "";
  return { ok: true, spec: `${m[1]}${op}${m[3]}${fixed}${m[5]}`, from: `${op}${from}`, to: `${op}${fixed}` };
}

const unquote = (k: string) => k.trim().replace(/^["']|["']$/g, "");

export function bumpPyproject(text: string, name: string, fixed: string): EditResult {
  const lines = text.split("\n");
  const target = pypiName(name);
  const results: (SpecEdit & { section?: string })[] = [];
  let table = "";
  let inArray = false; // inside a PEP 621 dependency array
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const header = /^\s*\[\[?\s*([^\]]+?)\s*\]\]?\s*(#.*)?$/.exec(line);
    if (header && !inArray) {
      table = header[1]!.split(".").map(unquote).join(".");
      continue;
    }
    const pep621 = table === "project" || table === "project.optional-dependencies" || table === "dependency-groups";
    if (pep621) {
      let from = 0;
      if (!inArray) {
        const key = /^\s*([\w."-]+)\s*=\s*\[/.exec(line);
        if (!key || (table === "project" && unquote(key[1]!) !== "dependencies")) continue;
        inArray = true;
        from = key[0].length;
      }
      const code = line.slice(from);
      let next = code;
      let shift = 0;
      for (const s of code.matchAll(STRING)) {
        const content = s[1] ?? s[2] ?? "";
        const req = splitRequirement(content);
        if (!req || pypiName(req.name) !== target) continue;
        const r = editPep440(content.slice(req.specStart, req.specEnd), fixed);
        results.push({ ...r, section: table === "project" ? "project.dependencies" : `${table}` });
        if (!r.ok) continue;
        const replaced = content.slice(0, req.specStart) + r.spec + content.slice(req.specEnd);
        const at = s.index! + 1 + shift;
        next = next.slice(0, at) + replaced + next.slice(at + content.length);
        shift += replaced.length - content.length;
      }
      lines[i] = line.slice(0, from) + next;
      // Strings may contain "]" (extras): look for the closing bracket outside them.
      if (code.replace(STRING, "").replace(/#.*$/, "").includes("]")) inArray = false;
      continue;
    }
    if (POETRY_TABLE.test(table)) {
      const m = /^(\s*)("[^"]+"|'[^']+'|[\w.-]+)(\s*=\s*)(.*)$/.exec(line);
      if (!m || pypiName(unquote(m[2]!)) !== target) continue;
      const value = m[4]!;
      // "spec" or { version = "spec", extras = [...] }
      const inline = /^"([^"]*)"/.exec(value) ?? /\bversion\s*=\s*"([^"]*)"/.exec(value);
      if (!inline) {
        results.push({ ok: false, reason: "unsupported_range" }); // git / path / url dependency
        continue;
      }
      const r = editPoetry(inline[1]!, fixed);
      results.push({ ...r, section: table });
      if (!r.ok) continue;
      const at = m[1]!.length + m[2]!.length + m[3]!.length + inline.index + inline[0].lastIndexOf(inline[1]!);
      lines[i] = line.slice(0, at) + r.spec + line.slice(at + inline[1]!.length);
      continue;
    }
    const sub = POETRY_SUBTABLE.exec(table);
    if (sub && pypiName(unquote(sub[1]!)) === target) {
      const m = /^(\s*version\s*=\s*")([^"]*)(".*)$/.exec(line);
      if (!m) continue;
      const r = editPoetry(m[2]!, fixed);
      results.push({ ...r, section: table });
      if (r.ok) lines[i] = m[1] + r.spec + m[3];
    }
  }
  const c = combine(results);
  return c.ok ? { ...c, text: lines.join("\n"), notes: [] } : c;
}

// ─── pom.xml ──────────────────────────────────────────────────────────────

/** Same-length copy with XML comments blanked, so commented-out blocks are never edited. */
function maskComments(xml: string): string {
  return xml.replace(/<!--[\s\S]*?-->/g, (c) => c.replace(/[^\n]/g, " "));
}

const tagValue = (block: string, tag: string) => new RegExp(`<${tag}>\\s*([^<]*?)\\s*</${tag}>`).exec(block);

/**
 * Raise a Maven dependency ("groupId:artifactId", the OSV name). The version
 * is either literal in the `<dependency>` (dependencies or
 * dependencyManagement) or a `${property}` defined in this POM's
 * `<properties>`. A version that comes from a parent POM or an imported BOM
 * is refused: the fix belongs in that other file (or another repository).
 */
export function bumpPom(text: string, name: string, fixed: string): EditResult {
  const [groupId, artifactId] = name.split(":");
  if (!groupId || !artifactId) return { ok: false, reason: "not_direct_dependency" };
  const masked = maskComments(text);
  if (!/<project[\s>]/.test(masked)) return { ok: false, reason: "invalid_manifest" };
  type Splice = { at: number; len: number; value: string };
  const splices = new Map<number, Splice>();
  const results: (SpecEdit & { section?: string })[] = [];
  const notes: string[] = [];
  let declaredWithoutVersion = false;

  const editLiteral = (value: string, at: number, section: string) => {
    if (/[[\]()]/.test(value) || !parseLooseVersion(value)) return results.push({ ok: false, reason: "unsupported_range" });
    if (compareLoose(value, fixed) >= 0) return results.push({ ok: false, reason: "already_fixed" });
    splices.set(at, { at, len: value.length, value: fixed });
    results.push({ ok: true, spec: fixed, from: value, to: fixed, section });
  };

  for (const d of masked.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
    const block = d[1]!;
    if (tagValue(block, "groupId")?.[1] !== groupId || tagValue(block, "artifactId")?.[1] !== artifactId) continue;
    const before = masked.slice(0, d.index);
    const section = before.lastIndexOf("<dependencyManagement>") > before.lastIndexOf("</dependencyManagement>") ? "dependencyManagement" : "dependencies";
    const v = tagValue(block, "version");
    if (!v) {
      declaredWithoutVersion = true;
      continue;
    }
    const value = v[1]!;
    const valueAt = d.index! + "<dependency>".length + v.index + v[0].indexOf(value, "<version>".length);
    const prop = /^\$\{([\w.-]+)\}$/.exec(value);
    if (!prop) {
      editLiteral(value, valueAt, section);
      continue;
    }
    const key = prop[1]!;
    const props = /<properties>([\s\S]*?)<\/properties>/.exec(masked);
    const def = props ? new RegExp(`<${key.replace(/[.-]/g, "\\$&")}>([^<]*)</${key.replace(/[.-]/g, "\\$&")}>`).exec(props[1]!) : null;
    if (!def || key.startsWith("project.") || key.startsWith("parent.")) {
      results.push({ ok: false, reason: "version_from_parent" });
      continue;
    }
    const raw = def[1]!;
    const trimmed = raw.trim();
    const at = props!.index + "<properties>".length + def.index + `<${key}>`.length + raw.indexOf(trimmed);
    editLiteral(trimmed, at, `${section} (\${${key}})`);
    const uses = masked.split(`\${${key}}`).length - 1;
    if (uses > 1 && !notes.some((n) => n.includes(key))) {
      notes.push(`La propriété \`${key}\` est utilisée par ${uses} déclarations : elles montent toutes de version ensemble.`);
    }
  }
  if (!results.length) return { ok: false, reason: declaredWithoutVersion ? "version_managed_elsewhere" : "not_direct_dependency" };
  const c = combine(results);
  if (!c.ok) return c;
  let out = text;
  for (const s of [...splices.values()].sort((a, b) => b.at - a.at)) out = out.slice(0, s.at) + s.value + out.slice(s.at + s.len);
  return { ...c, text: out, notes };
}

// ─── go.mod ───────────────────────────────────────────────────────────────

const pathMajor = (module: string) => {
  const m = /\/v(\d+)$/.exec(module) ?? /\.v(\d+)$/.exec(module); // gopkg.in/yaml.v3
  return m ? Number(m[1]) : 1;
};

/**
 * Raise a Go module in `require` (single line or block), `// indirect` kept.
 * A fix in another major version is another module path (`/v2`): imports
 * change too, so it is refused. A `replace` directive on the module wins over
 * `require`, so editing the requirement would change nothing: refused too.
 */
export function bumpGoMod(text: string, name: string, fixed: string): EditResult {
  const want = fixed.startsWith("v") ? fixed : `v${fixed}`;
  const target = parseSemver(want);
  if (!target) return { ok: false, reason: "unsupported_range" };
  if (!/^\s*module\s+\S+/m.test(text)) return { ok: false, reason: "invalid_manifest" };
  const lines = text.split("\n");
  const results: (SpecEdit & { section?: string })[] = [];
  let block: string | null = null;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i]!;
    const code = line.replace(/\/\/.*$/, "");
    if (block && /^\s*\)/.test(code)) {
      block = null;
      continue;
    }
    const open = /^\s*(require|replace|exclude|retract)\s*\(\s*$/.exec(code);
    if (open) {
      block = open[1]!;
      continue;
    }
    const single = /^(\s*)(require|replace)(\s+)(.*)$/.exec(code);
    const directive = single ? single[2]! : block;
    const body = single ? single[4]! : code;
    const offset = single ? single[1]!.length + single[2]!.length + single[3]!.length : 0;
    if (directive === "replace") {
      if (body.trim().split(/\s+/)[0] === name) results.push({ ok: false, reason: "replaced_module" });
      continue;
    }
    if (directive !== "require") continue;
    const m = /^(\s*)(\S+)(\s+)(v\S+)/.exec(body);
    if (!m || m[2] !== name) continue;
    const current = m[4]!;
    if (current.includes("+incompatible") || !parseSemver(current)) {
      results.push({ ok: false, reason: "unsupported_range" });
      continue;
    }
    const major = target[0] <= 1 ? 1 : target[0];
    if (major !== pathMajor(name)) {
      results.push({ ok: false, reason: "major_version_change" });
      continue;
    }
    if (compareSemver(current, want) >= 0) {
      results.push({ ok: false, reason: "already_fixed" });
      continue;
    }
    const at = offset + m[1]!.length + m[2]!.length + m[3]!.length;
    lines[i] = line.slice(0, at) + want + line.slice(at + current.length);
    results.push({ ok: true, spec: want, from: current, to: want, section: "require" });
  }
  const c = combine(results);
  return c.ok ? { ...c, text: lines.join("\n"), notes: [] } : c;
}
