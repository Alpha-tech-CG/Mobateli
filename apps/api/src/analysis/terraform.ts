/**
 * Minimal Terraform (HCL 2) reader for IaC drift (extension plateforme §3.4,
 * phase D). It reads `resource "TYPE" "NAME" { … }` blocks with their
 * attributes and nested blocks, and keeps literal values only: anything
 * computed (a reference, a function call, an interpolated string) becomes
 * `{ ref }` and is never compared — drift is reported on what the file
 * states for certain. Never evaluates anything; tolerant of syntax it does
 * not know (the block is skipped, not the file). Pure.
 */

export type TfValue = string | number | boolean | null | TfValue[] | { [k: string]: TfValue } | TfRef;
export interface TfRef {
  ref: string;
}
export interface TfBlock {
  attrs: Record<string, TfValue>;
  blocks: Record<string, TfBlock[]>;
}
export interface TfResource extends TfBlock {
  type: string;
  name: string;
  file: string;
  line: number;
}

export const isRef = (v: unknown): v is TfRef => !!v && typeof v === "object" && !Array.isArray(v) && typeof (v as TfRef).ref === "string" && Object.keys(v as object).length === 1;

type Tok = { t: "str"; v: string; interp: boolean; line: number } | { t: "num"; v: number; line: number } | { t: "id"; v: string; line: number } | { t: "p"; v: string; line: number } | { t: "nl"; line: number } | { t: "heredoc"; line: number };

const MAX_TOKENS = 400_000;

function tokenize(src: string): Tok[] {
  const out: Tok[] = [];
  let i = 0;
  let line = 1;
  const n = src.length;
  while (i < n && out.length < MAX_TOKENS) {
    const c = src[i]!;
    if (c === "\n") {
      out.push({ t: "nl", line });
      line++;
      i++;
      continue;
    }
    if (c === " " || c === "\t" || c === "\r") {
      i++;
      continue;
    }
    if (c === "#" || (c === "/" && src[i + 1] === "/")) {
      while (i < n && src[i] !== "\n") i++;
      continue;
    }
    if (c === "/" && src[i + 1] === "*") {
      const end = src.indexOf("*/", i + 2);
      const stop = end === -1 ? n : end + 2;
      for (let j = i; j < stop; j++) if (src[j] === "\n") line++;
      i = stop;
      continue;
    }
    if (c === "<" && src[i + 1] === "<") {
      // Heredoc: skip to the closing marker; its content is never a literal we compare.
      const m = /^<<-?\s*([A-Za-z_][A-Za-z0-9_]*)[^\n]*\n/.exec(src.slice(i, i + 200));
      if (m) {
        const startLine = line;
        let j = i + m[0].length;
        line++;
        const re = new RegExp(`^\\s*${m[1]}\\s*$`);
        while (j < n) {
          const eol = src.indexOf("\n", j);
          const text = src.slice(j, eol === -1 ? n : eol);
          j = eol === -1 ? n : eol + 1;
          if (re.test(text)) break;
          line++;
        }
        out.push({ t: "heredoc", line: startLine });
        i = j;
        if (src[i - 1] === "\n") out.push({ t: "nl", line: line++ });
        continue;
      }
    }
    if (c === '"') {
      let j = i + 1;
      let v = "";
      let interp = false;
      let depth = 0;
      while (j < n) {
        const d = src[j]!;
        if (d === "\\" && j + 1 < n) {
          const e = src[j + 1]!;
          v += e === "n" ? "\n" : e === "t" ? "\t" : e;
          j += 2;
          continue;
        }
        if ((d === "$" || d === "%") && src[j + 1] === "{") {
          interp = true;
          depth++;
          v += d + "{";
          j += 2;
          continue;
        }
        if (d === "}" && depth > 0) depth--;
        if (d === '"' && depth === 0) break;
        if (d === "\n") line++;
        v += d;
        j++;
      }
      out.push({ t: "str", v, interp, line });
      i = j + 1;
      continue;
    }
    if (/[0-9]/.test(c)) {
      const m = /^[0-9]+(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(src.slice(i, i + 40))!;
      out.push({ t: "num", v: Number(m[0]), line });
      i += m[0].length;
      continue;
    }
    if (/[A-Za-z_]/.test(c)) {
      const m = /^[A-Za-z_][A-Za-z0-9_\-]*/.exec(src.slice(i, i + 200))!;
      out.push({ t: "id", v: m[0], line });
      i += m[0].length;
      continue;
    }
    out.push({ t: "p", v: c, line });
    i++;
  }
  return out;
}

class Parser {
  i = 0;
  constructor(private toks: Tok[]) {}
  peek(o = 0): Tok | undefined {
    return this.toks[this.i + o];
  }
  skipNl() {
    while (this.peek()?.t === "nl") this.i++;
  }
  isP(v: string, o = 0) {
    const t = this.peek(o);
    return t?.t === "p" && t.v === v;
  }

  /** Skip a balanced group starting at the current opening bracket. */
  skipGroup() {
    const open = (this.peek() as { v: string }).v;
    const close = open === "{" ? "}" : open === "[" ? "]" : ")";
    let depth = 0;
    while (this.peek()) {
      const t = this.peek()!;
      if (t.t === "p" && t.v === open) depth++;
      if (t.t === "p" && t.v === close) {
        depth--;
        if (depth === 0) {
          this.i++;
          return;
        }
      }
      this.i++;
    }
  }

  /** Raw text of an expression up to the end of the line (for a reference). */
  exprText(): string {
    let text = "";
    let depth = 0;
    while (this.peek()) {
      const t = this.peek()!;
      if (depth === 0 && (t.t === "nl" || (t.t === "p" && (t.v === "," || t.v === "}" || t.v === "]")))) break;
      if (t.t === "p" && (t.v === "(" || t.v === "[" || t.v === "{")) depth++;
      if (t.t === "p" && (t.v === ")" || t.v === "]" || t.v === "}")) depth--;
      text += t.t === "str" ? `"${t.v}"` : t.t === "nl" || t.t === "heredoc" ? " " : String(t.v);
      this.i++;
    }
    return text.slice(0, 300);
  }

  value(): TfValue {
    this.skipNl();
    const t = this.peek();
    if (!t) return null;
    const next = this.peek(1);
    const simpleEnd = !next || next.t === "nl" || (next.t === "p" && (next.v === "," || next.v === "}" || next.v === "]"));
    if (t.t === "str" && simpleEnd) {
      this.i++;
      return t.interp ? { ref: t.v.slice(0, 300) } : t.v;
    }
    if (t.t === "num" && simpleEnd) {
      this.i++;
      return t.v;
    }
    if (t.t === "id" && simpleEnd && (t.v === "true" || t.v === "false" || t.v === "null")) {
      this.i++;
      return t.v === "null" ? null : t.v === "true";
    }
    if (t.t === "p" && t.v === "-" && next?.t === "num") {
      const after = this.peek(2);
      if (!after || after.t === "nl" || (after.t === "p" && (after.v === "," || after.v === "}" || after.v === "]"))) {
        this.i += 2;
        return -next.v;
      }
    }
    if (t.t === "p" && t.v === "[") {
      const start = this.i;
      this.i++;
      const items: TfValue[] = [];
      for (;;) {
        this.skipNl();
        if (!this.peek()) break;
        if (this.isP("]")) {
          this.i++;
          break;
        }
        if (this.peek()?.t === "id" && (this.peek() as { v: string }).v === "for") {
          // `[for x in y : …]` is computed.
          this.i = start;
          this.skipGroup();
          return { ref: "for-expression" };
        }
        items.push(this.value());
        this.skipNl();
        if (this.isP(",")) this.i++;
      }
      return this.continuesExpr() ? { ref: "list-expression" } : items;
    }
    if (t.t === "p" && t.v === "{") {
      this.i++;
      const obj: Record<string, TfValue> = {};
      for (;;) {
        this.skipNl();
        const k = this.peek();
        if (!k) break;
        if (k.t === "p" && k.v === "}") {
          this.i++;
          break;
        }
        if ((k.t === "id" || k.t === "str") && (this.isP("=", 1) || this.isP(":", 1))) {
          this.i += 2;
          obj[String(k.v)] = this.value();
        } else {
          this.exprText();
        }
        this.skipNl();
        if (this.isP(",")) this.i++;
      }
      return this.continuesExpr() ? { ref: "map-expression" } : obj;
    }
    return { ref: this.exprText() };
  }

  /** `[…] + x`, `{…}[k]`: the literal was only part of an expression. */
  private continuesExpr(): boolean {
    const t = this.peek();
    if (!t || t.t === "nl" || (t.t === "p" && (t.v === "," || t.v === "}" || t.v === "]"))) return false;
    this.exprText();
    return true;
  }

  /** Body of a block, after its `{`. */
  body(depth: number): TfBlock {
    const block: TfBlock = { attrs: {}, blocks: {} };
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (!t) return block;
      if (t.t === "p" && t.v === "}") {
        this.i++;
        return block;
      }
      if (t.t === "id" && this.isP("=", 1) && !this.isP("=", 2)) {
        this.i += 2;
        block.attrs[t.v] = this.value();
        continue;
      }
      if (t.t === "id") {
        // Nested block: `name ["label"…] {`.
        let j = 1;
        while (this.peek(j)?.t === "str" || this.peek(j)?.t === "id") j++;
        if (this.isP("{", j)) {
          this.i += j + 1;
          const child = depth < 8 ? this.body(depth + 1) : (this.i--, this.skipGroup(), { attrs: {}, blocks: {} });
          (block.blocks[t.v] ??= []).push(child);
          continue;
        }
      }
      // Unknown construct: skip the line (or the group it opens).
      if (t.t === "p" && (t.v === "{" || t.v === "[" || t.v === "(")) this.skipGroup();
      else this.i++;
    }
  }

  file(path: string): TfResource[] {
    const out: TfResource[] = [];
    for (;;) {
      this.skipNl();
      const t = this.peek();
      if (!t) return out;
      if (t.t === "id") {
        let j = 1;
        const labels: string[] = [];
        while (this.peek(j)?.t === "str" || this.peek(j)?.t === "id") {
          labels.push(String((this.peek(j) as { v: string }).v));
          j++;
        }
        if (this.isP("{", j)) {
          this.i += j + 1;
          if (t.v === "resource" && labels.length === 2) {
            const b = this.body(0);
            out.push({ type: labels[0]!, name: labels[1]!, file: path, line: t.line, ...b });
          } else {
            this.i--;
            this.skipGroup();
          }
          continue;
        }
      }
      if (t.t === "p" && (t.v === "{" || t.v === "[" || t.v === "(")) this.skipGroup();
      else this.i++;
    }
  }
}

export function parseTerraform(path: string, content: string): TfResource[] {
  try {
    return new Parser(tokenize(content)).file(path);
  } catch {
    return [];
  }
}

export const TERRAFORM_FILE = /\.tf$/i;

/** Every resource of the repository's Terraform files (bounded). */
export function terraformResources(files: { path: string; content: string }[], max = 5000): TfResource[] {
  const out: TfResource[] = [];
  for (const f of files) {
    if (!TERRAFORM_FILE.test(f.path)) continue;
    for (const r of parseTerraform(f.path, f.content)) {
      out.push(r);
      if (out.length >= max) return out;
    }
  }
  return out;
}

/** Literal string of an attribute, or null when absent or computed. */
export function lit(v: TfValue | undefined): string | null {
  return typeof v === "string" ? v : typeof v === "number" ? String(v) : null;
}
export function bool(v: TfValue | undefined): boolean | null {
  if (typeof v === "boolean") return v;
  if (v === "true") return true;
  if (v === "false") return false;
  return null;
}
export function list(v: TfValue | undefined): TfValue[] | null {
  return Array.isArray(v) ? v : typeof v === "string" ? [v] : null;
}
