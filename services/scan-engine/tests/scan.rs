use codegate_scan::{AddedLine, scan_json, scan_lines};

fn lines(file: &str, src: &[&str]) -> Vec<AddedLine> {
    src.iter()
        .enumerate()
        .map(|(i, c)| AddedLine {
            file: file.into(),
            line: 10 + i as u32,
            content: (*c).into(),
        })
        .collect()
}

fn rule_ids(file: &str, src: &[&str]) -> Vec<(&'static str, u32)> {
    let mut v: Vec<_> = scan_lines(&lines(file, src))
        .findings
        .iter()
        .map(|f| (f.rule_id, f.line))
        .collect();
    v.sort();
    v
}

#[test]
fn eval_and_function_are_flagged_with_their_line() {
    assert_eq!(
        rule_ids(
            "a.ts",
            &[
                "const x = req.query.code;",
                "eval(x);",
                "eval('1 + 1');",
                "eval(userInput);",
            ]
        ),
        vec![("DANGEROUS_EVAL", 11), ("DANGEROUS_EVAL", 13)]
    );
    assert_eq!(
        rule_ids(
            "a.js",
            &[
                "const body = req.body.code;",
                "const f = new Function('a', body);"
            ]
        ),
        vec![("DANGEROUS_EVAL", 11)]
    );
}

#[test]
fn comments_and_strings_do_not_trigger_rules() {
    assert_eq!(
        rule_ids(
            "a.ts",
            &[
                "// never call eval(x) here",
                "const doc = 'use innerHTML = x carefully';",
                "/* exec(`rm ${dir}`) */",
                "const q = \"SELECT * FROM users WHERE id = $1\";",
            ],
        ),
        vec![]
    );
}

#[test]
fn shell_injection_only_when_interpolated() {
    assert_eq!(
        rule_ids(
            "a.ts",
            &[
                "const url = req.query.url;",
                "exec(`git clone ${url}`);",
                "exec('ls -la');",
                "execSync('rm ' + path);",
                "exec(`git status ${fixedArg}`);"
            ]
        ),
        vec![("CHILD_PROCESS_INJECTION", 11)]
    );
}

#[test]
fn sql_template_flagged_but_tagged_sql_is_safe() {
    assert_eq!(
        rule_ids(
            "db.ts",
            &[
                "const id = req.query.id;",
                "const a = await db.query(`SELECT * FROM users WHERE id = ${id}`);",
                "const b = await sql`SELECT * FROM users WHERE id = ${id}`;",
                "const c = db.query(\"DELETE FROM t WHERE id = \" + id);",
                "const fixed = 1;",
                "const d = db.query(`SELECT * FROM users WHERE id = ${fixed}`);",
            ],
        ),
        vec![("SQL_STRING_CONCAT", 11), ("SQL_STRING_CONCAT", 13)]
    );
}

#[test]
fn xss_tls_and_weak_hash() {
    assert_eq!(
        rule_ids(
            "ui.tsx",
            &[
                "const comment = req.body.comment;",
                "el.innerHTML = comment;",
                "el.innerHTML = '<b>ok</b>';",
                "const html = request.body.html;",
                "const v = <div dangerouslySetInnerHTML={{ __html: html }} />;",
                "const agent = new https.Agent({ rejectUnauthorized: false });",
                "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
                "const h = crypto.createHash('md5');",
            ],
        ),
        vec![
            ("TLS_VERIFICATION_DISABLED", 15),
            ("TLS_VERIFICATION_DISABLED", 16),
            ("WEAK_HASH", 17),
            ("XSS_INNERHTML", 11),
            ("XSS_INNERHTML", 14),
        ]
    );
}

#[test]
fn user_controlled_urls_redirects_and_paths_reach_sinks() {
    assert_eq!(
        rule_ids(
            "handler.ts",
            &[
                "const target = req.query.target;",
                "await fetch(target);",
                "await fetch('https://api.example.test/status');",
                "const next = req.body.next;",
                "res.redirect(next);",
                "location.href = next;",
                "const file = req.params.file;",
                "fs.readFile(path.join(root, file));",
                "fs.readFile('/srv/public/banner.png');",
                "const example = 'req.query.url';",
                "await fetch(example);",
            ]
        ),
        vec![
            ("OPEN_REDIRECT", 14),
            ("OPEN_REDIRECT", 15),
            ("PATH_TRAVERSAL", 17),
            ("SSRF_USER_CONTROLLED_URL", 11),
        ]
    );
}

#[test]
fn taint_propagates_through_function_parameters_and_respects_known_html_sanitizer() {
    assert_eq!(
        rule_ids(
            "handler.ts",
            &[
                "const userHtml = req.body.html;",
                "function render(value) {",
                "  element.innerHTML = value;",
                "}",
                "render(userHtml);",
                "const safeHtml = DOMPurify.sanitize(userHtml);",
                "element.innerHTML = safeHtml;",
            ]
        ),
        vec![("XSS_INNERHTML", 12)]
    );
}

#[test]
fn taint_propagates_across_added_files_through_named_exports() {
    let input = vec![
        AddedLine {
            file: "src/input.ts".into(),
            line: 1,
            content: "export const selected = req.query.target;".into(),
        },
        AddedLine {
            file: "src/consumer.ts".into(),
            line: 1,
            content: "import { selected as destination } from './input';".into(),
        },
        AddedLine {
            file: "src/consumer.ts".into(),
            line: 2,
            content: "await fetch(destination);".into(),
        },
    ];
    let findings = scan_lines(&input).findings;
    assert_eq!(
        findings
            .iter()
            .map(|finding| (finding.rule_id, finding.file_path.as_str(), finding.line))
            .collect::<Vec<_>>(),
        vec![("SSRF_USER_CONTROLLED_URL", "src/consumer.ts", 2)]
    );
}

#[test]
fn unparseable_block_is_reported_for_fallback() {
    let out = scan_lines(&lines("a.ts", &["  }", "}, [deps]);", "eval(x)"]));
    assert!(
        out.ast_files.is_empty(),
        "a hunk cut mid-construct must fall back"
    );
    let ok = scan_lines(&lines("b.ts", &["const a = 1;"]));
    assert_eq!(ok.ast_files, vec!["b.ts".to_string()]);
}

#[test]
fn non_js_files_are_left_to_the_line_rules() {
    let out = scan_lines(&lines("app.py", &["eval(x)"]));
    assert!(out.findings.is_empty());
    assert!(out.ast_files.is_empty());
}

#[test]
fn secrets_match_the_typescript_engine() {
    let key = ["AKIA", "ABCD123456789012"].concat();
    let out = scan_lines(&lines(
        "config.ts",
        &[
            &format!("const id = '{key}';"),
            "const password = 'changeme-please';",
            &["const api_key = 'Zx9!qL2#", "vR7$mT4&pW';"].concat(),
        ],
    ));
    let types: Vec<_> = out
        .secrets
        .iter()
        .map(|s| (s.secret_type.as_str(), s.location.as_str()))
        .collect();
    assert_eq!(
        types,
        vec![
            ("aws_access_key_id", "config.ts:10"),
            ("generic_apikey", "config.ts:12")
        ]
    );
    assert_eq!(out.secrets[0].masked_preview, "AKIA…9012 (20 chars)");
}

#[test]
fn secret_scanner_ignores_docs_fixtures_examples_and_placeholders() {
    let key = ["AKIA", "IOSFODNN7EXAMPLE"].concat();
    let input = vec![
        AddedLine {
            file: "docs/setup.md".into(),
            line: 1,
            content: format!("const key = '{key}';"),
        },
        AddedLine {
            file: "tests/fixture.ts".into(),
            line: 2,
            content: format!("const key = '{key}';"),
        },
        AddedLine {
            file: "config.example.yml".into(),
            line: 3,
            content: format!("key: '{key}'"),
        },
        AddedLine {
            file: "src/.env.example".into(),
            line: 4,
            content: "API_KEY='aG7xQ2pLzR9mKv3wT1nB8d'".into(),
        },
        AddedLine {
            file: "src/config.ts".into(),
            line: 5,
            content: "const password = 'changeme1234';".into(),
        },
        AddedLine {
            file: "src/config.ts".into(),
            line: 6,
            content: "const key = process.env.API_KEY;".into(),
        },
        AddedLine {
            file: "src/config.ts".into(),
            line: 7,
            content: "const password = 'aG7xQ2pLzR9mKv3wT1nB8d';".into(),
        },
    ];
    let out = scan_lines(&input);
    assert_eq!(
        out.secrets
            .iter()
            .map(|s| s.location.as_str())
            .collect::<Vec<_>>(),
        vec!["src/config.ts:7"]
    );
}

#[test]
fn additional_provider_tokens_and_database_urls_are_detected() {
    let out = scan_lines(&lines(
        "src/config.ts",
        &[
            &["const token = 'glpat-", "ABCD1234EFGH5678IJKL';"].concat(),
            &[
                "const token = 'SG.",
                "ABCD1234EFGH5678",
                ".",
                "IJKL9012MNOP3456';",
            ]
            .concat(),
            &[
                "const url = 'mysql://",
                "app:secret",
                "@db.acme.io:3306/app';",
            ]
            .concat(),
            &[
                "const url = 'redis://",
                "app:secret",
                "@cache.acme.io:6379/0';",
            ]
            .concat(),
            &[
                "const jwt = '",
                "eyJhbGciOiJIUzI1NiJ9",
                ".",
                "eyJzdWIiOiIxMjM0NTY3ODkwIn0",
                ".",
                "abcdefghijklmnopqrstuv",
                "';",
            ]
            .concat(),
        ],
    ));
    assert_eq!(
        out.secrets
            .iter()
            .map(|s| s.secret_type.as_str())
            .collect::<Vec<_>>(),
        vec![
            "gitlab_token",
            "sendgrid_api_key",
            "mysql_url",
            "redis_url",
            "jwt"
        ]
    );
    assert!(
        out.secrets
            .iter()
            .all(|s| !s.masked_preview.contains("secret"))
    );
}

#[test]
fn json_contract() {
    let out = scan_json(
        r#"{"lines":[{"file":"a.ts","line":1,"content":"const x = req.query.value; eval(x)"}]}"#,
    );
    assert!(out.contains(r#""ruleId":"DANGEROUS_EVAL""#), "{out}");
    assert!(out.contains(r#""filePath":"a.ts""#));
    assert!(out.contains(r#""astFiles":["a.ts"]"#));
    assert!(scan_json("not json").contains("\"error\""));
}

#[test]
fn local_database_urls_are_not_secrets() {
    // Built at runtime so this file holds no literal connection string.
    let real = ["url: postgres", "://app:s3cr3t@db.acme-prod.io:5432/prod"].concat();
    let out = scan_lines(&lines(
        "ci.yml",
        &[
            "DATABASE_URL: postgresql://codegate:codegate@127.0.0.1:5434/codegate_test",
            "url: postgres://app:s3cr3t@db.internal.example.com:5432/prod",
            &real,
        ],
    ));
    let locations: Vec<_> = out.secrets.iter().map(|s| s.location.as_str()).collect();
    assert_eq!(locations, vec!["ci.yml:12"]);
}
