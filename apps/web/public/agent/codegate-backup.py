#!/usr/bin/env python3
"""CodeGate Backup Shield helper.

Declares backup runs to CodeGate, re-checks the integrity of stored copies
and tests restores in a throwaway, network-isolated container. CodeGate only
ever receives metadata (hash, size, protections, timings) — never the backup.

  report       after each backup: hash + detected encryption + protections
               (--s3-bucket: Object Lock and versioning read from the bucket)
  verify       re-hash a stored copy and compare with the recorded backups
  restore-test restore a PostgreSQL, MySQL/MariaDB or MongoDB dump into a
               disposable container (--network none, random password,
               deleted afterwards; production is never used)

Token: --token-file FILE or CODEGATE_BACKUP_TOKEN. API: CODEGATE_URL.
"""

import argparse
import datetime as dt
import gzip
import hashlib
import json
import os
import secrets
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

VERSION = "1.2.0"
DEFAULT_URL = "https://codegate-api.vercel.app"


def now_iso():
    return dt.datetime.now(dt.timezone.utc).isoformat().replace("+00:00", "Z")


def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def detect_encryption(path):
    """(encrypted, algorithm) from the file header; never reads further."""
    with open(path, "rb") as f:
        head = f.read(512)
    if head.startswith(b"age-encryption.org/v1") or head.startswith(b"-----BEGIN AGE ENCRYPTED FILE"):
        return True, "age (X25519 + ChaCha20-Poly1305)"
    if head.startswith(b"-----BEGIN PGP MESSAGE"):
        return True, "OpenPGP (gpg)"
    if head[:1] and head[0] in (0x84, 0x85, 0x8C, 0xC1, 0xC3):
        return True, "OpenPGP (gpg)"
    if head.startswith(b"Salted__"):
        return True, "openssl enc (dérivation de clé à vérifier)"
    if head.startswith(b"PGDMP") or head.startswith(b"\x1f\x8b") or head.startswith(b"PK") \
            or head.startswith(b"\x28\xb5\x2f\xfd") or b"PostgreSQL database dump" in head \
            or head[257:262] == b"ustar" or head.lstrip().startswith(b"--") \
            or head.lstrip().startswith(b"CREATE") or head.lstrip().startswith(b"{"):
        return False, None
    return None, None


def tri(value):
    return {"yes": True, "no": False}.get(value)


def load_token(args):
    token = os.environ.get("CODEGATE_BACKUP_TOKEN", "")
    if args.token_file:
        with open(args.token_file, encoding="utf-8") as f:
            token = f.read().strip()
    if not token.startswith("cg_bkp_"):
        sys.exit("CodeGate: token de sauvegarde manquant (--token-file ou CODEGATE_BACKUP_TOKEN).")
    return token


def post(args, path, payload):
    req = urllib.request.Request(
        args.url.rstrip("/") + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "content-type": "application/json",
            "authorization": "Bearer " + load_token(args),
            "user-agent": "codegate-backup/" + VERSION,
        },
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=60) as res:
            return json.loads(res.read().decode("utf-8") or "{}")
    except urllib.error.HTTPError as e:
        sys.exit(f"CodeGate: refusé ({e.code}) — {e.read().decode('utf-8', 'replace')[:200]}")
    except urllib.error.URLError as e:
        sys.exit(f"CodeGate: API injoignable ({e.reason}).")


# ── report ──

def aws_json(args, *cmd):
    """Run the AWS CLI (credentials from its usual chain); None + reason on failure."""
    base = ["aws", "--output", "json"]
    if args.s3_endpoint:
        base += ["--endpoint-url", args.s3_endpoint]
    if args.s3_region:
        base += ["--region", args.s3_region]
    try:
        r = subprocess.run([*base, *cmd], capture_output=True, text=True, check=False, timeout=60)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)[:200]
    if r.returncode != 0:
        return None, r.stderr.strip()[:300]
    try:
        return json.loads(r.stdout or "{}"), None
    except ValueError:
        return None, "réponse illisible"


def read_s3_bucket(args):
    """Object Lock, default retention and versioning, as the bucket states them.

    Object Lock without a default retention protects nothing unless the backup
    tool locks each object itself: it is reported as not immutable.
    """
    if not shutil.which("aws"):
        sys.exit("CodeGate: --s3-bucket demande l'AWS CLI (aws) sur ce serveur.")
    facts, notes = {}, []
    bucket = args.s3_bucket
    lock, err = aws_json(args, "s3api", "get-object-lock-configuration", "--bucket", bucket)
    if lock is not None:
        conf = lock.get("ObjectLockConfiguration", {})
        rule = conf.get("Rule", {}).get("DefaultRetention", {})
        enabled = conf.get("ObjectLockEnabled") == "Enabled"
        facts["immutable"] = enabled and bool(rule)
        if enabled and not rule:
            notes.append("Object Lock activé sans rétention par défaut : seuls les objets verrouillés un par un sont protégés.")
        if rule:
            days = rule.get("Days") or (rule.get("Years") or 0) * 365
            facts["retentionDays"] = days or None
            if rule.get("Mode") == "GOVERNANCE":
                notes.append("Mode GOVERNANCE : un compte disposant de s3:BypassGovernanceRetention peut supprimer les sauvegardes (COMPLIANCE ne le permet à personne).")
    elif "ObjectLockConfigurationNotFound" in (err or ""):
        facts["immutable"] = False
    else:
        notes.append(f"Object Lock illisible ({err}) : valeur déclarée conservée.")
    ver, err = aws_json(args, "s3api", "get-bucket-versioning", "--bucket", bucket)
    if ver is not None:
        facts["versioning"] = ver.get("Status") == "Enabled"
    else:
        notes.append(f"Versioning illisible ({err}) : valeur déclarée conservée.")
    return facts, notes


def cmd_report(args):
    payload = {
        "finishedAt": now_iso(),
        "status": args.status,
        "durationSeconds": args.duration,
        "inTransit": args.in_transit,
        "keyLocation": args.key_location,
        "signed": args.signed,
        "storageProvider": args.storage_provider,
        "storageLocation": args.storage_location,
        "immutable": tri(args.immutable),
        "versioning": tri(args.versioning),
        "separateAccount": tri(args.separate_account),
        "retentionDays": args.retention_days,
        "encrypted": False,
        "encryptionAlgorithm": None,
        "sha256": None,
        "sizeBytes": None,
    }
    if args.file:
        payload["sha256"] = sha256_of(args.file)
        payload["sizeBytes"] = os.path.getsize(args.file)
        encrypted, algorithm = detect_encryption(args.file)
        if encrypted is None:
            print("CodeGate: format non reconnu, chiffrement non détecté (précisez --encryption).",
                  file=sys.stderr)
        payload["encrypted"] = bool(encrypted)
        payload["encryptionAlgorithm"] = algorithm
    if args.encryption:
        payload["encrypted"] = args.encryption != "none"
        payload["encryptionAlgorithm"] = None if args.encryption == "none" else args.encryption
    if args.s3_bucket:
        facts, notes = read_s3_bucket(args)
        for key, label in (("immutable", "--immutable"), ("versioning", "--versioning")):
            declared = payload[key]
            if key in facts and declared is not None and declared != facts[key]:
                print(f"CodeGate: {label} déclaré « {'yes' if declared else 'no'} » mais le bucket dit "
                      f"« {'yes' if facts[key] else 'no'} » : la valeur lue est retenue.", file=sys.stderr)
        # What the bucket says wins over what was declared.
        payload.update({k: v for k, v in facts.items() if k != "retentionDays"})
        if facts.get("retentionDays") and payload["retentionDays"] is None:
            payload["retentionDays"] = facts["retentionDays"]
        payload["storageProvider"] = payload["storageProvider"] or "s3"
        for n in notes:
            print("CodeGate: " + n, file=sys.stderr)
    res = post(args, "/api/v1/backups/agent/run", payload)
    print(f"CodeGate: exécution déclarée — score de récupération {res.get('score')}/100 "
          f"({res.get('status')}).")


# ── verify ──

def cmd_verify(args):
    res = post(args, "/api/v1/backups/agent/verify", {"sha256": sha256_of(args.file)})
    if res.get("integrityOk"):
        print("CodeGate: intégrité OK — la copie correspond à une sauvegarde enregistrée.")
    else:
        print("CodeGate: ALERTE — la copie ne correspond à aucune empreinte enregistrée.")
        sys.exit(3)


# ── restore-test ──

def docker(*cmd, **kw):
    return subprocess.run(["docker", *cmd], capture_output=True, text=True, check=False, **kw)


def prepare_dump(args, workdir):
    """Decrypt (optional) and decompress into a temp file; return its path."""
    current = args.file
    if args.decrypt_cmd:
        out = os.path.join(workdir, "decrypted")
        with open(current, "rb") as src, open(out, "wb") as dst:
            # One command and its arguments (`age -d -i key.txt`), no shell:
            # nothing in the value is interpreted (`;`, `$(…)`, redirections).
            try:
                r = subprocess.run(shlex.split(args.decrypt_cmd), stdin=src, stdout=dst,
                                   stderr=subprocess.PIPE, check=False)
            except (ValueError, OSError) as e:  # bad quoting, command not found
                raise RuntimeError("déchiffrement impossible : " + str(e)[:200]) from e
        if r.returncode != 0:
            raise RuntimeError("déchiffrement impossible : " + r.stderr.decode("utf-8", "replace")[:200])
        current = out
    with open(current, "rb") as f:
        magic = f.read(2)
    if magic == b"\x1f\x8b":
        out = os.path.join(workdir, "dump")
        with gzip.open(current, "rb") as src, open(out, "wb") as dst:
            shutil.copyfileobj(src, dst)
        current = out
    return current


def restore_postgres(dump, name):
    with open(dump, "rb") as f:
        custom = f.read(5) == b"PGDMP"
    with open(dump, "rb") as f:
        if custom:
            cmd = ["exec", "-i", name, "pg_restore", "-U", "postgres", "-d", "restore",
                   "--no-owner", "--no-privileges"]
        else:
            cmd = ["exec", "-i", name, "psql", "-U", "postgres", "-d", "restore", "-q"]
        r = subprocess.run(["docker", *cmd], stdin=f, capture_output=True, check=False)
    errors = r.stderr.decode("utf-8", "replace").count("ERROR")
    tables = docker("exec", name, "psql", "-U", "postgres", "-d", "restore", "-At", "-c",
                    "select count(*) from information_schema.tables "
                    "where table_schema not in ('pg_catalog','information_schema') "
                    "and table_type = 'BASE TABLE'")
    records = docker("exec", name, "psql", "-U", "postgres", "-d", "restore", "-At", "-c",
                     "select coalesce(sum((xpath('/row/c/text()', query_to_xml(format("
                     "'select count(*) as c from %I.%I', schemaname, relname), false, true, '')))"
                     "[1]::text::bigint), 0) from pg_stat_user_tables")
    n_tables = int(tables.stdout.strip() or 0) if tables.returncode == 0 else 0
    n_records = int(records.stdout.strip() or 0) if records.returncode == 0 else 0
    return n_tables, n_records, errors


MYSQL_SYSTEM = "('mysql','information_schema','performance_schema','sys')"


_CLIENT = {}


def mysql_client(name):
    """MariaDB 11+ images ship `mariadb` only; MySQL images ship `mysql` only."""
    if name not in _CLIENT:
        r = docker("exec", name, "sh", "-c", "command -v mariadb || command -v mysql")
        _CLIENT[name] = r.stdout.strip().splitlines()[0] if r.returncode == 0 and r.stdout.strip() else "mysql"
    return _CLIENT[name]


def mysql_exec(name, password, sql, stdin=None):
    # The password travels in the exec environment, never on a command line.
    return subprocess.run(["docker", "exec", "-i", "-e", "MYSQL_PWD=" + password, name,
                           mysql_client(name), "-uroot", "-N", "-B", "-e", sql],
                          stdin=stdin, capture_output=True, text=True, check=False)


def wait_mysql(name, password):
    # The image runs a temporary server during init, then restarts: wait for
    # the end of init, then for the real server.
    for _ in range(120):
        logs = docker("logs", name)
        if "init process done" in (logs.stdout + logs.stderr) and mysql_exec(name, password, "select 1").returncode == 0:
            return
        time.sleep(1)
    raise RuntimeError("MySQL n'a pas démarré")


def restore_mysql(dump, name, password):
    with open(dump, "rb") as f:
        # A dump made with --databases brings its own CREATE DATABASE / USE.
        r = subprocess.run(["docker", "exec", "-i", "-e", "MYSQL_PWD=" + password, name,
                            mysql_client(name), "-uroot", "restore"], stdin=f, capture_output=True, check=False)
    errors = r.stderr.decode("utf-8", "replace").count("ERROR")
    tables = mysql_exec(name, password,
                        "select concat('`', replace(table_schema,'`','``'), '`.`', replace(table_name,'`','``'), '`') "
                        "from information_schema.tables where table_type = 'BASE TABLE' "
                        "and table_schema not in " + MYSQL_SYSTEM)
    names = [t for t in tables.stdout.split("\n") if t.strip()] if tables.returncode == 0 else []
    n_records = 0
    # Exact counts, a few tables per query (information_schema only estimates InnoDB rows).
    for i in range(0, len(names), 50):
        chunk = names[i:i + 50]
        q = mysql_exec(name, password, "select " + " + ".join(f"(select count(*) from {t})" for t in chunk))
        if q.returncode == 0 and q.stdout.strip().isdigit():
            n_records += int(q.stdout.strip())
    return len(names), n_records, errors


MONGO_ARCHIVE = b"\x6d\xe2\x99\x81"

MONGO_COUNT = (
    "let c = 0, d = 0;"
    "db.adminCommand({ listDatabases: 1 }).databases.forEach((x) => {"
    "  if (['admin', 'local', 'config'].includes(x.name)) return;"
    "  const s = db.getSiblingDB(x.name);"
    "  s.getCollectionNames().filter((n) => !n.startsWith('system.')).forEach((n) => { c++; d += s.getCollection(n).countDocuments({}); });"
    "});"
    "print(JSON.stringify({ c, d }));"
)


def wait_mongo(name):
    for _ in range(60):
        r = docker("exec", name, "mongosh", "--quiet", "--eval", "db.runCommand({ ping: 1 }).ok")
        if r.returncode == 0 and r.stdout.strip().endswith("1"):
            return
        time.sleep(1)
    raise RuntimeError("MongoDB n'a pas démarré")


def restore_mongodb(dump, name):
    with open(dump, "rb") as f:
        if f.read(4) != MONGO_ARCHIVE:
            raise RuntimeError("format attendu : une archive mongodump --archive (éventuellement --gzip)")
    errors = 0
    # An archive made with --gzip compresses each collection inside: try both.
    for extra in ([], ["--gzip"]):
        with open(dump, "rb") as f:
            r = subprocess.run(["docker", "exec", "-i", name, "mongorestore", "--archive", "--quiet", *extra],
                               stdin=f, capture_output=True, check=False)
        if r.returncode == 0:
            break
    else:
        errors = 1
    out = docker("exec", name, "mongosh", "--quiet", "--eval", MONGO_COUNT)
    try:
        counts = json.loads(out.stdout.strip().splitlines()[-1])
        return int(counts["c"]), int(counts["d"]), errors
    except (ValueError, KeyError, IndexError):
        return 0, 0, errors


ENGINES = {
    "postgres": {"image": "postgres:17", "label": "PostgreSQL"},
    "mysql": {"image": "mysql:8.4", "label": "MySQL"},
    "mongodb": {"image": "mongo:8", "label": "MongoDB"},
}


def start_container(engine, name, image, password):
    env = {
        "postgres": ["-e", "POSTGRES_PASSWORD=" + password, "-e", "POSTGRES_DB=restore"],
        "mysql": ["-e", "MYSQL_ROOT_PASSWORD=" + password, "-e", "MYSQL_DATABASE=restore",
                  "-e", "MARIADB_ROOT_PASSWORD=" + password, "-e", "MARIADB_DATABASE=restore"],
        "mongodb": [],
    }[engine]
    # Isolated: no network, random password, removed afterwards.
    r = docker("run", "-d", "--rm", "--name", name, "--network", "none", *env, image)
    if r.returncode != 0:
        raise RuntimeError("conteneur impossible à démarrer : " + r.stderr[:200])


def wait_postgres(name):
    for _ in range(60):
        if docker("exec", name, "pg_isready", "-U", "postgres", "-d", "restore").returncode == 0:
            time.sleep(1)
            return
        time.sleep(1)
    raise RuntimeError("PostgreSQL n'a pas démarré")


def cmd_restore_test(args):
    if not shutil.which("docker"):
        sys.exit("CodeGate: Docker est requis pour un test de restauration isolé.")
    started = time.time()
    started_iso = now_iso()
    name = "codegate-restore-" + secrets.token_hex(4)
    result, detail, n_tables, n_records = "failed", None, None, None
    with tempfile.TemporaryDirectory(prefix="codegate-restore-") as workdir:
        try:
            dump = prepare_dump(args, workdir)
            password = secrets.token_urlsafe(16)
            image = args.image or ENGINES[args.engine]["image"]
            start_container(args.engine, name, image, password)
            if args.engine == "postgres":
                wait_postgres(name)
                n_tables, n_records, errors = restore_postgres(dump, name)
            elif args.engine == "mysql":
                wait_mysql(name, password)
                n_tables, n_records, errors = restore_mysql(dump, name, password)
            else:
                wait_mongo(name)
                n_tables, n_records, errors = restore_mongodb(dump, name)
            if n_tables > 0:
                result = "success"
                detail = f"{errors} erreur(s) non bloquante(s)" if errors else None
            else:
                detail = "aucune collection restaurée" if args.engine == "mongodb" else "aucune table restaurée"
        except RuntimeError as e:
            detail = str(e)
        finally:
            docker("rm", "-f", name)
    duration = int(time.time() - started)
    post(args, "/api/v1/backups/agent/restore-test", {
        "engine": args.engine,
        "startedAt": started_iso,
        "completedAt": now_iso(),
        "durationSeconds": duration,
        "result": result,
        "restoredTables": n_tables,
        "restoredRecords": n_records,
        "detail": detail,
    })
    if result == "success":
        unit = ("collections", "documents") if args.engine == "mongodb" else ("tables", "lignes")
        print(f"CodeGate: restauration {ENGINES[args.engine]['label']} OK en {duration} s — "
              f"{n_tables} {unit[0]}, {n_records} {unit[1]}.")
    else:
        print(f"CodeGate: ÉCHEC de restauration — {detail}")
        sys.exit(3)


def main():
    p = argparse.ArgumentParser(description="CodeGate Backup Shield")
    p.add_argument("--url", default=os.environ.get("CODEGATE_URL", DEFAULT_URL))
    p.add_argument("--token-file")
    sub = p.add_subparsers(dest="cmd", required=True)

    r = sub.add_parser("report", help="déclarer une exécution de sauvegarde")
    r.add_argument("--file", help="archive produite (hash + détection du chiffrement)")
    r.add_argument("--status", choices=["success", "failed"], default="success")
    r.add_argument("--duration", type=int, default=None, help="durée en secondes")
    r.add_argument("--encryption", help="forcer : none, ou nom de l'algorithme (ex. AES-256-GCM)")
    r.add_argument("--in-transit", choices=["tls1.3", "tls1.2", "ssh", "none", "unknown"], default="unknown")
    r.add_argument("--key-location", default="unknown",
                   choices=["external_kms", "secret_manager", "offline", "same_server", "unknown"])
    r.add_argument("--signed", action="store_true")
    r.add_argument("--storage-provider")
    r.add_argument("--storage-location", default="unknown",
                   choices=["offsite", "same_server", "local_disk", "unknown"])
    r.add_argument("--immutable", choices=["yes", "no", "unknown"], default="unknown")
    r.add_argument("--versioning", choices=["yes", "no", "unknown"], default="unknown")
    r.add_argument("--separate-account", choices=["yes", "no", "unknown"], default="unknown")
    r.add_argument("--retention-days", type=int)
    r.add_argument("--s3-bucket", help="lire Object Lock, rétention et versioning sur ce bucket (AWS CLI)")
    r.add_argument("--s3-endpoint", help="endpoint S3 compatible (MinIO, Scaleway, OVH…)")
    r.add_argument("--s3-region")
    r.set_defaults(func=cmd_report)

    v = sub.add_parser("verify", help="revérifier une copie stockée")
    v.add_argument("--file", required=True)
    v.set_defaults(func=cmd_verify)

    t = sub.add_parser("restore-test", help="restauration isolée (PostgreSQL, MySQL/MariaDB, MongoDB)")
    t.add_argument("--engine", choices=list(ENGINES), default="postgres")
    t.add_argument("--file", required=True,
                   help="dump : .sql / pg_dump -Fc, mysqldump, mongodump --archive ; .gz accepté ; "
                        "chiffré avec --decrypt-cmd")
    t.add_argument("--decrypt-cmd", help="commande de déchiffrement lisant stdin, ex. 'age -d -i key.txt'")
    t.add_argument("--image", help="image Docker (défaut : postgres:17, mysql:8.4, mongo:8 ; "
                                   "MariaDB : --engine mysql --image mariadb:11)")
    t.set_defaults(func=cmd_restore_test)

    args = p.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
