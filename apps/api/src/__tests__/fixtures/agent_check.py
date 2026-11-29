"""Offline checks of the agent's parsing helpers (no system access needed)."""
import importlib.util
import re
import sys
import warnings

path = sys.argv[1]
spec = importlib.util.spec_from_file_location("agent", path)
a = importlib.util.module_from_spec(spec)
spec.loader.exec_module(a)

assert a._secret_env_names([
    "POSTGRES_PASSWORD=s3cr3t", "POSTGRES_PASSWORD_FILE=/run/secrets/x", "JWT_SECRET=",
    "API_KEY=abc", "PATH=/usr/bin", "REDIS_PASSWORD=changeme",
]) == ["API_KEY", "POSTGRES_PASSWORD"]

labels = {
    "traefik.http.routers.g.rule": "Host(`grafana.ex.com`) || Host(`g2.ex.com`)",
    "traefik.http.routers.g.middlewares": "auth",
    "traefik.http.middlewares.auth.basicauth.usersfile": "/etc/traefik/.htpasswd",
}
proxy = {"Mounts": [{"Destination": "/etc/traefik", "Source": "/nonexistent/traefik"}]}
assert a._route_facts({}, labels, proxy, {}) == (["g2.ex.com", "grafana.ex.com"], "broken")
assert a._route_facts({}, {"traefik.http.routers.p.rule": "Host(`p.ex.com`)"}, None, {}) == (["p.ex.com"], "none")
fa = {"traefik.http.routers.p.rule": "Host(`p.ex.com`)", "traefik.http.routers.p.middlewares": "sso",
      "traefik.http.middlewares.sso.forwardauth.address": "http://auth:4181"}
assert a._route_facts({}, fa, None, {}) == (["p.ex.com"], "ok")

yaml = "http:\n  middlewares:\n    admin-auth:\n      basicAuth:\n        usersFile: /etc/traefik/users.htpasswd\n"
toml = '[http.middlewares.ops.basicAuth]\n  usersFile = "/etc/traefik/ops.htpasswd"\n'
found = {}
for p in a.FILE_PROVIDER_USERS:
    for m in p.finditer(yaml + toml):
        found[m.group(1)] = m.group(2).strip()
assert found == {"admin-auth": "/etc/traefik/users.htpasswd", "ops": "/etc/traefik/ops.htpasswd"}, found

assert a._host_path({"Mounts": [{"Destination": "/etc/traefik", "Source": "/srv/traefik"}]}, "/etc/traefik/x/.htpasswd") == "/srv/traefik/x/.htpasswd"

warnings.simplefilter("error")  # P2-4: no DeprecationWarning
assert len(a._legacy_versions()) == 2
a._probe_tls(9, a._legacy_versions()[0])  # nothing listens on 9: returns None, must not warn
print("agent helpers ok")

# ── Phase B: package inventory (package DB, never banners) ──
import json, os, tempfile, time


def write(path, text, mode="w"):
    with open(path, mode, encoding="utf-8") as f:
        f.write(text)


def read(path):
    with open(path, encoding="utf-8") as f:
        return f.read()


dpkg = """Package: openssh-server
Status: install ok installed
Source: openssh
Version: 1:9.2p1-2+deb12u2

Package: libssl3
Status: install ok installed
Source: openssl (3.0.11-1~deb12u2)
Version: 3.0.11-1~deb12u2+b1

Package: nginx
Status: deinstall ok config-files
Version: 1.22.1-9

Package: vim
Status: install ok installed
Version: 2:9.0.1378-2
"""
assert a.parse_dpkg_status(dpkg) == [
    {"name": "openssh-server", "source": "openssh", "version": "1:9.2p1-2+deb12u2"},
    {"name": "libssl3", "source": "openssl", "version": "3.0.11-1~deb12u2"},
    {"name": "vim", "source": "vim", "version": "2:9.0.1378-2"},
]
apk = "C:Q1abc=\nP:nginx\nV:1.24.0-r15\no:nginx\n\nP:libssl3\nV:3.1.4-r5\no:openssl\n"
assert a.parse_apk_installed(apk) == [
    {"name": "nginx", "source": "nginx", "version": "1.24.0-r15"},
    {"name": "libssl3", "source": "openssl", "version": "3.1.4-r5"},
]
rpm = "openssh-server\t0:8.7p1-38.el9\topenssh-8.7p1-38.el9.src.rpm\nhttpd\t0:2.4.57-5.el9\thttpd-2.4.57-5.el9.src.rpm\n"
assert a.parse_rpm_query(rpm)[0] == {"name": "openssh-server", "source": "openssh", "version": "8.7p1-38.el9"}

root = tempfile.mkdtemp()
os.makedirs(os.path.join(root, "var/lib/dpkg"))
os.makedirs(os.path.join(root, "etc"))
write(os.path.join(root, "var/lib/dpkg/status"), dpkg)
write(os.path.join(root, "etc/os-release"), 'ID=debian\nVERSION_ID="12"\nPRETTY_NAME="Debian 12"\n')
manager, items = a.installed_packages(root)
# Only service packages: vim is not reported.
assert manager == "dpkg" and [i["name"] for i in items] == ["libssl3", "openssh-server"], items
assert a._os_release(root) == {"id": "debian", "versionId": "12"}
inv = a.package_inventory([{"Name": "/web", "Config": {"Image": "nginx:1.25"}, "GraphDriver": {"Data": {"MergedDir": root}}},
                           {"Name": "/gone", "GraphDriver": {"Data": {"MergedDir": "/nonexistent"}}}])
assert [c["container"] for c in inv["containers"]] == ["web"] and inv["containers"][0]["image"] == "nginx:1.25"

# ── Phase C: authentication events ──
here = os.path.dirname(os.path.abspath(sys.argv[0]))
now = time.mktime((2026, 11, 29, 0, 0, 0, 0, 0, -1))
p = a.AuthParser("web1", now)
for line in read(os.path.join(here, "auth.log")).splitlines(True):
    p.feed(line)
events = p.finish()
types = [e["type"] for e in events]
assert types.count("authentication_failed") == 13, types  # 10 + invalid pair counted once + admin + root
assert types.count("authentication_success") == 2
assert {"sudo_command", "sudo_auth_failed", "sudo_denied"} <= set(types)
text = json.dumps(events)
# Masking: no mistyped password, no sudo command line, no raw line.
assert "Hunter2" not in text and "S3cret" not in text and "/etc/shadow" not in text and "ssh2" not in text, text
hunter = [e for e in events if e.get("sourceIp") == "198.51.100.9"]
assert len(hunter) == 2 and all(e["user"].startswith("inconnu:") for e in hunter)
assert len({e["user"] for e in hunter}) == 2
deploy = [e for e in events if e.get("user") == "deploy"]
assert len(deploy) == 11 and all(e["sourceIp"] == "203.0.113.7" and e["host"] == "web1" for e in deploy)
assert deploy[0]["timestamp"].startswith("2026-11-28T10:00:00")
assert any(e.get("sourceIp") == "2001:db8::5" and e["timestamp"] == "2026-11-28T10:06:00.123456+00:00" for e in events)
# A December line read in January belongs to the previous year.
jan = a.AuthParser("h", time.mktime((2027, 1, 2, 0, 0, 0, 0, 0, -1)))
jan.feed("Dec 31 23:59:00 h sshd[1]: Accepted publickey for ana from 192.0.2.1 port 1 ssh2")
assert jan.finish()[0]["timestamp"].startswith("2026-12-31T23:59:00")

assert a.parse_fail2ban_line("2026-11-28 10:02:10,123 fail2ban.actions        [801]: NOTICE  [sshd] Ban 198.51.100.9", "h")["type"] == "ip_banned"
assert a.parse_fail2ban_line("2026-11-28 10:12:11,000 fail2ban.filter [801]: INFO [sshd] Found 198.51.100.9", "h") is None

# Incremental: offsets, partial last line, rotation, cap.
d = tempfile.mkdtemp()
log = os.path.join(d, "auth.log")
f2b = os.path.join(d, "fail2ban.log")
write(f2b, read(os.path.join(here, "fail2ban.log")))
write(log, "Nov 28 10:00:00 h sshd[1]: Failed password for ana from 192.0.2.1 port 1 ssh2\n"
                     "Nov 28 10:00:01 h sshd[2]: Failed password for ana from 192.0.2.1 port 2 ssh2\nNov 28 10:00")
ev1, st1 = a.collect_auth_events({}, "h", auth_logs=(log,), fail2ban_log=f2b, now=now)
assert len([e for e in ev1 if e["source"] == "sshd"]) == 2 and len([e for e in ev1 if e["source"] == "fail2ban"]) == 2
write(log, ":02 h sshd[3]: Accepted password for ana from 192.0.2.1 port 3 ssh2\n", "a")
ev2, st2 = a.collect_auth_events(st1, "h", auth_logs=(log,), fail2ban_log=f2b, now=now)
assert [e["type"] for e in ev2] == ["authentication_success"], ev2  # nothing read twice
os.replace(log, log + ".1")
write(log, "Nov 28 11:00:00 h sshd[4]: Failed password for bob from 192.0.2.2 port 4 ssh2\n")
ev3, _ = a.collect_auth_events(st2, "h", auth_logs=(log,), fail2ban_log=f2b, now=now)
assert [e["user"] for e in ev3] == ["bob"], ev3  # rotated: restart at 0
many, _ = a.collect_auth_events({}, "h", auth_logs=(os.path.join(here, "auth.log"),), fail2ban_log=f2b, max_events=5, now=now)
assert len(many) == 5 and many[-1]["type"] == "ip_unbanned"  # capped, most recent kept
a.save_state(os.path.join(d, "s", "state.json"), st2)
assert a.load_state(os.path.join(d, "s", "state.json")) == json.loads(json.dumps(st2))
assert a.load_state(os.path.join(d, "missing.json")) == {}
print("agent logs ok")
