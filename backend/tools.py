"""WHM tools executed over SSH. Every command is built from validated args only.
READ tools run automatically; WRITE tools require user confirmation."""
from __future__ import annotations
import re
import shlex
import paramiko
import os

_USER = re.compile(r"^[a-z][a-z0-9]{0,15}$")
_DOMAIN = re.compile(r"^(?=.{1,253}$)([a-z0-9-]+\.)+[a-z]{2,}$")
_IP = re.compile(r"^\d{1,3}(\.\d{1,3}){3}$")
_PKG = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_EMAIL = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_PASS = re.compile(r"^.{12,128}$")

SERVICES = {"httpd": "httpd", "exim": "exim", "mysql": "mysql", "named": "named",
            "dovecot": "dovecot", "cpanel": "cpsrvd", "sshd": "sshd", "csf": "lfd"}
LOGS = {
    "apache_error": "/usr/local/apache/logs/error_log",
    "apache_access": "/usr/local/apache/logs/access_log",
    "exim_main": "/var/log/exim_mainlog",
    "exim_reject": "/var/log/exim_rejectlog",
    "mysql": "/var/lib/mysql/mysqld.log",
    "messages": "/var/log/messages",
    "secure": "/var/log/secure",
    "cpanel_error": "/usr/local/cpanel/logs/error_log",
    "lfd": "/var/log/lfd.log",
}


def _v(rx, val, name):
    val = str(val)
    if not rx.match(val):
        raise ValueError(f"invalid {name}: {val!r}")
    return val


def run_ssh(cmd: str, timeout=60) -> str:
    c = paramiko.SSHClient()
    c.load_system_host_keys()
    c.set_missing_host_key_policy(paramiko.RejectPolicy())  # add host to known_hosts first
    kw = dict(hostname=os.environ.get("SSH_HOST", "127.0.0.1"),
              port=int(os.environ.get("SSH_PORT", 22)),
              username=os.environ.get("SSH_USER", "root"), timeout=15)
    if os.environ.get("SSH_KEY"):
        kw["key_filename"] = os.environ["SSH_KEY"]
    c.connect(**kw)
    try:
        _, out, err = c.exec_command(cmd, timeout=timeout)
        data = (out.read() + err.read()).decode(errors="replace")
        if len(data) > 8000:
            return "[TRUNCATED: output exceeded 8000 chars; use a narrower search/filter]\n" + data[-8000:]
        return data
    finally:
        c.close()


# ---- command builders: name -> (needs_confirm, builder(args)->cmd) ----
def _whm(fn, **p):
    parts = ["whmapi1", fn, "--output=json"] + [f"{k}={shlex.quote(str(v))}" for k, v in p.items()]
    return " ".join(parts)


def _grep(a):
    path = LOGS[a["log"]]
    n = max(1, min(int(a.get("lines", 100)), 500))
    cmd = f"tail -n {n} {path}"
    if a.get("filter"):
        cmd += f" | grep -i -F -- {shlex.quote(a['filter'])}"
    return cmd


def _list_accts(a):
    if a.get("search"):
        st = a.get("searchtype", "domain")
        if st not in ("domain", "user", "owner", "package", "ip"):
            st = "domain"
        return _whm("listaccts", searchtype=st, search=a["search"])
    return _whm("listaccts")


def _domain_owner(a):
    dom = _v(_DOMAIN, a["domain"].lower(), "domain")
    return (f"u=$(/scripts/whoowns {shlex.quote(dom)}); "
            f"if [ -n \"$u\" ]; then echo \"whoowns=$u\"; whmapi1 accountsummary user=\"$u\" --output=json; "
            f"else echo 'NOT_FOUND_IN_WHOOWNS'; whmapi1 listaccts searchtype=domain search={shlex.quote(dom)} --output=json; fi")


TOOLS = {
    # ---------- READ ----------
    "list_accounts": (False, _list_accts),
    "find_domain_owner": (False, _domain_owner),
    "disk_usage": (False, lambda a: "df -h; echo; df -i"),
    "load_and_memory": (False, lambda a: "uptime; free -m; ps aux --sort=-%cpu | head -n 11"),
    "service_status": (False, lambda a: _whm("servicestatus")),
    "read_log": (False, _grep),
    "ssl_status": (False, lambda a: _whm("fetch_ssl_vhosts")),
    "check_ip_blocked": (False, lambda a: f"csf -g {_v(_IP, a['ip'], 'ip')}"),
    "mail_queue_count": (False, lambda a: "exim -bpc"),
    # ---------- WRITE (confirm) ----------
    "create_account": (True, lambda a: _whm(
        "createacct", username=_v(_USER, a["username"], "username"),
        domain=_v(_DOMAIN, a["domain"], "domain"),
        password=_v(_PASS, a["password"], "password (min 12 chars)"),
        plan=_v(_PKG, a["package"], "package"),
        contactemail=_v(_EMAIL, a["email"], "email"))),
    "create_reseller": (True, lambda a: _whm(
        "createacct", username=_v(_USER, a["username"], "username"),
        domain=_v(_DOMAIN, a["domain"], "domain"),
        password=_v(_PASS, a["password"], "password (min 12 chars)"),
        plan=_v(_PKG, a["package"], "package"),
        contactemail=_v(_EMAIL, a["email"], "email"))
        + " && " + _whm("setupreseller", user=a["username"], makeowner=1)),
    "suspend_account": (True, lambda a: _whm("suspendacct", user=_v(_USER, a["username"], "username"),
                                             reason=a.get("reason", "suspended by admin"))),
    "unsuspend_account": (True, lambda a: _whm("unsuspendacct", user=_v(_USER, a["username"], "username"))),
    "change_package": (True, lambda a: _whm("changepackage", user=_v(_USER, a["username"], "username"),
                                            pkg=_v(_PKG, a["package"], "package"))),
    "restart_service": (True, lambda a: f"/scripts/restartsrv_{SERVICES[a['service']]}"),
    "clear_mail_queue": (True, lambda a: "exipick -i | xargs -r exim -Mrm"),
    "unblock_ip": (True, lambda a: f"csf -dr {_v(_IP, a['ip'], 'ip')}"),
    "renew_autossl": (True, lambda a: f"/usr/local/cpanel/bin/autossl_check --user={_v(_USER, a['username'], 'username')}"),
    "run_ssh_command": (True, lambda a: a["command"].strip()),
}


def preview(name: str, args: dict) -> str:
    """Return a safe human-readable command preview (masking passwords) for approval UI."""
    if name not in TOOLS:
        return f"unknown tool: {name}"
    try:
        safe = {k: ("********" if k == "password" else v) for k, v in args.items()}
        return TOOLS[name][1](safe)
    except Exception as e:
        return f"{name}({args}) [validation error: {e}]"


def execute(name: str, args: dict) -> str:
    if name not in TOOLS:
        return f"unknown tool {name}"
    try:
        if name == "restart_service" and args.get("service") not in SERVICES:
            return f"service must be one of {list(SERVICES)}"
        if name == "read_log" and args.get("log") not in LOGS:
            return f"log must be one of {list(LOGS)}"
        return run_ssh(TOOLS[name][1](args))
    except Exception as e:  # validation or SSH errors go back to the model
        return f"ERROR: {e}"


_MUTATING_CMDS = {
    "rm", "rmdir", "mv", "cp", "chmod", "chown", "chgrp", "mkdir", "touch", "ln", "dd",
    "truncate", "shred", "mkfs", "tee", "install", "kill", "pkill", "killall", "reboot",
    "shutdown", "poweroff", "halt", "init", "useradd", "userdel", "usermod", "groupadd",
    "groupdel", "passwd", "chpasswd", "apt", "apt-get", "yum", "dnf", "rpm", "dpkg",
    "pip", "pip3", "npm", "yarn", "pnpm", "composer", "exipick", "su", "sudo",
}
_READONLY_WHM_FUNCS = {
    "listaccts", "accountsummary", "servicestatus", "fetch_ssl_vhosts", "version",
    "gethostname", "loadavg", "systemloadavg", "listpkgs", "listresellers", "myprivs",
    "get_domain_info", "domainuserdata", "applist", "installed_versions", "resellerstats",
}
_WRITE_PY_RE = re.compile(
    r"(?:\bopen\s*\([^)]*['\"][wax+]|"
    r"\b(?:os\.remove|os\.unlink|os\.rename|os\.replace|os\.mkdir|os\.makedirs|os\.rmdir|os\.chmod|os\.chown|os\.system)|"
    r"\bshutil\.(?:rmtree|move|copy|copy2|copyfile)|"
    r"\.(?:write_text|write_bytes|unlink|rmdir|mkdir)\s*\(|"
    r"\b(?:killacct|removeacct|suspendacct|unsuspendacct|createacct|changepackage|modifyacct|restartsrv)\b)",
    re.I,
)


def _split_shell_segments(cmd: str) -> list[str] | None:
    """Split shell command on |, ||, &&, ; outside quotes. Returns None on unclosed quotes."""
    segs, buf, quote = [], [], None
    i, n = 0, len(cmd)
    while i < n:
        ch = cmd[i]
        if quote:
            if ch == "\\" and quote == '"' and i + 1 < n:
                buf.append(cmd[i:i + 2]); i += 2; continue
            if ch == quote:
                quote = None
            buf.append(ch); i += 1
        else:
            if ch in ("'", '"'):
                quote = ch; buf.append(ch); i += 1
            elif cmd[i:i + 2] in ("||", "&&"):
                segs.append("".join(buf).strip()); buf = []; i += 2
            elif ch in ("|", ";"):
                segs.append("".join(buf).strip()); buf = []; i += 1
            else:
                buf.append(ch); i += 1
    if quote is not None:
        return None
    segs.append("".join(buf).strip())
    return [s for s in segs if s]


def is_readonly_ssh_command(cmd: str) -> bool:
    """Return True if cmd is a read-only diagnostic command with no server/file/account mutation."""
    if not cmd or not cmd.strip():
        return False

    # Allow harmless /dev/null or 2>&1 redirections, reject all other > or >>
    cleaned = re.sub(r"(?:&|1|2)?\s*>{1,2}\s*(?:/dev/null|&1)\b", "", cmd)
    if ">" in cleaned:
        return False

    # Check inline python/perl scripts for any write/delete/mutating operations
    if re.search(r"\b(?:python3?|perl)\s+-[ce]\b", cleaned):
        if _WRITE_PY_RE.search(cleaned):
            return False
        # Still check whmapi1 calls inside inline scripts if any
        for m in re.finditer(r"""whmapi1['",\s]+([a-zA-Z0-9_]+)""", cleaned):
            fn = m.group(1).lower()
            if fn not in _READONLY_WHM_FUNCS and not fn.startswith(("list", "get", "fetch", "show", "lookup")):
                return False
        return True

    # Reject newlines for non-inline-script shell commands unless just trailing whitespace
    if "\n" in cleaned.strip() or "\r" in cleaned.strip():
        return False

    segs = _split_shell_segments(cleaned)
    if not segs:
        return False

    for seg in segs:
        try:
            tokens = shlex.split(seg)
        except ValueError:
            return False
        if not tokens:
            continue
        base = os.path.basename(tokens[0])
        rest = tokens[1:]

        if base in _MUTATING_CMDS:
            return False
        if base.startswith("restartsrv") or base in ("killacct", "suspendacct", "unsuspendacct", "wwwacct"):
            return False
        if base == "find" and any(t in ("-delete", "-exec", "-execdir", "-ok", "-okdir", "-fprint", "-fprintf") for t in rest):
            return False
        if base == "sed" and any(t == "-i" or t.startswith("-i") or t.startswith("--in-place") for t in rest):
            return False
        if base == "awk" and any("system(" in t for t in rest):
            return False
        if base == "systemctl" and (not rest or rest[0] not in ("status", "is-active", "is-enabled", "list-units", "list-unit-files", "show")):
            return False
        if base == "service" and (len(rest) < 2 or rest[1] != "status"):
            return False
        if base == "whmapi1":
            if not rest:
                return False
            fn = rest[0].lower()
            if fn not in _READONLY_WHM_FUNCS and not fn.startswith(("list", "get", "fetch", "show", "lookup")):
                return False
        if base == "exim" and (not rest or rest[0] not in ("-bpc", "-bp", "-bpr", "-bt", "-bV", "-Mvh", "-Mvb", "-Mvl")):
            return False
        if base == "csf" and (not rest or rest[0] not in ("-g", "-l", "-v")):
            return False
        if base in ("iptables", "ip6tables") and (not rest or not any(t in ("-L", "-S", "--list", "--list-rules") for t in rest)):
            return False
        if base == "crontab" and (not rest or rest[0] != "-l"):
            return False
        if base == "pm2" and (not rest or rest[0] not in ("list", "ls", "status", "jlist", "show", "info", "describe", "logs")):
            return False
        if base == "docker" and (not rest or rest[0] not in ("ps", "images", "logs", "inspect", "version", "info")):
            return False
        if base == "curl" and any(t in ("-X", "--request", "-d", "--data", "--data-raw", "-F", "--form", "-o", "--output", "-O") for t in rest):
            return False
        if base == "wget" and "-O-" not in "".join(rest) and "--spider" not in rest:
            return False
        if base == "git" and (not rest or rest[0] not in ("status", "log", "diff", "branch", "remote", "rev-parse", "show")):
            return False
        if base == "fdisk" and "-l" not in rest:
            return False

    return True


def needs_confirm(name: str, args: dict | None = None) -> bool:
    if name == "run_ssh_command" and args and is_readonly_ssh_command(args.get("command", "")):
        return False
    return TOOLS.get(name, (True,))[0]


def _decl(name, desc, props, required):
    return {"name": name, "description": desc,
            "parameters": {"type": "object", "properties": {k: {"type": "string", "description": d} for k, d in props.items()},
                           "required": required}}


_acct = {"username": "cPanel username (lowercase, <=16 chars)", "domain": "primary domain",
         "password": "strong password, 12+ chars", "package": "WHM package name", "email": "contact email"}
DECLARATIONS = [
    _decl("list_accounts", "List or search cPanel accounts. Always pass search when looking for a specific domain/user/owner on large servers.",
          {"search": "optional search string (e.g. domain or username)", "searchtype": "optional: domain, user, owner, package, or ip"}, []),
    _decl("find_domain_owner", "Find the cPanel account, owner/reseller, and summary for any domain (primary, addon, parked, or subdomain).",
          {"domain": "domain name to look up"}, ["domain"]),
    _decl("disk_usage", "Disk and inode usage.", {}, []),
    _decl("load_and_memory", "Load average, memory, top CPU processes.", {}, []),
    _decl("service_status", "Status of WHM services.", {}, []),
    _decl("read_log", f"Tail a log. log in {list(LOGS)}", {"log": "log key", "lines": "number of lines (max 500)", "filter": "optional fixed-string filter"}, ["log"]),
    _decl("ssl_status", "SSL status for all vhosts.", {}, []),
    _decl("check_ip_blocked", "Check if an IP is blocked in CSF.", {"ip": "IPv4"}, ["ip"]),
    _decl("mail_queue_count", "Number of messages in the exim queue.", {}, []),
    _decl("create_account", "Create a cPanel account (needs confirmation).", _acct, list(_acct)),
    _decl("create_reseller", "Create an account and make it a reseller (needs confirmation).", _acct, list(_acct)),
    _decl("suspend_account", "Suspend an account (needs confirmation).", {"username": "user", "reason": "reason"}, ["username"]),
    _decl("unsuspend_account", "Unsuspend an account (needs confirmation).", {"username": "user"}, ["username"]),
    _decl("change_package", "Change an account's package (needs confirmation).", {"username": "user", "package": "package"}, ["username", "package"]),
    _decl("restart_service", f"Restart a service, one of {list(SERVICES)} (needs confirmation).", {"service": "service key"}, ["service"]),
    _decl("clear_mail_queue", "Delete ALL queued mail (needs confirmation).", {}, []),
    _decl("unblock_ip", "Remove an IP from CSF deny list (needs confirmation).", {"ip": "IPv4"}, ["ip"]),
    _decl("renew_autossl", "Run AutoSSL check for a user (needs confirmation).", {"username": "user"}, ["username"]),
    _decl("run_ssh_command", "Run a custom SSH shell command on the server for advanced diagnostics or fixes (read-only checks run automatically; modifying/risky commands require admin approval).",
          {"command": "exact bash command to run", "reason": "brief explanation of why and its server impact"}, ["command", "reason"]),
]
