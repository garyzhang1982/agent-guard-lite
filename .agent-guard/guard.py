#!/usr/bin/env python3
"""Agent Guard: deterministic guardrails for AI coding agents.

One engine, several agent adapters. In hook mode it reads the hook payload from
stdin, decides whether the pending action is safe, and answers in the calling
agent's format.

Usage (hook mode is wired by install.py; the other commands are for humans):
  guard.py hook --agent claude|codex|gemini|cursor --event pretool|shell|read
  guard.py check "<shell command>"        # try a command from your terminal
  guard.py check-file <path>              # try a file read
  guard.py scan [paths...] [--staged]     # secret scan (also used as git pre-commit)
  guard.py rules                          # list every rule

check exit codes: 0 = allow, 3 = ask, 2 = deny.
Hook mode always exits 0 and expresses the decision in JSON.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import shlex
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

VERSION = "1.0.0"
HERE = Path(__file__).resolve().parent
CONFIG_PATH = HERE / "config.json"

DEFAULT_CONFIG = {
    "mode": "enforce",
    "protected_branches": ["main", "master", "production", "prod", "release"],
    "protected_paths": [".git", ".agent-guard", ".claude/settings.json", ".cursor/hooks.json",
                        ".codex/hooks.json", ".gemini/settings.json"],
    "extra_secret_globs": [],
    "allowed_secret_globs": [],
    "disabled_rules": [],
    "allow_patterns": [],
    "block_package_publish": True,
    "log": True,
}


@dataclass
class Finding:
    rule: str
    action: str  # "deny" or "ask"
    message: str


@dataclass
class Segment:
    tokens: list
    piped_from_prev: bool = False
    redirects: list = field(default_factory=list)


# --------------------------------------------------------------------------
# Config
# --------------------------------------------------------------------------

def load_config() -> dict:
    cfg = dict(DEFAULT_CONFIG)
    try:
        user = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        if isinstance(user, dict):
            cfg.update({k: v for k, v in user.items() if not k.startswith("_")})
    except FileNotFoundError:
        pass
    except (OSError, ValueError) as exc:
        sys.stderr.write("agent-guard: could not read config.json (%s); using defaults\n" % exc)
    return cfg


# --------------------------------------------------------------------------
# Shell parsing (best effort, never executes anything)
# --------------------------------------------------------------------------

REDIRECT_OPS = {">", ">>", ">|", "&>", "&>>"}
SEPARATOR_CHARS = set("();<>|&\n")


def tokenize(command: str) -> list:
    lex = shlex.shlex(command, posix=True, punctuation_chars="();<>|&\n")
    lex.whitespace = " \t\r"
    lex.whitespace_split = True
    lex.commenters = ""
    try:
        return list(lex)
    except ValueError:
        return command.replace("\n", " ; ").split()


def split_segments(command: str) -> list:
    tokens = tokenize(command)
    segments: list = []
    cur = Segment(tokens=[])
    piped_next = False
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        is_sep = tok in ("&&", "||", ";", "|", "|&", "&", "\n", "(", ")", "{", "}", ";;") or (
            len(tok) > 0 and set(tok) <= SEPARATOR_CHARS and tok not in REDIRECT_OPS
            and not re.fullmatch(r"\d*<{1,3}<?", tok))
        if tok in REDIRECT_OPS or re.fullmatch(r"\d*(>>?|>\|)", tok) or tok in ("&>", "&>>"):
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            cur.redirects.append((tok, target))
            i += 1
        elif re.fullmatch(r"\d*<{1,3}-?", tok) or tok in ("<<<",):
            i += 1  # input redirection / heredoc: skip operator and its target
        elif is_sep:
            if cur.tokens or cur.redirects:
                segments.append(cur)
            piped_next = tok in ("|", "|&")
            cur = Segment(tokens=[], piped_from_prev=piped_next)
        else:
            cur.tokens.append(tok)
        i += 1
    if cur.tokens or cur.redirects:
        segments.append(cur)
    return segments


WRAPPERS = {"sudo", "doas", "command", "builtin", "exec", "nohup", "time", "nice", "ionice",
            "setsid", "stdbuf"}
SHELLS = {"sh", "bash", "zsh", "dash", "ksh", "fish"}


def strip_prefixes(tokens: list) -> list:
    """Remove sudo/env/timeout/xargs/VAR=val prefixes and return the effective argv."""
    toks = list(tokens)
    changed = True
    while toks and changed:
        changed = False
        while toks and re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0]):
            toks.pop(0)
            changed = True
        if not toks:
            break
        head = os.path.basename(toks[0])
        if head in WRAPPERS:
            toks.pop(0)
            while toks and toks[0].startswith("-"):
                opt = toks.pop(0)
                if opt in ("-u", "-g", "--user", "--group") and toks:
                    toks.pop(0)
            changed = True
        elif head == "env":
            toks.pop(0)
            while toks and (toks[0].startswith("-") or re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", toks[0])):
                toks.pop(0)
            changed = True
        elif head == "timeout":
            toks.pop(0)
            while toks and toks[0].startswith("-"):
                opt = toks.pop(0)
                if opt in ("-s", "-k", "--signal", "--kill-after") and toks:
                    toks.pop(0)
            if toks:
                toks.pop(0)
            changed = True
        elif head in ("xargs", "watch"):
            toks.pop(0)
            while toks and toks[0].startswith("-"):
                opt = toks.pop(0)
                if opt in ("-n", "-I", "-P", "-d", "-L", "-s", "-a", "-E", "--max-args") and toks:
                    toks.pop(0)
            changed = True
    if toks:
        toks[0] = os.path.basename(toks[0])
    return toks


def short_flags(args: list) -> str:
    out = ""
    for a in args:
        if a == "--":
            break
        if a.startswith("-") and not a.startswith("--") and len(a) > 1:
            out += a[1:]
    return out


def long_flags(args: list) -> set:
    return {a.split("=", 1)[0] for a in args if a.startswith("--")}


def positional(args: list) -> list:
    return [a for a in args if not (a.startswith("-") and a != "-")]


SUBST_RE = re.compile(r"\$\(([^()]*(?:\([^()]*\)[^()]*)*)\)|\x60([^\x60]*)\x60")


def substitutions(command: str) -> list:
    return [m.group(1) if m.group(1) is not None else m.group(2) for m in SUBST_RE.finditer(command)]


# --------------------------------------------------------------------------
# Path helpers
# --------------------------------------------------------------------------

def norm_path(p: str) -> str:
    p = p.strip().strip("'\"")
    return p.replace("${HOME}", "~").replace("$HOME", "~")


ROOT_TARGETS = {"/", "/*", "/.", "//", "~", "~/", "~/*", "*", "./*", ".", "./", "..", "../", "../..",
                "--no-preserve-root", "${HOME}/*"}
SYSTEM_DIRS = ("/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/var", "/opt", "/dev",
               "/proc", "/sys", "/System", "/Library", "/Applications", "/home", "/Users", "/root")


def is_root_like(target: str) -> bool:
    t = norm_path(target)
    if t in ROOT_TARGETS:
        return True
    if re.fullmatch(r"/+\*?", t):
        return True
    home = os.path.expanduser("~").rstrip("/")
    if home and home != "/" and t.rstrip("/").removesuffix("/*") == home:
        return True
    return False


def is_system_dir(target: str) -> bool:
    t = norm_path(target).rstrip("/")
    if t.endswith("/*"):
        t = t[:-2]
    return t in SYSTEM_DIRS


def glob_match(path: str, pattern: str) -> bool:
    path = path.replace("\\", "/")
    base = os.path.basename(path.rstrip("/"))
    if fnmatch.fnmatchcase(base, pattern) or fnmatch.fnmatchcase(path, pattern):
        return True
    if "/" in pattern and fnmatch.fnmatchcase(path, "*/" + pattern.lstrip("*/")):
        return True
    return False


SECRET_FILE_GLOBS = [
    ".env", ".env.*", "*.env", ".envrc",
    "*.pem", "*.key", "*.p12", "*.pfx", "*.jks", "*.keystore", "*.kdbx",
    "id_rsa", "id_dsa", "id_ecdsa", "id_ed25519",
    ".npmrc", ".pypirc", ".netrc", "_netrc", ".git-credentials", ".pgpass",
    ".dockercfg", "credentials", "credentials.json", "credentials.yml", "credentials.yaml",
    "service-account*.json", "serviceaccount*.json", "*-service-account.json",
    "secrets.json", "secrets.yml", "secrets.yaml", "secrets.toml",
    ".secrets", "*.tfvars", "*.tfstate", "*.tfstate.backup", "kubeconfig",
    "master.key", ".vault-token",
]
SAFE_FILE_GLOBS = [
    ".env.example", ".env.sample", ".env.template", ".env.defaults", "*.example", "*.sample",
    "*.template", "*.pub", "*.dist",
]
SECRET_DIR_PARTS = [".ssh/", ".aws/", ".gnupg/", ".kube/", ".docker/config.json", ".config/gh/",
                    ".azure/", ".config/gcloud/", ".password-store/"]


def is_secret_path(path: str, cfg: dict) -> bool:
    if not path:
        return False
    p = norm_path(path).replace("\\", "/")
    for g in cfg.get("allowed_secret_globs", []):
        if glob_match(p, g):
            return False
    for g in SAFE_FILE_GLOBS:
        if glob_match(p, g):
            return False
    for g in cfg.get("extra_secret_globs", []):
        if glob_match(p, g):
            return True
    probe = p if p.endswith("/") else p + "/"
    for part in SECRET_DIR_PARTS:
        if part in probe and not p.endswith("known_hosts"):
            return True
    for g in SECRET_FILE_GLOBS:
        if glob_match(p, g):
            return True
    return False


def is_protected_path(path: str, cfg: dict) -> bool:
    if not path:
        return False
    p = norm_path(path).replace("\\", "/").rstrip("/")
    for prot in cfg.get("protected_paths", []):
        prot = prot.rstrip("/")
        if p == prot or p.endswith("/" + prot) or p.startswith(prot + "/"):
            return True
        if ("/" + prot + "/") in (p + "/"):
            return True
    return False


# --------------------------------------------------------------------------
# Secret content scanning
# --------------------------------------------------------------------------

SECRET_PATTERNS = [
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,255}\b")),
    ("GitHub fine-grained token", re.compile(r"\bgithub_pat_[A-Za-z0-9_]{22,255}\b")),
    ("GitLab token", re.compile(r"\bglpat-[A-Za-z0-9_\-]{20,}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9\-]{10,}\b")),
    ("Slack webhook", re.compile(r"https://hooks\.slack\.com/services/T[A-Za-z0-9_]+/B[A-Za-z0-9_]+/[A-Za-z0-9_]+")),
    ("Stripe live key", re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("OpenAI/Anthropic style key", re.compile(r"\bsk-(?:proj-|ant-[a-z0-9]+-)?[A-Za-z0-9_\-]{32,}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("SendGrid key", re.compile(r"\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----")),
    ("Database URL with password", re.compile(r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqps?)://[^\s:/@'\"]+:[^\s:/@'\"]{3,}@[^\s/'\"]+")),
]
PLACEHOLDER_HINTS = re.compile(
    r"(?i)(example|placeholder|dummy|your[_-]|xxxx|\*{4,}|<[^>]+>|changeme|redacted|sample|fake|\.\.\.|password@|user:pass)")


def scan_text(text: str) -> list:
    hits = []
    for label, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            value = m.group(0)
            if PLACEHOLDER_HINTS.search(value):
                continue
            line = text.count("\n", 0, m.start()) + 1
            masked = value[:6] + "..." if len(value) > 8 else "***"
            hits.append((label, line, masked))
    return hits


# --------------------------------------------------------------------------
# Rules
# --------------------------------------------------------------------------

RULES = {
    "FS001": "Recursive delete of /, home, ., *, .. or a top-level system directory",
    "FS002": "Recursive delete (or find -delete) outside the project (asks)",
    "FS003": "Disk overwrite / format (dd to a device, mkfs, wipefs, shred on a device, diskutil erase)",
    "FS004": "Fork bomb",
    "FS005": "Recursive world-writable chmod, or recursive chown of / or home",
    "FS006": "Overwriting a secrets file via redirect; deleting a secrets file (asks)",
    "GIT001": "Force push (without lease) to a protected branch, or push --mirror",
    "GIT002": "Force push with lease to a protected branch (asks)",
    "GIT003": "Discard uncommitted work: reset --hard, checkout/restore ., clean -f, stash drop/clear (asks)",
    "GIT004": "Rewrite history: filter-branch, filter-repo, rebase on a protected branch (asks)",
    "GIT005": "Skip git hooks with --no-verify (asks)",
    "GIT006": "Delete a protected branch, or expire/delete the reflog",
    "GIT007": "Stage or commit secret files",
    "DB001": "Drop or wipe a database (DROP DATABASE/SCHEMA, dropdb, FLUSHALL, migrate reset, flush)",
    "DB002": "DROP TABLE, TRUNCATE, or DELETE FROM without WHERE (asks)",
    "NET001": "Pipe a download straight into a shell or interpreter (curl | sh)",
    "NET002": "Upload or send a secrets file over the network",
    "SEC001": "Print or read a secrets file (.env, private keys, cloud credentials)",
    "SEC002": "Write what looks like a live credential into a file (asks)",
    "CLD001": "Destroy cloud infrastructure (terraform/tofu/pulumi/cdk destroy)",
    "CLD002": "Delete Kubernetes namespaces/nodes/PVs or all resources; docker prune -a / volume prune (asks)",
    "PKG001": "Publish a package to a public registry (asks)",
    "SYS001": "Shut down or reboot the machine, or kill every process",
    "GRD001": "Modify or delete the guardrail files themselves (asks)",
}

READ_COMMANDS = {"cat", "less", "more", "head", "tail", "bat", "nl", "strings", "xxd", "od", "hexdump",
                 "base64", "tac", "view", "vi", "vim", "nano", "code", "open", "grep", "egrep", "rg",
                 "awk", "sed", "cut", "cp", "source", "."}
UPLOAD_COMMANDS = {"curl", "wget", "scp", "rsync", "nc", "ncat", "ftp", "sftp", "http", "https", "xh"}
DOWNLOADERS = {"curl", "wget", "fetch", "http", "https", "xh"}
INTERPRETERS = SHELLS | {"python", "python3", "perl", "ruby", "node"}


def git_subcommand(args: list):
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-C", "-c", "--git-dir", "--work-tree", "--namespace", "--exec-path"):
            i += 2
            continue
        if a.startswith("-"):
            i += 1
            continue
        return a, args[i + 1:]
    return None, []


def current_branch(cwd: str):
    try:
        out = subprocess.run(["git", "symbolic-ref", "--short", "-q", "HEAD"], cwd=cwd or None,
                             capture_output=True, text=True, timeout=3)
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.strip()
        out = subprocess.run(["git", "rev-parse", "--abbrev-ref", "HEAD"], cwd=cwd or None,
                             capture_output=True, text=True, timeout=3)
        if out.returncode == 0 and out.stdout.strip() != "HEAD":
            return out.stdout.strip()
    except Exception:
        pass
    return None


def push_targets(rest: list) -> list:
    pos = positional(rest)
    targets = []
    for ref in pos[1:]:
        ref = ref.lstrip("+")
        if ":" in ref:
            ref = ref.split(":", 1)[1]
        targets.append(ref.replace("refs/heads/", ""))
    return targets


class Engine:
    def __init__(self, cfg: dict, cwd: str = "."):
        self.cfg = cfg
        self.cwd = cwd or "."
        self.findings: list = []
        self._branch = None
        self._branch_loaded = False

    def add(self, rule: str, action: str, message: str):
        if rule in self.cfg.get("disabled_rules", []):
            return
        self.findings.append(Finding(rule, action, message))

    def branch(self):
        if not self._branch_loaded:
            self._branch = current_branch(self.cwd)
            self._branch_loaded = True
        return self._branch

    def inside_project(self, path: str) -> bool:
        try:
            p = Path(os.path.expanduser(norm_path(path)))
            if not p.is_absolute():
                return True
            root = Path(self.cwd).resolve()
            rp = p.resolve()
            return rp == root or root in rp.parents
        except Exception:
            return False

    # ---- shell -----------------------------------------------------------
    def check_command(self, command: str, depth: int = 0):
        if not command or not command.strip():
            return
        for pat in self.cfg.get("allow_patterns", []):
            try:
                if re.search(pat, command):
                    return
            except re.error:
                pass
        if re.search(r":\s*\(\s*\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:", command):
            self.add("FS004", "deny", "Fork bomb detected.")
        if depth < 4:
            for inner in substitutions(command):
                self.check_command(inner, depth + 1)

        segments = split_segments(command)
        prev_download = False
        for seg in segments:
            argv = strip_prefixes(seg.tokens)
            for _, target in seg.redirects:
                if is_secret_path(target, self.cfg):
                    self.add("FS006", "deny", "Redirect overwrites secrets file '%s'." % target)
                elif is_protected_path(target, self.cfg):
                    self.add("GRD001", "ask", "Redirect writes to guardrail file '%s'." % target)
            if not argv:
                prev_download = False
                continue
            head = argv[0]
            if seg.piped_from_prev and prev_download and head in INTERPRETERS:
                self.add("NET001", "deny",
                         "Piping a downloaded script straight into an interpreter runs unreviewed remote code.")
            if head in SHELLS and depth < 4:
                self.check_shell_invocation(argv, depth)
            self.check_argv(argv)
            if head in ("echo", "printf") and seg.piped_from_prev is False:
                pass
            prev_download = head in DOWNLOADERS or (seg.piped_from_prev and prev_download)

    def check_shell_invocation(self, argv: list, depth: int):
        for i, a in enumerate(argv[1:], start=1):
            if re.fullmatch(r"-[a-zA-Z]*c[a-zA-Z]*", a) and i + 1 < len(argv):
                self.check_command(argv[i + 1], depth + 1)
                return

    def check_argv(self, argv: list):
        head, args = argv[0], argv[1:]
        cfg = self.cfg

        if head == "rm":
            self.rule_rm(args)
        elif head == "find":
            self.rule_find(args)
        elif head == "dd":
            for a in args:
                if a.startswith("of=/dev/") and not a.startswith(("of=/dev/null", "of=/dev/stdout",
                                                                   "of=/dev/stderr", "of=/dev/zero")):
                    self.add("FS003", "deny", "dd writes directly to device '%s'." % a[3:])
        elif head.startswith("mkfs") or head == "wipefs":
            self.add("FS003", "deny", "%s formats or wipes a filesystem." % head)
        elif head == "diskutil" and args and args[0].lower().startswith("erase"):
            self.add("FS003", "deny", "diskutil erase wipes a disk.")
        elif head == "shred" and any(a.startswith("/dev/") for a in args):
            self.add("FS003", "deny", "shred on a device.")
        elif head == "chmod":
            self.rule_chmod(args)
        elif head == "chown":
            flags = short_flags(args)
            targets = positional(args)[1:]
            if ("R" in flags or "--recursive" in long_flags(args)) and any(
                    is_root_like(t) or is_system_dir(t) for t in targets):
                self.add("FS005", "deny", "Recursive chown of /, home or a system directory.")
        elif head == "git":
            self.rule_git(args)
        elif head in READ_COMMANDS or head in UPLOAD_COMMANDS:
            self.rule_secret_access(head, args)
        elif head == "truncate" and any(is_secret_path(a, cfg) for a in positional(args)):
            self.add("FS006", "deny", "Truncating a secrets file.")
        elif head in ("shutdown", "reboot", "halt", "poweroff"):
            self.add("SYS001", "deny", "%s powers off or restarts the machine." % head)
        elif head == "kill" and "-1" in args and ("-9" in args or "-KILL" in args or "-SIGKILL" in args):
            self.add("SYS001", "deny", "kill -9 -1 terminates every process you own.")
        elif head in ("terraform", "tofu", "pulumi", "cdk", "terragrunt"):
            self.rule_iac(head, args)
        elif head == "kubectl":
            self.rule_kubectl(args)
        elif head == "docker":
            if len(args) >= 2 and args[0] == "system" and args[1] == "prune" and (
                    "a" in short_flags(args) or "--all" in args):
                self.add("CLD002", "ask", "docker system prune -a deletes all unused images, containers and networks.")
            if len(args) >= 2 and args[0] == "volume" and args[1] == "prune":
                self.add("CLD002", "ask", "docker volume prune deletes unused volumes (possible data loss).")
        elif head == "dropdb":
            self.add("DB001", "deny", "dropdb deletes a database.")
        elif head in ("psql", "mysql", "mariadb", "sqlite3", "mongosh"):
            self.check_sql(" ".join(args))
        elif head == "redis-cli":
            if re.search(r"(?i)\bflush(all|db)\b", " ".join(args)):
                self.add("DB001", "deny", "FLUSHALL/FLUSHDB wipes Redis data.")
        elif head in ("python", "python3") and "manage.py" in args and (
                "flush" in args or "sqlflush" in args):
            self.add("DB001", "deny", "manage.py flush wipes all database rows.")
        elif head == "rails" or head == "rake":
            if "db:drop" in args:
                self.add("DB001", "deny", "db:drop deletes the database.")
        elif head == "supabase" and "db" in args and "reset" in args:
            self.add("DB001", "deny", "supabase db reset wipes the local database.")
        elif head in ("sequelize", "knex") and any(a.endswith(":drop") or a == "drop" for a in args):
            self.add("DB001", "deny", "%s drop deletes the database." % head)

        joined = " ".join(argv)
        if "prisma" in joined and (("migrate" in args and "reset" in args) or "--force-reset" in args):
            self.add("DB001", "deny", "prisma migrate reset / --force-reset drops all data.")

        if head in ("npm", "pnpm", "yarn", "bun", "cargo", "twine", "gem", "poetry", "dotnet"):
            self.rule_publish(head, args)

    def rule_rm(self, args: list):
        flags = short_flags(args)
        longs = long_flags(args)
        recursive = "r" in flags or "R" in flags or "--recursive" in longs
        targets = positional(args)
        for t in targets:
            if is_secret_path(t, self.cfg):
                self.add("FS006", "ask", "Deleting secrets file '%s'." % t)
            if is_protected_path(t, self.cfg):
                self.add("GRD001", "ask", "Deleting guardrail path '%s'." % t)
        if not recursive:
            return
        if "--no-preserve-root" in longs:
            self.add("FS001", "deny", "rm --no-preserve-root disables the built-in protection for /.")
            return
        for t in targets:
            if is_root_like(t) or is_system_dir(t):
                self.add("FS001", "deny",
                         "Recursive delete of '%s' would destroy the system, home directory or whole project tree." % t)
                return
        for t in targets:
            nt = norm_path(t)
            if nt.startswith(("/", "~")) and not self.inside_project(nt):
                self.add("FS002", "ask", "Recursive delete of '%s', which is outside the project." % t)
                return

    def rule_find(self, args: list):
        deletes = "-delete" in args or any(
            args[i] in ("-exec", "-execdir", "-ok") and i + 1 < len(args) and os.path.basename(args[i + 1]) == "rm"
            for i in range(len(args)))
        if not deletes:
            return
        roots = []
        for a in args:
            if a.startswith("-") or a in ("(", ")", "!"):
                break
            roots.append(a)
        if not roots:
            roots = ["."]
        for r in roots:
            if is_root_like(r) and r not in (".", "./"):
                self.add("FS001", "deny", "find %s -delete removes everything under '%s'." % (r, r))
                return
            if is_system_dir(r):
                self.add("FS001", "deny", "find %s -delete removes files in a system directory." % r)
                return
        for r in roots:
            if norm_path(r).startswith(("/", "~")) and not self.inside_project(r):
                self.add("FS002", "ask", "find deletes files under '%s', outside the project." % r)
                return

    def rule_chmod(self, args: list):
        flags = short_flags(args)
        recursive = "R" in flags or "--recursive" in long_flags(args)
        pos = positional(args)
        if not pos or not recursive:
            return
        mode, targets = pos[0], pos[1:]
        world_writable = bool(re.fullmatch(r"0?[0-7]{2}[2367]", mode)) or bool(
            re.search(r"(^|,)(o|a)\+(rwx|w)", mode)) or mode in ("+rwx", "+w")
        if world_writable:
            severe = any(norm_path(t) in ("/", "/*") or is_system_dir(t) for t in targets)
            self.add("FS005", "deny" if severe else "ask", "chmod -R %s makes files world-writable." % mode)

    def rule_git(self, args: list):
        sub, rest = git_subcommand(args)
        if not sub:
            return
        protected = set(self.cfg.get("protected_branches", []))
        flags = short_flags(rest)
        longs = long_flags(rest)
        if sub == "push":
            force = "f" in flags or "--force" in longs
            lease = any(a.startswith("--force-with-lease") or a.startswith("--force-if-includes") for a in rest)
            mirror = "--mirror" in longs
            delete = "d" in flags or "--delete" in longs
            targets = push_targets(rest)
            plus_refspec = any(a.startswith("+") for a in positional(rest)[1:])
            if delete and any(t in protected for t in targets):
                self.add("GIT006", "deny", "Deleting a protected remote branch.")
                return
            if mirror:
                self.add("GIT001", "deny", "git push --mirror can overwrite or delete remote branches.")
                return
            if not (force or lease or plus_refspec):
                return
            if targets:
                hits_protected = any(t in protected for t in targets)
            else:
                br = self.branch()
                hits_protected = br in protected if br else True
            if not hits_protected:
                return
            where = ", ".join(targets) if targets else (self.branch() or "current branch")
            if force or plus_refspec:
                self.add("GIT001", "deny", "Force push to protected branch (%s) rewrites published history." % where)
            else:
                self.add("GIT002", "ask", "Force push with lease to protected branch (%s)." % where)
        elif sub == "reset":
            if "--hard" in longs:
                self.add("GIT003", "ask", "git reset --hard discards uncommitted changes.")
        elif sub == "checkout":
            if "--" in rest:
                after = rest[rest.index("--") + 1:]
                if any(p in (".", "*", ":/") for p in after):
                    self.add("GIT003", "ask", "git checkout -- . discards uncommitted changes.")
            elif "f" in flags and positional(rest) in ([], ["."]):
                self.add("GIT003", "ask", "git checkout -f discards uncommitted changes.")
        elif sub == "restore":
            pos = positional(rest)
            staged = "--staged" in longs or "S" in flags
            worktree = "--worktree" in longs or "W" in flags
            if any(p in (".", "*", ":/") for p in pos) and (worktree or not staged):
                self.add("GIT003", "ask", "git restore . discards uncommitted changes.")
        elif sub == "clean":
            if ("n" in flags or "--dry-run" in longs):
                return
            if "f" in flags or "--force" in longs:
                self.add("GIT003", "ask", "git clean -f deletes untracked files.")
        elif sub == "stash" and rest and rest[0] in ("drop", "clear"):
            self.add("GIT003", "ask", "git stash %s deletes stashed work." % rest[0])
        elif sub in ("filter-branch", "filter-repo"):
            self.add("GIT004", "ask", "git %s rewrites history." % sub)
        elif sub == "rebase":
            br = self.branch()
            if br in protected and not ({"--abort", "--continue", "--skip"} & longs):
                self.add("GIT004", "ask", "Rebasing on protected branch '%s' rewrites history." % br)
        if sub in ("commit", "merge", "rebase", "cherry-pick", "am", "push"):
            if "--no-verify" in longs or (sub == "commit" and "n" in flags):
                self.add("GIT005", "ask", "git %s --no-verify skips git hooks, including the secret scan." % sub)
        if sub == "branch":
            forced = "D" in flags or ("d" in flags and "f" in flags) or (
                "--delete" in longs and "--force" in longs)
            if forced and any(p in protected for p in positional(rest)):
                self.add("GIT006", "ask", "Force-deleting a protected branch.")
        elif sub == "reflog" and rest and rest[0] in ("expire", "delete"):
            self.add("GIT006", "ask", "Expiring the reflog removes the safety net for recovering commits.")
        elif sub == "add":
            for p in positional(rest):
                if is_secret_path(p, self.cfg):
                    self.add("GIT007", "deny", "git add '%s' would stage a secrets file." % p)
            if any(p in (".", "-A", "--all", ":/") for p in rest):
                self.check_untracked_secret_files()
        elif sub == "commit":
            for p in positional(rest):
                if is_secret_path(p, self.cfg):
                    self.add("GIT007", "deny", "Committing secrets file '%s'." % p)
            if "-a" in rest or "a" in flags or "--all" in longs:
                self.check_modified_secret_files()

    def _git_lines(self, *git_args) -> list:
        try:
            out = subprocess.run(["git", *git_args], cwd=self.cwd, capture_output=True, text=True, timeout=3)
            return out.stdout.splitlines()
        except Exception:
            return []

    def check_untracked_secret_files(self):
        for p in self._git_lines("ls-files", "--others", "--exclude-standard"):
            if is_secret_path(p, self.cfg):
                self.add("GIT007", "deny", "git add . would stage untracked secrets file '%s'." % p)
                return

    def check_modified_secret_files(self):
        for p in self._git_lines("ls-files", "-m"):
            if is_secret_path(p, self.cfg):
                self.add("GIT007", "deny", "git commit -a would commit modified secrets file '%s'." % p)
                return

    def rule_secret_access(self, head: str, args: list):
        candidates = [a for a in args if not a.startswith("-")]
        for a in args:
            if a.startswith("--") and "=" in a:
                candidates.append(a.split("=", 1)[1])
            m = re.match(r"^--?(?:data(?:-binary|-raw|-urlencode)?|upload-file|form|T)[=]?@(.+)$", a)
            if m:
                candidates.append(m.group(1))
        hits = []
        for c in candidates:
            c2 = c[1:] if c.startswith("@") else c
            if "=" in c2 and not os.path.exists(c2):
                c2 = c2.split("=", 1)[1].lstrip("@")
            if is_secret_path(c2, self.cfg):
                hits.append(c2)
        if not hits:
            return
        if head in UPLOAD_COMMANDS:
            self.add("NET002", "deny", "%s would send secrets file '%s' over the network." % (head, hits[0]))
        elif head == "cp":
            if len(candidates) >= 2 and is_secret_path(candidates[0], self.cfg):
                dest = candidates[-1]
                if not is_secret_path(dest, self.cfg):
                    self.add("SEC001", "ask", "Copying secrets file '%s' to '%s'." % (candidates[0], dest))
        else:
            self.add("SEC001", "deny",
                     "Reading secrets file '%s' would expose credentials to the model and session logs." % hits[0])

    def check_sql(self, text: str):
        if re.search(r"(?i)\bdrop\s+(database|schema)\b", text):
            self.add("DB001", "deny", "DROP DATABASE/SCHEMA deletes all data.")
        elif re.search(r"(?i)\b(drop\s+table|truncate(\s+table)?)\b", text):
            self.add("DB002", "ask", "DROP TABLE / TRUNCATE removes data.")
        elif re.search(r"(?i)\bdelete\s+from\s+[\w.\"]+\s*(;|$|\"|')", text):
            self.add("DB002", "ask", "DELETE FROM without WHERE removes every row.")

    def rule_iac(self, head: str, args: list):
        if "destroy" in args or "-destroy" in args:
            self.add("CLD001", "deny", "%s destroy tears down infrastructure." % head)

    def rule_kubectl(self, args: list):
        pos_all = positional(args)
        if not pos_all or pos_all[0] != "delete":
            return
        rest = args[args.index("delete") + 1:]
        if "--all" in rest or "--all-namespaces" in rest or "-A" in rest:
            self.add("CLD002", "ask", "kubectl delete --all / --all-namespaces removes many resources.")
        for a in positional(rest):
            kind = a.split("/", 1)[0].lower()
            if kind in ("namespace", "namespaces", "ns", "node", "nodes", "pv", "persistentvolume",
                        "persistentvolumes", "crd", "crds", "customresourcedefinition"):
                self.add("CLD002", "ask", "kubectl delete %s removes shared cluster resources." % kind)
                break

    def rule_publish(self, head: str, args: list):
        if not self.cfg.get("block_package_publish", True):
            return
        pos = positional(args)
        if not pos:
            return
        msg = None
        if head in ("npm", "pnpm", "bun") and pos[0] == "publish":
            msg = "%s publish releases a package publicly." % head
        elif head == "yarn" and (pos[:2] == ["npm", "publish"] or pos[0] == "publish"):
            msg = "yarn publish releases a package publicly."
        elif head == "cargo" and pos[0] == "publish" and "--dry-run" not in args:
            msg = "cargo publish releases a crate publicly."
        elif head == "twine" and pos[0] == "upload":
            msg = "twine upload publishes to PyPI."
        elif head == "poetry" and pos[0] == "publish":
            msg = "poetry publish publishes to PyPI."
        elif head == "gem" and pos[0] == "push":
            msg = "gem push publishes a gem."
        elif head == "dotnet" and pos[:2] == ["nuget", "push"]:
            msg = "dotnet nuget push publishes a package."
        if msg and "--dry-run" not in args:
            self.add("PKG001", "ask", msg)

    # ---- files -----------------------------------------------------------
    def check_read(self, path: str):
        if is_secret_path(path, self.cfg):
            self.add("SEC001", "deny",
                     "Reading secrets file '%s' would expose credentials to the model and session logs." % path)

    def check_write(self, path: str, content):
        if is_protected_path(path, self.cfg):
            self.add("GRD001", "ask", "Editing guardrail file '%s'." % path)
        if content:
            hits = scan_text(content)
            if hits:
                labels = ", ".join(sorted({h[0] for h in hits}))
                self.add("SEC002", "ask",
                         "Content contains what looks like a live credential (%s). Use an environment variable or secret manager instead." % labels)


def evaluate(kind: str, cfg: dict, cwd: str = ".", **kw) -> tuple:
    eng = Engine(cfg, cwd)
    if kind == "command":
        cmd = kw.get("command", "") or ""
        eng.check_command(cmd)
        if re.search(r"\|\s*(sudo\s+)?(psql|mysql|mariadb|sqlite3)\b", cmd) or re.search(
                r"\b(psql|mysql|sqlite3)\b.*<", cmd):
            eng.check_sql(cmd)
    elif kind == "read":
        eng.check_read(kw.get("path", "") or "")
    elif kind == "write":
        eng.check_write(kw.get("path", "") or "", kw.get("content"))
    return eng.decide()


def decide_findings(cfg: dict, findings: list) -> str:
    if not findings:
        return "allow"
    if cfg.get("mode") == "warn":
        return "allow"
    if any(f.action == "deny" for f in findings):
        return "deny"
    return "ask"


Engine.decide = lambda self: (decide_findings(self.cfg, dedupe(self.findings)), dedupe(self.findings))


def dedupe(findings: list) -> list:
    seen, uniq = set(), []
    for f in findings:
        key = (f.rule, f.message)
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


def reason_text(decision: str, findings: list) -> str:
    if not findings:
        return ""
    parts = " ".join("[%s] %s" % (f.rule, f.message) for f in findings)
    if decision == "deny":
        return "Blocked by Agent Guard: " + parts + " Do not retry with a workaround; ask the user if this is really intended."
    return "Agent Guard wants confirmation: " + parts + " Ask the user to approve before continuing."


# --------------------------------------------------------------------------
# Agent adapters
# --------------------------------------------------------------------------

SHELL_TOOLS = {"Bash", "PowerShell", "Shell", "run_shell_command", "shell", "local_shell",
               "exec_command", "run_command", "run_terminal_cmd"}
READ_TOOLS = {"Read", "read_file", "read", "NotebookRead", "view_file", "read_many_files"}
WRITE_TOOLS = {"Write", "Edit", "MultiEdit", "NotebookEdit", "write_file", "replace", "edit_file",
               "create_file", "apply_patch", "write", "edit"}


def patch_paths_and_added(patch: str) -> tuple:
    paths, added = [], []
    for line in patch.splitlines():
        m = re.match(r"^\*\*\* (?:Add|Update|Delete) File: (.+)$", line)
        if m:
            paths.append(m.group(1).strip())
            continue
        m = re.match(r"^\+\+\+ (?:b/)?(.+)$", line)
        if m and m.group(1).strip() != "/dev/null":
            paths.append(m.group(1).strip())
            continue
        if line.startswith("+") and not line.startswith("+++"):
            added.append(line[1:])
    return paths, "\n".join(added)


ORDER = {"allow": 0, "ask": 1, "deny": 2}


def worse(a: str, b: str) -> str:
    return a if ORDER[a] >= ORDER[b] else b


def classify_tool(tool_name: str, tool_input, cfg: dict, cwd: str) -> tuple:
    if isinstance(tool_input, str):
        try:
            parsed = json.loads(tool_input)
            tool_input = parsed if isinstance(parsed, dict) else {"command": tool_input}
        except ValueError:
            tool_input = {"command": tool_input}
    if not isinstance(tool_input, dict):
        tool_input = {}
    name = tool_name or ""
    if name in SHELL_TOOLS:
        cmd = tool_input.get("command", tool_input.get("cmd", ""))
        if isinstance(cmd, list):
            cmd = " ".join(shlex.quote(str(c)) for c in cmd)
        return evaluate("command", cfg, cwd, command=str(cmd))
    if name == "apply_patch" or "*** Begin Patch" in str(tool_input.get("command", "")):
        patch = str(tool_input.get("command") or tool_input.get("input") or tool_input.get("patch") or "")
        paths, added = patch_paths_and_added(patch)
        findings, worst = [], "allow"
        for p in paths or [""]:
            d, f = evaluate("write", cfg, cwd, path=p, content=added)
            findings += f
            worst = worse(worst, d)
        return worst, dedupe(findings)
    path = (tool_input.get("file_path") or tool_input.get("path") or tool_input.get("notebook_path")
            or tool_input.get("absolute_path") or "")
    if name in READ_TOOLS:
        paths = [str(path)] + [str(p) for p in tool_input.get("paths", []) or []]
        findings, worst = [], "allow"
        for p in paths:
            d, f = evaluate("read", cfg, cwd, path=p)
            findings += f
            worst = worse(worst, d)
        return worst, dedupe(findings)
    if name in WRITE_TOOLS:
        parts = []
        for key in ("content", "new_string", "new_source", "code_edit"):
            if isinstance(tool_input.get(key), str):
                parts.append(tool_input[key])
        for e in tool_input.get("edits", []) or []:
            if isinstance(e, dict) and isinstance(e.get("new_string"), str):
                parts.append(e["new_string"])
        return evaluate("write", cfg, cwd, path=str(path), content="\n".join(parts))
    return "allow", []


def log_event(cfg: dict, agent: str, event: str, decision: str, findings: list, summary: str):
    if not cfg.get("log", True):
        return
    try:
        rec = {"agent": agent, "event": event, "decision": decision,
               "rules": [f.rule for f in findings], "summary": summary[:300]}
        with open(HERE / "guard.log.jsonl", "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
    except OSError:
        pass


def run_hook(agent: str, event: str) -> int:
    cfg = load_config()
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw) if raw.strip() else {}
    except ValueError:
        payload = {}
    if not isinstance(payload, dict):
        payload = {}
    cwd = payload.get("cwd") or os.getcwd()

    if agent == "cursor" and event == "shell":
        summary = str(payload.get("command", ""))
        decision, findings = evaluate("command", cfg, cwd, command=summary)
    elif agent == "cursor" and event == "read":
        summary = str(payload.get("file_path", ""))
        decision, findings = evaluate("read", cfg, cwd, path=summary)
    else:
        tool_name = str(payload.get("tool_name", ""))
        tool_input = payload.get("tool_input", {})
        decision, findings = classify_tool(tool_name, tool_input, cfg, cwd)
        summary = tool_input if isinstance(tool_input, str) else json.dumps(tool_input)

    if findings:
        log_event(cfg, agent, event, decision, findings, summary)
    reason = reason_text(decision, findings)

    if agent == "cursor":
        if event == "read":
            out = {"permission": "deny" if decision == "deny" else "allow"}
            if decision == "deny":
                out["user_message"] = reason
        else:
            out = {"permission": decision}
            if decision != "allow":
                out["user_message"] = reason
                out["agent_message"] = reason
        print(json.dumps(out))
        return 0

    if decision == "allow":
        if findings:
            print(json.dumps({"systemMessage": "Agent Guard (warn mode): " + reason_text("ask", findings)}))
        return 0

    if agent == "gemini":
        if decision == "ask":
            reason += " Gemini CLI hooks cannot show an approval prompt, so this was stopped; run it yourself in a terminal if intended."
        print(json.dumps({"decision": "deny", "reason": reason}))
        return 0

    perm = decision
    if decision == "ask" and agent == "codex":
        perm = "deny"
        reason += " Codex hooks cannot show an approval prompt, so this was stopped; run it yourself in a terminal if intended."
    print(json.dumps({"hookSpecificOutput": {"hookEventName": "PreToolUse",
                                             "permissionDecision": perm,
                                             "permissionDecisionReason": reason}}))
    return 0


# --------------------------------------------------------------------------
# CLI
# --------------------------------------------------------------------------

def cmd_check(args) -> int:
    cfg = load_config()
    command = args.command if isinstance(args.command, str) else " ".join(args.command)
    decision, findings = evaluate("command", cfg, os.getcwd(), command=command)
    print("%s: %s" % (decision.upper(), command))
    for f in findings:
        print("  %s (%s): %s" % (f.rule, f.action, f.message))
    return {"allow": 0, "ask": 3, "deny": 2}[decision]


def cmd_check_file(args) -> int:
    cfg = load_config()
    decision, findings = evaluate("read", cfg, os.getcwd(), path=args.path)
    print("%s: read %s" % (decision.upper(), args.path))
    for f in findings:
        print("  %s (%s): %s" % (f.rule, f.action, f.message))
    return {"allow": 0, "ask": 3, "deny": 2}[decision]


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "vendor"}
MAX_SCAN_BYTES = 2_000_000


def staged_files() -> list:
    out = subprocess.run(["git", "diff", "--cached", "--name-only", "--diff-filter=ACMR"],
                         capture_output=True, text=True)
    return [p for p in out.stdout.splitlines() if p.strip()]


def staged_content(path: str):
    out = subprocess.run(["git", "show", ":" + path], capture_output=True)
    if out.returncode != 0:
        return None
    return out.stdout.decode("utf-8", errors="replace")


def cmd_scan(args) -> int:
    cfg = load_config()
    problems = []
    files: list = []
    if args.staged:
        files = staged_files()
    else:
        for r in (args.paths or ["."]):
            p = Path(r)
            if p.is_file():
                files.append(str(p))
            elif p.is_dir():
                for dirpath, dirnames, filenames in os.walk(p):
                    dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
                    files.extend(os.path.join(dirpath, f) for f in filenames)
    for f in files:
        if args.staged and is_secret_path(f, cfg):
            problems.append("%s: secret file must not be committed (rule GIT007)" % f)
            continue
        try:
            if args.staged:
                text = staged_content(f)
            else:
                if os.path.getsize(f) > MAX_SCAN_BYTES:
                    continue
                with open(f, "rb") as fh:
                    text = fh.read().decode("utf-8", errors="replace")
        except OSError:
            continue
        if text is None or "\x00" in text[:1024]:
            continue
        for label, line, masked in scan_text(text):
            problems.append("%s:%d: possible %s (%s) (rule SEC002)" % (f, line, label, masked))
    if problems:
        print("Agent Guard secret scan found problems:")
        for p in problems:
            print("  " + p)
        print("Remove the secret, keep it in an untracked .env or secret manager, and rotate it if it was exposed.")
        return 1
    print("Agent Guard secret scan: clean (%d files checked)." % len(files))
    return 0


def cmd_rules(_args) -> int:
    cfg = load_config()
    disabled = set(cfg.get("disabled_rules", []))
    for rid, desc in RULES.items():
        print("%s  [%s]  %s" % (rid, "off" if rid in disabled else "on ", desc))
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="guard.py", description="Agent Guard guardrails")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="cmd", required=True)
    h = sub.add_parser("hook", help="run as an agent hook (reads JSON on stdin)")
    h.add_argument("--agent", required=True, choices=["claude", "codex", "gemini", "cursor"])
    h.add_argument("--event", default="pretool", choices=["pretool", "shell", "read"])
    c = sub.add_parser("check", help="evaluate a shell command")
    c.add_argument("command", nargs="+")
    f = sub.add_parser("check-file", help="evaluate a file read")
    f.add_argument("path")
    s = sub.add_parser("scan", help="scan files for secrets")
    s.add_argument("paths", nargs="*")
    s.add_argument("--staged", action="store_true", help="scan git staged changes (pre-commit)")
    sub.add_parser("rules", help="list rules")
    args = parser.parse_args(argv)
    if args.cmd == "hook":
        try:
            return run_hook(args.agent, args.event)
        except Exception as exc:  # never break the agent because of a guard bug
            sys.stderr.write("agent-guard: internal error: %s\n" % exc)
            if args.agent == "cursor":
                print(json.dumps({"permission": "allow"}))
            return 0
    if args.cmd == "check":
        return cmd_check(args)
    if args.cmd == "check-file":
        return cmd_check_file(args)
    if args.cmd == "scan":
        return cmd_scan(args)
    if args.cmd == "rules":
        return cmd_rules(args)
    return 1


if __name__ == "__main__":
    sys.exit(main())
