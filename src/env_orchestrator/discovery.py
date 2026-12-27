"""Bounded, names-only discovery in an owner-enrolled Git checkout."""
import os
from pathlib import Path, PurePosixPath
import re
import stat
import subprocess
from .policy import PolicyError, NAME

MAX_FILES = 1000
MAX_BYTES = 256 * 1024
MAX_TOTAL = 16 * 1024 * 1024
TEMPLATES = {".env.example", ".env.sample", ".env.template", ".dev.vars.example", ".dev.vars.sample", ".dev.vars.template"}
SUFFIXES = {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".py"}
SKIP_DIRS = {"node_modules", "vendor", "dist", "build", ".git", ".next", ".venv"}
PATTERNS = [
    re.compile(r"\b(?:process\.env|import\.meta\.env)\.([A-Za-z_][A-Za-z0-9_]*)\b"),
    re.compile(r"""\b(?:process\.env|import\.meta\.env|os\.environ)\[\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]\s*\]"""),
    re.compile(r"""\b(?:os\.getenv|os\.environ\.get)\(\s*['"]([A-Za-z_][A-Za-z0-9_]*)['"]"""),
]
ASSIGNMENT = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=", re.M)


def git(root, *args):
    # Ignore inherited repo/config overrides and do not interact with network.
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
    env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_OPTIONAL_LOCKS="0")
    try:
        r = subprocess.run(
            ["git", "-C", str(root), "-c", "core.fsmonitor=false",
             "-c", "core.hooksPath=/dev/null", "-c", "protocol.ext.allow=never", *args],
            capture_output=True, check=True, timeout=10, env=env)
        if len(r.stdout) > MAX_TOTAL:
            raise PolicyError("Repository inventory exceeds discovery limit")
        return r.stdout.decode("utf-8")
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise PolicyError("Unable to inspect enrolled Git checkout") from None


def github_repo(url):
    m = re.fullmatch(r"(?:https://github\.com/|git@github\.com:|ssh://git@github\.com/)"
                     r"([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+?)(?:\.git)?", url)
    return m[1].lower() if m else None


def read_safe(root_fd, parts, limit):
    """Open each path component without following symlinks; never read special files."""
    fd = os.dup(root_fd)
    try:
        for part in parts[:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
        child = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try:
            st = os.fstat(child)
            if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
                return None
            with os.fdopen(os.dup(child), "rb") as f:
                data = f.read(limit + 1)
            return data if len(data) <= limit else None
        finally:
            os.close(child)
    except OSError:
        return None
    finally:
        os.close(fd)


def discover(project):
    if not project.repository_root:
        raise PolicyError("Repository discovery is not enrolled")
    root = Path(project.repository_root)
    try:
        if root.resolve(strict=True) != root or not root.is_dir():
            raise PolicyError("Repository root must be canonical and not symlinked")
    except OSError:
        raise PolicyError("Repository root unavailable") from None
    if Path(git(root, "rev-parse", "--show-toplevel").strip()) != root:
        raise PolicyError("Repository root does not match Git checkout")
    origins = git(root, "config", "--local", "--get-all", "remote.origin.url").splitlines()
    if len(origins) != 1 or github_repo(origins[0]) != project.repository.lower():
        raise PolicyError("Repository origin does not match enrolled repository")
    names = set()
    scanned = skipped = bytes_read = 0
    tracked = git(root, "ls-files", "-z").split("\x00")
    root_fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        for raw in sorted(set(tracked)):
            if not raw:
                continue
            p = PurePosixPath(raw)
            if p.is_absolute() or ".." in p.parts or set(p.parts) & SKIP_DIRS:
                continue
            template = p.name in TEMPLATES
            if not template and (p.name.startswith((".env", ".dev.vars")) or p.suffix not in SUFFIXES):
                continue
            if scanned + skipped >= MAX_FILES or bytes_read >= MAX_TOTAL:
                skipped += 1
                continue
            data = read_safe(root_fd, p.parts, min(MAX_BYTES, MAX_TOTAL - bytes_read))
            if data is None:
                skipped += 1
                continue
            scanned += 1
            bytes_read += len(data)
            source = data.decode("utf-8", errors="replace")
            matches = ASSIGNMENT.findall(source) if template else [
                name for pattern in PATTERNS for name in pattern.findall(source)]
            names.update(name for name in matches if NAME.fullmatch(name))
    finally:
        os.close(root_fd)
    declared = {v.name for v in project.variables}
    return {"repository": project.repository, "names": sorted(names),
            "undeclared": sorted(names - declared), "declared_not_detected": sorted(declared - names),
            "files_scanned": scanned, "files_skipped": skipped, "partial": bool(skipped),
            "note": "Static names only; undeclared variables require owner policy enrollment."}
