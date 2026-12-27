"""Owner-approved dotenv source/destination, with no secret-returning MCP tools."""
from contextlib import contextmanager
from io import StringIO
import fcntl
import os
from pathlib import Path
import re
import stat

from dotenv.parser import parse_stream

from .discovery import git, github_repo
from .policy import NAME, LOCAL_FILES, PolicyError
from .providers import ObservedVariable, ProviderError, validate_runtime_value

MAX_FILE = 256 * 1024
# Portable unquoted single-line subset; no variable expansion or shell escapes.
LITERAL = re.compile(r"[A-Za-z0-9_./:@%+?,=~-]{1,16384}")


class LocalEnv:
    destination = "local"

    def __init__(self, project, environment):
        self.project, self.environment = project, environment
        self.filename = project.scope("local", environment)
        if self.filename not in LOCAL_FILES.get(environment, ()) or not project.repository_root:
            raise PolicyError("Local dotenv not enrolled")
        self.root = Path(project.repository_root)

    def close(self):
        pass

    def check_checkout(self):
        root = self.root
        if (root.resolve(strict=True) != root or not root.is_dir()
                or Path(git(root, "rev-parse", "--show-toplevel").strip()).resolve(strict=True) != root):
            raise ProviderError("Local checkout unavailable")
        origins = git(root, "config", "--local", "--get-all", "remote.origin.url").splitlines()
        if len(origins) != 1 or github_repo(origins[0]) != self.project.repository.lower():
            raise ProviderError("Checkout origin mismatch")
        # Never use tracked or nonignored files. Check again before every open.
        if git(root, "ls-files", "--", self.filename).strip():
            raise ProviderError("Tracked dotenv file denied")
        if git(root, "check-ignore", "--", self.filename).strip() != self.filename:
            raise ProviderError("Dotenv file must already be Git-ignored")

    @contextmanager
    def opened(self, *, write=False):
        try:
            self.check_checkout()
            root_fd = os.open(self.root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_RDWR | os.O_APPEND if write else os.O_RDONLY)
                try:
                    fd = os.open(self.filename, flags, dir_fd=root_fd)
                except FileNotFoundError:
                    if not write:
                        yield None
                        return
                    try:
                        fd = os.open(self.filename, flags | os.O_CREAT | os.O_EXCL, 0o600, dir_fd=root_fd)
                    except FileExistsError:
                        fd = os.open(self.filename, flags, dir_fd=root_fd)
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX if write else fcntl.LOCK_SH)
                    st = os.fstat(fd)
                    current = os.stat(self.filename, dir_fd=root_fd, follow_symlinks=False)
                    if (not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid()
                            or st.st_mode & 0o077 or st.st_nlink != 1 or st.st_size > MAX_FILE
                            or (st.st_dev, st.st_ino) != (current.st_dev, current.st_ino)):
                        raise ProviderError("Dotenv must be an owner-only regular file")
                    yield fd
                finally:
                    os.close(fd)
            finally:
                os.close(root_fd)
        except (OSError, UnicodeError, PolicyError):
            raise ProviderError("Local dotenv unavailable or unsafe") from None

    @staticmethod
    def contents(fd, *, allow_multiline=False):
        if fd is None:
            return b"", {}
        os.lseek(fd, 0, os.SEEK_SET)
        with os.fdopen(os.dup(fd), "rb") as file:
            raw = file.read(MAX_FILE + 1)
        if len(raw) > MAX_FILE or b"\x00" in raw:
            raise ProviderError("Invalid dotenv file")
        try:
            bindings = {}
            for binding in parse_stream(StringIO(raw.decode("utf-8"))):
                if binding.error:
                    raise ProviderError("Ambiguous dotenv syntax")
                if binding.key is None:
                    continue
                if (not NAME.fullmatch(binding.key) or binding.key in bindings or binding.value is None
                        or (not allow_multiline and ("\n" in binding.value or "\r" in binding.value))):
                    raise ProviderError("Ambiguous or unsupported dotenv assignment")
                bindings[binding.key] = binding.value
            return raw, bindings
        except UnicodeError:
            raise ProviderError("Invalid dotenv encoding") from None

    def list(self):
        with self.opened() as fd:
            _, values = self.contents(fd)
            return tuple(ObservedVariable(name, frozenset({self.environment}), False) for name in values)

    def resolve(self, variable, environment):
        self.project.assert_write(environment)
        if (environment != self.environment or variable.source != "local_env"
                or variable not in self.project.for_environment(environment)):
            raise ProviderError("Local source outside approved policy")
        with self.opened() as fd:
            _, values = self.contents(fd)
            value = values.get(variable.name)
            if not value or not LITERAL.fullmatch(value):
                raise ProviderError("Local value missing or not a portable literal")
            validate_runtime_value(variable, value)
            return value

    def create(self, variable, environment, value):
        self.project.assert_write(environment)
        if environment != self.environment or variable not in self.project.for_environment(environment, "local"):
            raise ProviderError("Variable outside approved local destination")
        if not LITERAL.fullmatch(value):
            raise ProviderError("Value is not a portable single-line dotenv literal")
        validate_runtime_value(variable, value)
        with self.opened(write=True) as fd:
            raw, values = self.contents(fd)
            if variable.name in values:
                raise ProviderError("Existing local value must not be overwritten")
            addition = ((b"\n" if raw and not raw.endswith(b"\n") else b"")
                        + f"{variable.name}={value}\n".encode("utf-8"))
            if len(raw) + len(addition) > MAX_FILE or os.fstat(fd).st_size != len(raw):
                raise ProviderError("Dotenv changed while being inspected")
            if os.write(fd, addition) != len(addition):
                raise ProviderError("Incomplete local append; inspect before retrying")
            os.fsync(fd)
