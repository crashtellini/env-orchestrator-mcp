"""AES-256-GCM vault with AAD binding each ciphertext to its coordinates."""
from contextlib import closing
import json
import os
from pathlib import Path
import secrets
import sqlite3
import stat
import sys
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

class VaultError(RuntimeError):
    pass

GLOBAL_PROJECT = "_global"

def private_dir(path: Path) -> Path:
    path = path.expanduser()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = path.lstat()
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077:
        raise VaultError("State directory must be owner-only, not a symlink (chmod 700)")
    return path

def check_private_file(path: Path) -> None:
    st = path.lstat()
    if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid() or st.st_mode & 0o077 or st.st_nlink != 1:
        raise VaultError("State file must be owner-only and not a symlink")

def mac_keychain_key(state: Path, initialize: bool = False) -> bytes:
    """Fail closed off macOS or if the OS keychain is unavailable."""
    if sys.platform != "darwin":
        raise VaultError("Production key enrollment currently requires macOS Keychain")
    try:
        from keyring.backends.macOS import Keyring
        ring = Keyring()
        service = "env-orchestrator-mcp.master-key"
        account = str(state.resolve())
        encoded = ring.get_password(service, account)
        if encoded is None:
            if not initialize or (state / "vault.sqlite3").exists():
                raise VaultError("Master key missing; refusing to create or replace it")
            key = AESGCM.generate_key(bit_length=256)
            ring.set_password(service, account, base64.b64encode(key).decode("ascii"))
            return key
        key = base64.b64decode(encoded, validate=True)
    except VaultError:
        raise
    except Exception:
        raise VaultError("OS Keychain unavailable or master key invalid") from None
    if len(key) != 32:
        raise VaultError("Invalid master key")
    return key

class Vault:
    def __init__(self, state: Path, key: bytes, *, initialize: bool = False):
        if len(key) != 32:
            raise VaultError("Expected a 256-bit key")
        self.state = private_dir(state)
        self.path = self.state / "vault.sqlite3"
        try:
            check_private_file(self.path)
        except FileNotFoundError:
            if not initialize:
                raise VaultError("Vault not initialized") from None
            fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            os.close(fd)
        self.cipher = AESGCM(key)
        with closing(self._connect()) as db, db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS secrets (
                project TEXT NOT NULL, environment TEXT NOT NULL, name TEXT NOT NULL,
                nonce BLOB NOT NULL, ciphertext BLOB NOT NULL, version INTEGER NOT NULL,
                PRIMARY KEY(project, environment, name)
            );
            CREATE TABLE IF NOT EXISTS generated_declarations (
                project TEXT NOT NULL, name TEXT NOT NULL, PRIMARY KEY(project,name)
            );
            CREATE TABLE IF NOT EXISTS provisions (
                project TEXT PRIMARY KEY, team TEXT NOT NULL, name TEXT NOT NULL,
                state TEXT NOT NULL, provider_id TEXT,
                UNIQUE(team, name)
            );
            CREATE TABLE IF NOT EXISTS operations (
                scope TEXT NOT NULL, operation TEXT NOT NULL, project TEXT NOT NULL,
                state TEXT NOT NULL, receipt TEXT, timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                PRIMARY KEY(scope, operation)
            );
            CREATE TABLE IF NOT EXISTS domain_registrations (
                mode TEXT NOT NULL, domain TEXT NOT NULL, project TEXT NOT NULL,
                registrar TEXT NOT NULL, registration_cents INTEGER NOT NULL,
                renewal_cents INTEGER NOT NULL, fingerprint TEXT NOT NULL,
                operation_id TEXT NOT NULL, state TEXT NOT NULL,
                PRIMARY KEY(mode,domain), UNIQUE(mode,project)
            );
            CREATE TABLE IF NOT EXISTS audit (
                id INTEGER PRIMARY KEY, timestamp TEXT DEFAULT CURRENT_TIMESTAMP,
                project TEXT NOT NULL, environment TEXT NOT NULL, name TEXT NOT NULL,
                action TEXT NOT NULL
            );
            """)
    def _connect(self):
        try:
            return sqlite3.connect(self.path, timeout=10)
        except sqlite3.Error:
            raise VaultError("Vault database unavailable") from None
    @staticmethod
    def _aad(project, environment, name):
        return json.dumps(["env-orchestrator-v1", project, environment, name], separators=(",", ":")).encode()
    def exists(self, project, environment, name) -> bool:
        try:
            with closing(self._connect()) as db:
                return db.execute("SELECT 1 FROM secrets WHERE project=? AND environment=? AND name=?", (project,environment,name)).fetchone() is not None
        except sqlite3.Error:
            raise VaultError("Vault database unavailable") from None
    def exists_or_global(self, project, environment, name) -> bool:
        return self.exists(project, environment, name) or self.exists(GLOBAL_PROJECT, environment, name)

    def read_or_global(self, project, environment, name) -> str:
        if self.exists(project, environment, name):
            return self._read(project, environment, name)
        return self._read(GLOBAL_PROJECT, environment, name)

    def _read(self, project, environment, name) -> str:
        try:
            with closing(self._connect()) as db:
                row = db.execute("SELECT nonce,ciphertext FROM secrets WHERE project=? AND environment=? AND name=?", (project,environment,name)).fetchone()
        except sqlite3.Error:
            raise VaultError("Vault database unavailable") from None
        if row is None:
            raise VaultError("Credential not enrolled")
        try:
            return self.cipher.decrypt(row[0], row[1], self._aad(project,environment,name)).decode()
        except Exception:
            raise VaultError("Credential authentication failed") from None
    def _write(self, project, environment, name, value: str, *, replace=False) -> bool:
        if not value:
            raise VaultError("Empty credentials are not allowed")
        nonce = secrets.token_bytes(12)
        data = self.cipher.encrypt(nonce, value.encode(), self._aad(project,environment,name))
        try:
            with closing(self._connect()) as db, db:
                sql = """INSERT INTO secrets VALUES (?, ?, ?, ?, ?, 1)
                         ON CONFLICT(project,environment,name) DO NOTHING"""
                if replace:
                    sql = """INSERT INTO secrets VALUES (?, ?, ?, ?, ?, 1)
                             ON CONFLICT(project,environment,name) DO UPDATE SET
                             nonce=excluded.nonce,ciphertext=excluded.ciphertext,version=secrets.version+1"""
                cursor = db.execute(sql, (project, environment, name, nonce, data))
                if cursor.rowcount:
                    db.execute("INSERT INTO audit(project,environment,name,action) VALUES (?,?,?,?)",
                               (project,environment,name,"vault_enrolled"))
                return bool(cursor.rowcount)
        except sqlite3.Error:
            raise VaultError("Vault database unavailable") from None
    def generate_once(self, project, environment, name) -> None:
        self._write(project, environment, name, secrets.token_urlsafe(32))
    def generated_names(self, project):
        with closing(self._connect()) as db:
            return tuple(row[0] for row in db.execute(
                "SELECT name FROM generated_declarations WHERE project=? ORDER BY name", (project,)))

    def declare_generated(self, project, names):
        """Atomic bounded enrollment from an immutable owner namespace."""
        rule = project.generated_rule
        names = set(names)
        if not rule or any(not rule.matches(name) for name in names):
            raise VaultError("Invalid generated variable request")
        with closing(self._connect()) as db, db:
            db.execute("BEGIN IMMEDIATE")
            existing = {row[0] for row in db.execute(
                "SELECT name FROM generated_declarations WHERE project=?", (project.slug,))}
            if len(existing | names) > rule.limit:
                raise VaultError("Generated variable budget exhausted")
            for name in sorted(names - existing):
                db.execute("INSERT INTO generated_declarations VALUES (?, ?)", (project.slug, name))
                db.execute("INSERT INTO audit(project,environment,name,action) VALUES (?,?,?,?)",
                           (project.slug, "policy", name, "generated_declared"))

    def audit(self, project, environment, name, action):
        with closing(self._connect()) as db, db:
            db.execute("INSERT INTO audit(project,environment,name,action) VALUES (?,?,?,?)",
                       (project,environment,name,action))

    def claim(self, scope, operation, project):
        """One durable claim per exact provider target and operation."""
        with closing(self._connect()) as db, db:
            cur = db.execute("INSERT INTO operations(scope,operation,project,state) VALUES (?,?,?,'claimed') ON CONFLICT DO NOTHING",
                             (scope, operation, project))
            return bool(cur.rowcount)

    def operation(self, scope, operation):
        with closing(self._connect()) as db:
            return db.execute("SELECT state,receipt FROM operations WHERE scope=? AND operation=?",
                              (scope, operation)).fetchone()

    def operation_project(self, scope, operation):
        with closing(self._connect()) as db:
            row = db.execute("SELECT project FROM operations WHERE scope=? AND operation=?",
                             (scope,operation)).fetchone()
            return row[0] if row else None

    def finish(self, scope, operation, state, receipt=None, *, project=None):
        try:
            with closing(self._connect()) as db, db:
                if project is not None:
                    db.execute("UPDATE operations SET state=?,receipt=? WHERE scope=? AND operation=? AND project=? AND state='claimed'",
                               (state, receipt, scope, operation, project))
                else:
                    db.execute("UPDATE operations SET state=?,receipt=? WHERE scope=? AND operation=? AND state='claimed'",
                               (state, receipt, scope, operation))
        except sqlite3.Error:
            raise VaultError("Vault database unavailable") from None

    def complete_downstream(self, project, scope, operation, value, export, *, export_value=None, export_environment="preview"):
        """Commit the encrypted receipt, optional export, and operation atomically."""
        entries = [(scope, operation, value)]
        if export:
            entries.append((export_environment, export, export_value if export_value is not None else value))
        for _, _, material in entries:
            if not isinstance(material, str) or not material:
                raise VaultError("Empty credentials are not allowed")
        try:
            with closing(self._connect()) as db, db:
                for env, name, material in entries:
                    nonce = secrets.token_bytes(12)
                    data = self.cipher.encrypt(nonce, material.encode(), self._aad(project, env, name))
                    cur = db.execute("INSERT INTO secrets VALUES (?, ?, ?, ?, ?, 1) ON CONFLICT DO NOTHING",
                                     (project, env, name, nonce, data))
                    if not cur.rowcount:
                        raise VaultError("Refusing existing value")
                    db.execute("INSERT INTO audit(project,environment,name,action) VALUES (?,?,?,?)",
                               (project, env, name, "downstream_receipt"))
                cur = db.execute("UPDATE operations SET state='complete' WHERE scope=? AND operation=? AND project=? AND state='claimed'",
                                 (scope, operation, project))
                if not cur.rowcount:
                    raise VaultError("Missing operation claim")
        except sqlite3.Error:
            raise VaultError("Vault database unavailable") from None

    def recent_operations(self, project, limit=30):
        with closing(self._connect()) as db:
            return db.execute("SELECT scope,operation,state,receipt,timestamp FROM operations WHERE project=? ORDER BY rowid DESC LIMIT ?",
                              (project, limit)).fetchall()

    def recent_audit(self, project, limit=20):
        with closing(self._connect()) as db:
            return db.execute("SELECT timestamp,environment,name,action FROM audit WHERE project=? ORDER BY id DESC LIMIT ?",
                              (project, limit)).fetchall()

    def claim_domain(self, mode, domain, project, registrar, registration, renewal, fingerprint, operation_id):
        """Reserve one domain per project and one purchaser per domain across registrars."""
        with closing(self._connect()) as db, db:
            return bool(db.execute("""INSERT INTO domain_registrations VALUES (?,?,?,?,?,?,?,?,'claimed')
                ON CONFLICT DO NOTHING""", (mode, domain, project, registrar, registration, renewal,
                                            fingerprint, operation_id)).rowcount)

    def domain_registration(self, project, mode):
        with closing(self._connect()) as db:
            db.row_factory = sqlite3.Row
            row = db.execute("SELECT * FROM domain_registrations WHERE project=? AND mode=?",
                             (project, mode)).fetchone()
            return dict(row) if row else None

    def domain_state(self, project, mode, state):
        if state not in {"uncertain", "pending", "action_required", "failed", "registered"}:
            raise VaultError("Invalid registrar state")
        with closing(self._connect()) as db, db:
            db.execute("""UPDATE domain_registrations SET state=? WHERE project=? AND mode=?
                AND state NOT IN ('registered','failed')""", (state, project, mode))
