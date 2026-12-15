"""Apply a private, deployment-supplied policy to new incoming slskd messages."""

from __future__ import annotations

import contextlib
from datetime import datetime, timezone
import fcntl
import hashlib
import io
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import sys
import tempfile
import time
import warnings

from ruamel.yaml import YAML


def emit(event: str, **fields: object) -> None:
    print(json.dumps({"event": event, **fields}, ensure_ascii=True), flush=True)


def policy(value: str) -> re.Pattern[str]:
    terms = json.loads(value)
    if not isinstance(terms, list) or not 1 <= len(terms) <= 200:
        raise ValueError("Configure a nonempty AUTOBAN_TERMS_JSON list")
    if any(
        not isinstance(term, str)
        or not term.strip()
        or len(term) > 128
        or any(ord(char) < 32 for char in term)
        for term in terms
    ):
        raise ValueError("Policy terms must be nonempty literal strings")
    literals = sorted({term.strip() for term in terms}, key=len, reverse=True)
    return re.compile(r"(?<!\w)(?:" + "|".join(map(re.escape, literals)) + r")(?!\w)", re.I)


def fingerprint(path: Path) -> tuple[object, ...]:
    info = path.lstat()
    if not stat.S_ISREG(info.st_mode):
        raise ValueError("Expected a regular configuration file")
    return (
        info.st_dev, info.st_ino, info.st_mtime_ns, info.st_size,
        info.st_uid, info.st_gid, info.st_mode,
        hashlib.sha256(path.read_bytes()).hexdigest(),
    )


def atomic_write(
    path: Path, data: bytes, mode: int = 0o600,
    expected: tuple[object, ...] | None = None,
) -> None:
    fd, name = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary = Path(name)
    try:
        with os.fdopen(fd, "wb") as output:
            os.fchmod(output.fileno(), mode)
            output.write(data)
            output.flush()
            os.fsync(output.fileno())
        if expected is not None and fingerprint(path) != expected:
            raise RuntimeError("Configuration changed concurrently; retry later")
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        temporary.unlink(missing_ok=True)


def message_key(row: tuple[object, ...]) -> str:
    return hashlib.sha256(json.dumps(row[:3], ensure_ascii=True).encode()).hexdigest()


def message_time(value: str) -> datetime:
    parsed = datetime.fromisoformat(value)
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


class Watcher:
    def __init__(self, app: Path, pattern: re.Pattern[str], mode: str) -> None:
        if mode not in {"monitor", "enforce"}:
            raise ValueError("AUTOBAN_MODE must be monitor or enforce")
        self.app, self.pattern, self.mode = app, pattern, mode
        self.directory = app / ".autoban"
        if self.directory.is_symlink():
            raise ValueError("State directory must not be a symbolic link")
        self.directory.mkdir(mode=0o700, exist_ok=True)
        self.directory.chmod(0o700)
        self.state_path = self.directory / "state.json"
        self.config_path = app / "slskd.yml"
        self.state: dict[str, object] | None = None
        self.seen: set[str] = set()
        self.cutoff: datetime | None = None

    def read_messages(self) -> list[tuple[object, ...]]:
        database = self.app / "data" / "messaging.db"
        if not database.is_file() or database.is_symlink():
            raise FileNotFoundError("Waiting for the messaging database")
        with contextlib.closing(sqlite3.connect(database.as_uri() + "?mode=ro", uri=True, timeout=5)) as connection:
            connection.execute("PRAGMA query_only=ON")
            return connection.execute(
                "SELECT Username, Id, Timestamp, Message FROM PrivateMessages "
                "WHERE Direction=1 ORDER BY Timestamp, Username, Id"
            ).fetchall()

    def read_config(self) -> tuple[YAML, object, bytes, tuple[object, ...]]:
        version = fingerprint(self.config_path)
        raw = self.config_path.read_bytes()
        if hashlib.sha256(raw).hexdigest() != version[-1]:
            raise RuntimeError("Configuration changed while reading")
        yaml = YAML(typ="rt")
        yaml.preserve_quotes = True
        yaml.indent(mapping=2, sequence=4, offset=2)
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            config = yaml.load(raw.decode())
        if not isinstance(config, dict):
            raise ValueError("Expected a YAML configuration mapping")
        flags = config.get("flags") or {}
        if not isinstance(flags, dict):
            raise ValueError("Expected a flags mapping")
        if self.mode == "enforce" and flags.get("no_config_watch", False) not in (False, None):
            raise ValueError("Configuration watching must be enabled")
        return yaml, config, raw, version

    def ban(self, username: str) -> bool:
        if not isinstance(username, str) or not username or "\x00" in username:
            raise ValueError("Invalid message username")
        yaml, config, raw, version = self.read_config()
        # Mutating an aliased mapping/list could also change an unrelated group.
        references: dict[int, int] = {}
        visited: set[int] = set()
        pending = [config]
        while pending:
            node = pending.pop()
            if isinstance(node, (dict, list)):
                identity = id(node)
                references[identity] = references.get(identity, 0) + 1
                if identity not in visited:
                    visited.add(identity)
                    pending.extend(node.values() if isinstance(node, dict) else node)
        section = config
        for field in ("transfers", "groups", "blacklisted"):
            section = section.setdefault(field, {})
            if not isinstance(section, dict):
                raise ValueError("Expected a blacklist configuration mapping")
            if references.get(id(section), 0) > 1:
                raise ValueError("Blacklist mappings must not alias other configuration")
        members = section.setdefault("members", [])
        if members is None:
            members = section["members"] = []
        if not isinstance(members, list) or any(not isinstance(member, str) for member in members):
            raise ValueError("Expected a list of blacklist members")
        if references.get(id(members), 0) > 1:
            raise ValueError("Blacklist members must not alias another list")
        if username in members:
            return False
        if version[4:6] != (os.geteuid(), os.getegid()):
            raise PermissionError("Configuration ownership must match the helper")
        members.append(username)
        output = io.StringIO()
        with warnings.catch_warnings():
            warnings.simplefilter("error")
            yaml.dump(config, output)
            candidate = output.getvalue().encode()
            if yaml.load(candidate.decode()) != config:
                raise ValueError("Configuration round-trip validation failed")
        backup = self.directory / "before-first-ban.yml"
        if not backup.exists():
            atomic_write(backup, raw)
        atomic_write(self.config_path, candidate, stat.S_IMODE(version[6]), expected=version)
        return True

    def poll(self, now: datetime | None = None) -> None:
        now = now or datetime.now(timezone.utc)
        rows = self.read_messages()
        self.read_config()
        if self.state is None:
            if self.state_path.exists():
                state = json.loads(self.state_path.read_text())
                if (
                    not isinstance(state, dict) or state.get("version") != 1
                    or not isinstance(state.get("seen"), list)
                    or any(not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{64}", key) for key in state["seen"])
                    or not isinstance(state.get("cutoff"), str)
                ):
                    raise ValueError("Invalid persistent state; do not reset it automatically")
                self.cutoff = message_time(state["cutoff"])
                self.seen = set(state["seen"])
                self.state = state
            else:
                cutoff = now.replace(microsecond=0)
                seen = {message_key(row) for row in rows}
                state = {"version": 1, "cutoff": cutoff.isoformat(), "seen": sorted(seen)}
                atomic_write(self.state_path, json.dumps(state).encode())
                self.cutoff, self.seen, self.state = cutoff, seen, state
                emit("baseline", incoming_messages=len(rows), mode=self.mode)
        seen = self.seen.copy()
        changed = False
        for row in rows:
            key = message_key(row)
            if key in seen:
                continue
            username, _, timestamp, body = row
            if not isinstance(timestamp, str) or not isinstance(body, (str, type(None))):
                raise ValueError("Invalid private-message record")
            if message_time(timestamp) >= self.cutoff and self.pattern.search(body or ""):
                if self.mode == "enforce":
                    added = self.ban(username)
                    emit("banned" if added else "already_blacklisted", username=username, message_key=key)
                else:
                    emit("would_ban", username=username, message_key=key)
            seen.add(key)
            changed = True
        if changed:
            state = {**self.state, "seen": sorted(seen)}
            atomic_write(self.state_path, json.dumps(state).encode())
            self.state, self.seen = state, seen


def main() -> int:
    app = Path(os.environ.get("AUTOBAN_APP_DIR", "/app")).resolve()
    try:
        watcher = Watcher(app, policy(os.environ.get("AUTOBAN_TERMS_JSON", "[]")), os.environ.get("AUTOBAN_MODE", "monitor"))
        lock_fd = os.open(watcher.directory / "lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW, 0o600)
        with os.fdopen(lock_fd, "a") as lock:
            if not stat.S_ISREG(os.fstat(lock.fileno()).st_mode):
                raise ValueError("Lock must be a regular file")
            os.fchmod(lock.fileno(), 0o600)
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            emit("started", mode=watcher.mode)
            while True:
                watcher.poll()
                time.sleep(5)
    except Exception as error:
        # Exception text can contain secrets; SQLite codes are safe diagnostics.
        details = {"error_type": type(error).__name__}
        if isinstance(error, sqlite3.Error):
            details.update(
                sqlite_errorcode=getattr(error, "sqlite_errorcode", None),
                sqlite_errorname=getattr(error, "sqlite_errorname", None),
            )
        emit("error", **details)
        return 1


if __name__ == "__main__":
    sys.exit(main())
