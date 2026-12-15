from contextlib import nullcontext, redirect_stdout
from datetime import datetime, timedelta, timezone
import io
import json
import os
from pathlib import Path
import sqlite3
import stat
import sys
import tempfile
import unittest
from unittest import mock

from ruamel.yaml import YAML

import autoban


NOW = datetime(2030, 1, 1, tzinfo=timezone.utc)
CONFIG = '''# Preserve this comment.
soulseek:
  username: "example-user"
transfers:
  groups:
    blacklisted:
      members:
        - existing-user # Preserve this too.
    default:
      upload:
        slots: 3
'''


class PolicyTests(unittest.TestCase):
    def test_literal_case_and_boundaries(self):
        pattern = autoban.policy('["blockedword", "blockedwords", "c++"]')
        for text in ("BLOCKEDWORD!", "a blockedwords message", "c++"):
            with self.subTest(text=text):
                self.assertIsNotNone(pattern.search(text))
        for text in ("unblockedword", "blockedword_suffix", "ccc", "ordinary profanity"):
            with self.subTest(text=text):
                self.assertIsNone(pattern.search(text))

    def test_invalid_or_empty_policy_is_rejected(self):
        for value in ('[]', '{}', 'null', '[""]', '[null]', '["   "]', '["a\\nb"]', 'invalid'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                autoban.policy(value)


class WatcherTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.app = Path(self.temporary.name)
        (self.app / "data").mkdir()
        self.config = self.app / "slskd.yml"
        self.config.write_text(CONFIG)
        self.config.chmod(0o640)
        self.db = sqlite3.connect(self.app / "data/messaging.db")
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute(
            "CREATE TABLE PrivateMessages (Username TEXT NOT NULL, Id INTEGER NOT NULL, "
            "Timestamp TEXT NOT NULL, Message TEXT, Direction INTEGER NOT NULL, "
            "WasReplayed INTEGER DEFAULT 0, PRIMARY KEY (Username, Id, Timestamp))"
        )
        self.db.commit()
        self.output = io.StringIO()
        self.capture = redirect_stdout(self.output)
        self.capture.__enter__()

    def tearDown(self):
        self.capture.__exit__(None, None, None)
        self.db.close()
        self.temporary.cleanup()

    def watcher(self, mode="enforce"):
        return autoban.Watcher(self.app, autoban.policy('["blockedword"]'), mode)

    def insert(self, username, offset=1, direction=1, body="blockedword", ident=1, replayed=0):
        timestamp = (NOW + timedelta(seconds=offset)).replace(tzinfo=None).isoformat(sep=" ")
        self.db.execute(
            "INSERT INTO PrivateMessages VALUES (?, ?, ?, ?, ?, ?)",
            (username, ident, timestamp, body, direction, replayed),
        )
        self.db.commit()

    def members(self):
        return YAML(typ="safe").load(self.config.read_text())["transfers"]["groups"]["blacklisted"]["members"]

    def events(self):
        return [json.loads(line) for line in self.output.getvalue().splitlines()]

    def test_baseline_never_bans_historical_senders(self):
        self.insert("historical-user", offset=-100)
        watcher = self.watcher()
        watcher.poll(NOW)
        self.assertEqual(self.members(), ["existing-user"])
        self.assertEqual(self.config.read_text(), CONFIG)
        self.assertEqual(self.events(), [{"event": "baseline", "incoming_messages": 1, "mode": "enforce"}])

    def test_new_incoming_only_and_unrelated_config_preserved(self):
        watcher = self.watcher()
        watcher.poll(NOW)
        self.insert("new-user")
        self.insert("outgoing-user", direction=0)
        watcher.poll(NOW + timedelta(seconds=2))
        self.assertEqual(self.members(), ["existing-user", "new-user"])
        after = self.config.read_text()
        self.assertIn('# Preserve this comment.', after)
        self.assertIn('username: "example-user"', after)
        self.assertIn('# Preserve this too.', after)
        self.assertIn('slots: 3', after)
        self.assertEqual(stat.S_IMODE(self.config.stat().st_mode), 0o640)
        backup = self.app / ".autoban/before-first-ban.yml"
        self.assertEqual(backup.read_text(), CONFIG)
        self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)
        self.assertEqual(stat.S_IMODE(watcher.state_path.stat().st_mode), 0o600)
        self.insert("second-user", offset=3)
        watcher.poll(NOW + timedelta(seconds=4))
        self.assertEqual(backup.read_text(), CONFIG)

    def test_replay_and_restart_are_idempotent(self):
        watcher = self.watcher()
        watcher.poll(NOW)
        self.insert("new-user", replayed=1)
        watcher.poll(NOW + timedelta(seconds=2))
        self.db.execute("UPDATE PrivateMessages SET WasReplayed=0")
        self.db.commit()
        watcher.poll(NOW + timedelta(seconds=3))
        self.watcher().poll(NOW + timedelta(seconds=4))
        self.assertEqual(self.members(), ["existing-user", "new-user"])
        self.assertEqual(sum(event["event"] == "banned" for event in self.events()), 1)

    def test_monitor_and_mode_change_do_not_backfill(self):
        watcher = self.watcher(mode="monitor")
        watcher.poll(NOW)
        self.insert("monitor-user")
        watcher.poll(NOW + timedelta(seconds=2))
        self.assertEqual(self.members(), ["existing-user"])
        self.watcher().poll(NOW + timedelta(seconds=3))
        self.assertEqual(self.members(), ["existing-user"])
        self.assertEqual(sum(event["event"] == "would_ban" for event in self.events()), 1)
        self.assertFalse((self.app / ".autoban/before-first-ban.yml").exists())

    def test_old_messages_introduced_after_baseline_are_skipped(self):
        watcher = self.watcher()
        watcher.poll(NOW)
        self.insert("old-replayed-user", offset=-86400, replayed=1)
        watcher.poll(NOW + timedelta(seconds=2))
        self.assertEqual(self.members(), ["existing-user"])

    def test_adversarial_username_is_data_not_code_or_yaml(self):
        watcher = self.watcher()
        watcher.poll(NOW)
        username = 'user\'"; $(touch never-created)\n- injected: true'
        self.insert(username, body="private text blockedword")
        watcher.poll(NOW + timedelta(seconds=2))
        self.assertIn(username, self.members())
        self.assertFalse((self.app / "never-created").exists())
        self.assertNotIn("private text", self.output.getvalue())
        self.assertNotIn("blockedword", self.output.getvalue())
        self.assertEqual(self.events()[-1]["username"], username)

    def test_concurrent_config_change_is_not_overwritten(self):
        expected = autoban.fingerprint(self.config)
        self.config.write_text(CONFIG + "# Concurrent edit.\n")
        with self.assertRaises(RuntimeError):
            autoban.atomic_write(self.config, b"unexpected", expected=expected)
        self.assertTrue(self.config.read_text().endswith("# Concurrent edit.\n"))
        self.assertEqual(list(self.app.glob(".slskd.yml.*")), [])

    def test_failed_config_update_is_retried(self):
        watcher = self.watcher()
        watcher.poll(NOW)
        self.insert("retry-user")
        original = autoban.atomic_write

        def fail_config(path, *args, **kwargs):
            if path == self.config:
                raise RuntimeError("Synthetic write conflict")
            return original(path, *args, **kwargs)

        with mock.patch("autoban.atomic_write", side_effect=fail_config), self.assertRaises(RuntimeError):
            watcher.poll(NOW + timedelta(seconds=2))
        self.assertEqual(self.members(), ["existing-user"])
        watcher.poll(NOW + timedelta(seconds=3))
        self.assertEqual(self.members(), ["existing-user", "retry-user"])

    def test_failed_state_write_remains_retryable(self):
        watcher = self.watcher()
        watcher.poll(NOW)
        self.insert("retry-user")
        original = autoban.atomic_write

        def fail_state(path, *args, **kwargs):
            if path == watcher.state_path:
                raise OSError("Synthetic full disk")
            return original(path, *args, **kwargs)

        with mock.patch("autoban.atomic_write", side_effect=fail_state), self.assertRaises(OSError):
            watcher.poll(NOW + timedelta(seconds=2))
        watcher.poll(NOW + timedelta(seconds=3))
        persisted = json.loads(watcher.state_path.read_text())
        self.assertEqual(len(persisted["seen"]), 1)
        self.assertEqual(self.members(), ["existing-user", "retry-user"])

    def test_failed_backup_does_not_modify_configuration(self):
        watcher = self.watcher()
        backup = self.app / ".autoban/before-first-ban.yml"
        original = autoban.atomic_write

        def fail_backup(path, *args, **kwargs):
            if path == backup:
                raise OSError("Synthetic backup write failure")
            return original(path, *args, **kwargs)

        with mock.patch("autoban.atomic_write", side_effect=fail_backup), self.assertRaises(OSError):
            watcher.ban("new-user")
        self.assertFalse(backup.exists())
        self.assertEqual(self.config.read_text(), CONFIG)

    def test_corrupt_state_is_not_rebaselined(self):
        watcher = self.watcher()
        watcher.state_path.write_text("not-json")
        with self.assertRaises(ValueError):
            watcher.poll(NOW)
        self.assertEqual(watcher.state_path.read_text(), "not-json")
        self.assertEqual(self.members(), ["existing-user"])

    def test_disabled_config_watcher_refuses_enforcement(self):
        self.config.write_text(CONFIG + "flags:\n  no_config_watch: true\n")
        with self.assertRaises(ValueError):
            self.watcher().poll(NOW)
        self.watcher(mode="monitor").poll(NOW)

    def test_aliased_blacklist_is_not_allowed_to_change_other_groups(self):
        for groups in (
            "    default: &shared\n      members: [existing-user]\n    blacklisted: *shared\n",
            "    default:\n      members: &shared [existing-user]\n    blacklisted:\n      members: *shared\n",
            "    default: &shared\n      members: [existing-user]\n    blacklisted:\n      <<: *shared\n",
        ):
            config = "transfers:\n  groups:\n" + groups
            self.config.write_text(config)
            with self.subTest(config=config), self.assertRaises(ValueError):
                self.watcher().ban("new-user")
            self.assertEqual(self.config.read_text(), config)

    def test_wal_reads_do_not_modify_database(self):
        self.insert("wal-user")
        files = [self.app / "data/messaging.db", self.app / "data/messaging.db-wal"]
        before = [path.read_bytes() for path in files]
        rows = self.watcher().read_messages()
        self.assertEqual(rows[0][0], "wal-user")
        self.assertEqual([path.read_bytes() for path in files], before)

    def test_wal_cleanup_and_recreation_do_not_interrupt_polling(self):
        self.insert("historical-user", offset=-1)
        watcher = self.watcher()
        watcher.poll(NOW)
        self.db.close()
        database = self.app / "data/messaging.db"
        data = database.parent
        for cycle in range(2):
            self.assertFalse(Path(str(database) + "-wal").exists())
            self.assertFalse(Path(str(database) + "-shm").exists())
            data.chmod(0o555)
            try:
                with self.assertRaises(sqlite3.OperationalError):
                    watcher.read_messages()
            finally:
                data.chmod(0o700)
            before = database.read_bytes()
            watcher.poll(NOW + timedelta(seconds=cycle + 1))
            self.assertEqual(database.read_bytes(), before)
            self.db = sqlite3.connect(database)
            self.insert(f"new-user-{cycle}", offset=cycle + 1)
            self.assertTrue(Path(str(database) + "-wal").exists())
            watcher.poll(NOW + timedelta(seconds=cycle + 2))
            self.db.close()
        self.assertEqual(self.members(), ["existing-user", "new-user-0", "new-user-1"])
        self.assertEqual(sum(event["event"] == "baseline" for event in self.events()), 1)

    def test_production_connection_rejects_database_writes(self):
        connect = sqlite3.connect
        connections = []

        def capture(*args, **kwargs):
            connection = connect(*args, **kwargs)
            connections.append(connection)
            return connection

        try:
            with mock.patch("autoban.sqlite3.connect", side_effect=capture), mock.patch("autoban.contextlib.closing", side_effect=nullcontext):
                self.watcher().read_messages()
            connection = connections[0]
            self.assertEqual(connection.execute("PRAGMA query_only").fetchone()[0], 1)
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("DELETE FROM PrivateMessages")
            connection.execute("PRAGMA query_only=OFF")
            with self.assertRaises(sqlite3.OperationalError):
                connection.execute("DELETE FROM PrivateMessages")
        finally:
            for connection in connections:
                connection.close()

    def test_sqlite_errors_log_codes_not_exception_text(self):
        error = sqlite3.OperationalError("example-private-value")
        error.sqlite_errorcode = sqlite3.SQLITE_CANTOPEN
        error.sqlite_errorname = "SQLITE_CANTOPEN"
        with mock.patch.dict(os.environ, {"AUTOBAN_APP_DIR": str(self.app), "AUTOBAN_TERMS_JSON": '["blockedword"]'}), mock.patch.object(autoban.Watcher, "read_messages", side_effect=error):
            self.assertEqual(autoban.main(), 1)
        self.assertNotIn("example-private-value", self.output.getvalue())
        self.assertEqual(self.events()[-1], {
            "event": "error", "error_type": "OperationalError",
            "sqlite_errorcode": sqlite3.SQLITE_CANTOPEN, "sqlite_errorname": "SQLITE_CANTOPEN",
        })

    def test_parser_errors_do_not_log_configuration_content(self):
        self.config.write_text("soulseek: {password: example-private-value\n")
        with mock.patch.dict(os.environ, {"AUTOBAN_APP_DIR": str(self.app), "AUTOBAN_TERMS_JSON": '["blockedword"]'}), mock.patch.object(sys, "argv", ["autoban.py"]):
            self.assertEqual(autoban.main(), 1)
        self.assertNotIn("example-private-value", self.output.getvalue())
        self.assertEqual(self.events()[-1]["event"], "error")


if __name__ == "__main__":
    unittest.main()
