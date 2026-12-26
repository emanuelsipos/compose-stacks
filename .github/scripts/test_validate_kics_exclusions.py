#!/usr/bin/env python3

import hashlib
import importlib.util
import io
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SCRIPT = Path(__file__).with_name("validate-kics-exclusions.py")
SPEC = importlib.util.spec_from_file_location("validate_kics_exclusions", SCRIPT)
validator = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(validator)


def metadata(path="stack/compose.yaml", similarity="a", version=3):
    return (
        f"{similarity * 64}\n"
        "12345678-1234-1234-1234-123456789abc\n"
        f"{path}\n"
        f"finding-v{version}:{'b' * 64}\n"
    ).encode("utf-8")


class ValidationErrorsTests(unittest.TestCase):
    def test_yaml_yml_and_both_fingerprint_versions_are_valid(self):
        paths = {Path("stack/compose.yaml"), Path("stack/fragment.yml")}
        for path in paths:
            for version in (2, 3):
                with self.subTest(path=path, version=version):
                    self.assertEqual(
                        validator.validation_errors(
                            {"finding": metadata(path, version=version)}, paths
                        ),
                        [],
                    )

    def test_metadata_errors_are_retained(self):
        valid = metadata()
        cases = (
            (b"too few\n", "four metadata lines"),
            (valid + b"extra\n", "four metadata lines"),
            (valid.replace(b"a" * 64, b"A" * 64), "invalid similarity ID"),
            (valid.replace(b"12345678-1234", b"not-a-query"), "invalid query ID"),
            (valid.replace(b"finding-v3:", b"finding-v1:"), "invalid finding fingerprint"),
            (valid.replace(b"b" * 64, b"B" * 64), "invalid finding fingerprint"),
        )
        for content, message in cases:
            with self.subTest(content=content):
                errors = validator.validation_errors(
                    {"finding": content}, {Path("stack/compose.yaml")}
                )
                self.assertEqual(len(errors), 1)
                self.assertIn(message, errors[0][2])

    def test_missing_absolute_and_parent_paths_are_invalid(self):
        for path in ("stack/missing.yaml", "/stack/compose.yaml", "../stack/compose.yaml"):
            with self.subTest(path=path):
                errors = validator.validation_errors(
                    {"finding": metadata(path)}, {Path("stack/compose.yaml")}
                )
                self.assertEqual(len(errors), 1)
                self.assertIn("invalid or missing Compose path", errors[0][2])

    def test_same_message_with_changed_content_has_a_new_identity(self):
        first = validator.validation_errors({"finding": b"old\n"}, set())[0]
        second = validator.validation_errors({"finding": b"new\n"}, set())[0]
        self.assertEqual(first[0], second[0])
        self.assertEqual(first[2], second[2])
        self.assertEqual(first[1], hashlib.sha256(b"old\n").hexdigest())
        self.assertNotEqual(first[1], second[1])

    def test_duplicate_identity_includes_own_and_partner_content_digests(self):
        first, second = metadata(), metadata(similarity="c")
        paths = {Path("stack/compose.yaml")}
        error = validator.validation_errors({"second": second, "first": first}, paths)[0]
        self.assertEqual(error[0], "second")
        self.assertIn("duplicate finding fingerprint", error[2])
        self.assertEqual(
            error[1], hashlib.sha256(second).hexdigest() + hashlib.sha256(first).hexdigest()
        )
        for exclusions in (
            {"first": metadata(similarity="d"), "second": second},
            {"first": first, "second": metadata(similarity="d")},
        ):
            with self.subTest(exclusions=exclusions):
                changed = validator.validation_errors(exclusions, paths)[0]
                self.assertEqual(error[2], changed[2])
                self.assertNotEqual(error[1], changed[1])


class ValidatorGitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(
            prefix="kics-validator-", dir=SCRIPT.resolve().parents[2]
        )
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.pending = set()
        for patch in (
            mock.patch.object(validator, "ROOT", self.root),
            mock.patch.object(validator, "EXCLUDE_DIR", self.root / ".kics-exclude"),
            mock.patch.dict("os.environ", {
                "GIT_CONFIG_NOSYSTEM": "1",
                "GIT_CONFIG_GLOBAL": str(self.root / "unused-gitconfig"),
                "GIT_TERMINAL_PROMPT": "0",
            }),
        ):
            patch.start()
            self.addCleanup(patch.stop)
        self.git("init", "-q", "--template=")
        self.write("stack/compose.yaml", "services: {}\n")
        self.write("stack/fragment.yml", "services: {}\n")
        self.write(".kics-exclude/README.md", "Exclusion metadata\n")
        self.write(".kics-exclude/first", metadata())
        self.write("notes.txt", "base\n")

    def git(self, *arguments):
        return subprocess.run(
            ["git", "-c", "user.name=KICS Test", "-c", "user.email=test@example.invalid",
             "-c", "commit.gpgsign=false", *arguments],
            cwd=self.root, check=True, capture_output=True,
        ).stdout.decode("utf-8").strip()

    def write(self, relative, content):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content.encode("utf-8") if isinstance(content, str) else content)
        self.pending.add(relative)

    def remove(self, relative):
        (self.root / relative).unlink()
        self.pending.add(relative)

    def commit(self):
        self.git("add", "--", *sorted(self.pending))
        self.git("commit", "-qm", "test snapshot")
        self.pending.clear()
        return self.git("rev-parse", "HEAD")

    def invoke(self, *arguments):
        stdout, stderr = io.StringIO(), io.StringIO()
        with (
            mock.patch("sys.argv", [str(SCRIPT), *arguments]),
            mock.patch("sys.stdout", stdout),
            mock.patch("sys.stderr", stderr),
        ):
            status = validator.main()
        return status, stdout.getvalue(), stderr.getvalue()

    def replace_with_symlink(self, relative):
        self.write("source.txt", (self.root / relative).read_bytes())
        self.remove(relative)
        (self.root / relative).symlink_to("../source.txt")

    def test_clean_local_and_pr_snapshots_pass(self):
        base = self.commit()
        self.write("notes.txt", "unrelated change\n")
        self.commit()
        for arguments in ((), ("--base", base)):
            with self.subTest(arguments=arguments):
                status, stdout, stderr = self.invoke(*arguments)
                self.assertEqual(status, 0, stderr)
                self.assertIn("Validated", stdout)
                self.assertNotIn("::warning::", stdout)
                self.assertEqual(stderr, "")

    def test_unchanged_baseline_warns_without_executing_baseline_validator(self):
        self.write(".kics-exclude/first", b"malformed\n")
        marker = self.root / "baseline-executed"
        self.write(
            ".github/scripts/validate-kics-exclusions.py",
            f"from pathlib import Path\nPath({str(marker)!r}).touch()\nraise SystemExit(99)\n",
        )
        base = self.commit()
        self.write("notes.txt", "unrelated change\n")
        self.commit()
        status, stdout, stderr = self.invoke("--base", base)
        self.assertEqual(status, 0, stderr)
        self.assertIn("::warning::", stdout)
        self.assertIn("first", stdout)
        self.assertIn("four metadata lines", stdout)
        self.assertEqual(stderr, "")
        self.assertFalse(marker.exists())

    def test_local_mode_does_not_grandfather_baseline_errors(self):
        self.write(".kics-exclude/first", b"malformed\n")
        self.commit()
        status, stdout, stderr = self.invoke()
        self.assertEqual(status, 1)
        self.assertIn("four metadata lines", stderr)
        self.assertNotIn("::warning::", stdout)

    def test_repaired_and_removed_baseline_errors_pass(self):
        self.write(".kics-exclude/first", b"malformed\n")
        base = self.commit()
        self.write(".kics-exclude/first", metadata())
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 0, stderr)
        self.remove(".kics-exclude/first")
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 0, stderr)

    def test_new_metadata_error_fails(self):
        base = self.commit()
        self.write(".kics-exclude/new", b"malformed\n")
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("new", stderr)
        self.assertIn("four metadata lines", stderr)

    def test_modified_malformed_content_with_the_same_message_fails(self):
        self.write(".kics-exclude/first", b"old\n")
        base = self.commit()
        self.write(".kics-exclude/first", b"new\n")
        self.commit()
        status, stdout, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("strict", stdout)
        self.assertIn("four metadata lines", stderr)

    def test_deleted_yaml_or_yml_path_adds_an_error_to_existing_baseline_errors(self):
        self.write(".kics-exclude/malformed", b"malformed\n")
        for path in ("stack/compose.yaml", "stack/fragment.yml"):
            with self.subTest(path=path):
                self.write(".kics-exclude/first", metadata(path))
                base = self.commit()
                self.remove(path)
                self.commit()
                status, stdout, stderr = self.invoke("--base", base)
                self.assertEqual(status, 1)
                self.assertIn("::warning::", stdout)
                self.assertIn("invalid or missing Compose path", stderr)
                self.assertIn(path, stderr)

    def test_unchanged_duplicate_warns_but_a_new_occurrence_fails(self):
        self.write(".kics-exclude/second", metadata(similarity="c"))
        base = self.commit()
        self.write("notes.txt", "unrelated change\n")
        self.commit()
        status, stdout, stderr = self.invoke("--base", base)
        self.assertEqual(status, 0, stderr)
        self.assertIn("::warning::", stdout)
        self.assertIn("duplicate finding fingerprint", stdout)
        self.write(".kics-exclude/third", metadata(similarity="d"))
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("third", stderr)
        self.assertIn("duplicate finding fingerprint", stderr)

    def test_each_declared_control_category_forces_strict_validation(self):
        controls = {
            ".github/scripts/": ".github/scripts/helper.py",
            ".github/workflows/": ".github/workflows/check.yml",
            ".kics-exclude/": ".kics-exclude/README.md",
            "kics-config.yaml": "kics-config.yaml",
            ".pre-commit-config.yaml": ".pre-commit-config.yaml",
        }
        self.assertEqual(set(validator.CONTROL_PATHS), set(controls))
        self.write(".kics-exclude/first", b"malformed\n")
        base = self.commit()
        for category, path in controls.items():
            with self.subTest(category=category):
                self.write(path, "# changed control\n")
                previous, base = base, self.commit()
                status, stdout, stderr = self.invoke("--base", previous)
                self.assertEqual(status, 1)
                self.assertIn("strict", stdout)
                self.assertNotIn("::warning::", stdout)
                self.assertIn("four metadata lines", stderr)

    def test_base_requires_an_existing_full_commit_sha(self):
        base = self.commit()
        blob = self.git("rev-parse", "HEAD:stack/compose.yaml")
        for ref in ("HEAD", base[:12], "g" * 40, "f" * 39, "f" * 41,
                    "f" * 40, "f" * 64, blob, "", " "):
            with self.subTest(ref=ref):
                status, _, stderr = self.invoke("--base", ref)
                self.assertEqual(status, 1)
                self.assertIn("validation failed", stderr)

    def test_base_argument_requires_a_value(self):
        with self.assertRaises(SystemExit) as error:
            self.invoke("--base")
        self.assertEqual(error.exception.code, 2)

    def test_pr_mode_ignores_uncommitted_exclusions_paths_and_controls(self):
        base = self.commit()
        self.write("notes.txt", "committed unrelated change\n")
        self.commit()
        self.write(".kics-exclude/first", b"uncommitted error\n")
        self.write("kics-config.yaml", "# uncommitted control\n")
        self.remove("stack/compose.yaml")
        status, stdout, stderr = self.invoke("--base", base)
        self.assertEqual(status, 0, stderr)
        self.assertNotIn("::warning::", stdout)
        self.assertNotIn("strict", stdout)
        self.assertEqual(self.invoke()[0], 1)

    def test_uncommitted_repair_cannot_hide_a_committed_error(self):
        base = self.commit()
        self.write(".kics-exclude/first", b"committed error\n")
        self.commit()
        self.write(".kics-exclude/first", metadata())
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("four metadata lines", stderr)
        self.assertEqual(self.invoke()[0], 0)

    def test_snapshot_retains_yaml_yml_and_metadata_but_skips_control_yaml(self):
        self.write(".github/workflows/check.yml", "jobs: {}\n")
        self.write(".kics-exclude/example.yml", metadata("stack/fragment.yml", version=2))
        ref = self.commit()
        self.write(".kics-exclude/first", b"not committed\n")
        exclusions, paths = validator.git_snapshot(ref)
        self.assertEqual(exclusions, {
            "first": metadata(),
            "example.yml": metadata("stack/fragment.yml", version=2),
        })
        self.assertEqual(paths, {Path("stack/compose.yaml"), Path("stack/fragment.yml")})

    def test_committed_exclusion_and_compose_symlinks_fail_closed(self):
        for relative in (".kics-exclude/first", "stack/compose.yaml"):
            with self.subTest(relative=relative):
                original = (self.root / relative).read_bytes()
                base = self.commit()
                self.replace_with_symlink(relative)
                self.commit()
                with self.assertRaisesRegex(ValueError, "unsupported file mode"):
                    validator.git_snapshot("HEAD")
                status, _, stderr = self.invoke("--base", base)
                self.assertEqual(status, 1)
                self.assertIn(relative, stderr)
                self.remove(relative)
                self.write(relative, original)

    def test_local_exclusion_symlink_fails_closed(self):
        self.replace_with_symlink(".kics-exclude/first")
        status, _, stderr = self.invoke()
        self.assertEqual(status, 1)
        self.assertIn("first", stderr)

    def test_local_compose_symlink_fails_closed(self):
        self.replace_with_symlink("stack/compose.yaml")
        status, _, stderr = self.invoke()
        self.assertEqual(status, 1, stderr)

    def test_malformed_utf8_in_baseline_fails_closed(self):
        self.write(".kics-exclude/first", b"\xff\n")
        base = self.commit()
        self.write("notes.txt", "unrelated change\n")
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("validation failed", stderr)

    def test_malformed_baseline_cannot_be_hidden_by_a_strict_control_change(self):
        self.write(".kics-exclude/first", b"\xff\n")
        base = self.commit()
        self.write(".kics-exclude/first", metadata())
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("validation failed", stderr)

    def test_missing_exclusion_tree_fails_closed(self):
        self.commit()
        self.remove(".kics-exclude/first")
        self.remove(".kics-exclude/README.md")
        base = self.commit()
        self.write(".kics-exclude/README.md", "restored\n")
        self.commit()
        status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("validation failed", stderr)

    def test_local_exclusion_directory_symlink_fails_closed(self):
        directory = self.root / ".kics-exclude"
        directory.rename(self.root / "metadata")
        directory.symlink_to("metadata", target_is_directory=True)
        status, _, stderr = self.invoke()
        self.assertEqual(status, 1)
        self.assertIn("exclusion directory", stderr)

    def test_local_compose_ancestor_symlink_does_not_supply_valid_targets(self):
        directory = self.root / "stack"
        directory.rename(self.root / ".github")
        directory.symlink_to(".github", target_is_directory=True)
        status, _, stderr = self.invoke()
        self.assertEqual(status, 1)
        self.assertIn("Compose directory", stderr)

    def test_unreferenced_compose_directory_symlink_is_rejected(self):
        (self.root / "extra-stack").symlink_to("stack", target_is_directory=True)
        status, _, stderr = self.invoke()
        self.assertEqual(status, 1)
        self.assertIn("Compose directory", stderr)

    def test_mode_only_control_change_forces_strict_validation(self):
        self.write(".kics-exclude/first", b"malformed\n")
        base = self.commit()
        (self.root / ".kics-exclude/first").chmod(0o755)
        self.pending.add(".kics-exclude/first")
        self.commit()
        status, stdout, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("strict", stdout)
        self.assertIn("four metadata lines", stderr)

    def test_deleted_and_renamed_controls_force_strict_validation(self):
        self.write(".kics-exclude/first", b"malformed\n")
        self.write("kics-config.yaml", "# control\n")
        base = self.commit()
        self.remove("kics-config.yaml")
        self.commit()
        status, stdout, _ = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("strict", stdout)
        self.write("kics-config.yaml", "# control\n")
        base = self.commit()
        self.remove("kics-config.yaml")
        self.write("renamed.txt", "# control\n")
        self.commit()
        status, stdout, _ = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("strict", stdout)

    def test_unrelated_commit_cannot_be_used_as_a_baseline(self):
        base = self.commit()
        tree = self.git("rev-parse", f"{base}^{{tree}}")
        unrelated = self.git("commit-tree", tree, "-m", "unrelated snapshot")
        status, _, stderr = self.invoke("--base", unrelated)
        self.assertEqual(status, 1)
        self.assertIn("validation failed", stderr)

    def test_malformed_utf8_in_current_or_local_exclusions_fails_closed(self):
        base = self.commit()
        self.write(".kics-exclude/first", b"\xff\n")
        self.commit()
        for arguments in ((), ("--base", base)):
            with self.subTest(arguments=arguments):
                status, _, stderr = self.invoke(*arguments)
                self.assertEqual(status, 1)
                self.assertIn("validation failed", stderr)

    def test_invalid_git_snapshot_ref_raises_nonzero_git_failure(self):
        self.commit()
        with self.assertRaises(subprocess.CalledProcessError) as error:
            validator.git_snapshot("missing-ref")
        self.assertNotEqual(error.exception.returncode, 0)

    def test_main_fails_closed_on_nonzero_snapshot_command(self):
        base = self.commit()
        error = subprocess.CalledProcessError(128, ["git", "ls-tree", "HEAD"])
        with mock.patch.object(validator, "git_snapshot", side_effect=error):
            status, _, stderr = self.invoke("--base", base)
        self.assertEqual(status, 1)
        self.assertIn("validation failed", stderr)


if __name__ == "__main__":
    unittest.main()
