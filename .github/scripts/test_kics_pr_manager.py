#!/usr/bin/env python3

import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from urllib.error import HTTPError
from unittest import mock


SCRIPT = Path(__file__).with_name("kics-pr-manager.py")
SPEC = importlib.util.spec_from_file_location("kics_pr_manager", SCRIPT)
kics_pr_manager = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(kics_pr_manager)


def finding(similarity_id: str = "a" * 64) -> dict:
    return {
        "query_id": "query-id",
        "query_name": "No New Privileges Not Set",
        "severity": "HIGH",
        "description": "description",
        "file_name": "stack/compose.yaml",
        "line": 12,
        "similarity_id": similarity_id,
        "issue_type": "MissingAttribute",
        "search_key": "services.app.security_opt",
        "expected_value": "required",
        "actual_value": "missing",
        "fingerprint": "b" * 64,
        "ambiguous": False,
        "v3_supported": True,
    }


class KicsPRManagerTests(unittest.TestCase):
    def test_parse_reopen_accepts_all_and_hex_prefixes(self):
        self.assertEqual(kics_pr_manager.parse_reopen("all"), {"*"})
        self.assertEqual(
            kics_pr_manager.parse_reopen("abcdef12,0123456789"),
            {"abcdef12", "0123456789"},
        )

    def test_parse_reopen_rejects_short_or_non_lowercase_hex(self):
        for value in ("abc", "ABCDEF12", "not-hex!!"):
            with self.subTest(value=value):
                with self.assertRaises(kics_pr_manager.argparse.ArgumentTypeError):
                    kics_pr_manager.parse_reopen(value)

    def test_exclude_filename_and_file_are_deterministic(self):
        item = finding()
        expected = (
            "HIGH_No-New-Privileges-Not-Set_stack-compose.yaml_L12_bbbbbbbb"
        )
        self.assertEqual(kics_pr_manager.exclude_filename(item), expected)

        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(
                kics_pr_manager, "KICS_EXCLUDE_DIR", str(Path(directory) / "exclude")
            ):
                created, name = kics_pr_manager.apply_exclude_file(item)
                content = kics_pr_manager.excl_path(item).read_text()

        self.assertTrue(created)
        self.assertEqual(name, expected)
        self.assertEqual(
            content,
            f"{item['similarity_id']}\n{item['query_id']}\n{item['file_name']}\n"
            f"finding-v3:{item['fingerprint']}\n",
        )

    def test_prefetch_indexes_only_exact_fingerprint_markers(self):
        fingerprint = "b" * 64
        similarity = "a" * 64
        prs = [{
            "body": (
                f"<!-- kics-finding-v3:{fingerprint} -->\n"
                f"<!-- kics-sim:{similarity} -->"
            ),
            "state": "open",
        }]
        with mock.patch.object(kics_pr_manager, "gh", return_value=prs):
            index = kics_pr_manager.prefetch_all_kics_prs("token", "owner/repo")

        self.assertIs(index[fingerprint], prs[0])
        self.assertNotIn(similarity, index)

    def test_prefetch_prefers_open_pr_over_closed_history(self):
        fingerprint = "b" * 64
        prs = [
            {"body": f"<!-- kics-finding-v3:{fingerprint} -->", "state": "closed"},
            {"body": f"<!-- kics-finding-v3:{fingerprint} -->", "state": "open"},
        ]
        with mock.patch.object(kics_pr_manager, "gh", return_value=prs):
            index = kics_pr_manager.prefetch_all_kics_prs("token", "owner/repo")

        self.assertIs(index[fingerprint], prs[1])

    def test_prefetch_rejects_multiple_open_exact_markers(self):
        fingerprint = "b" * 64
        prs = [
            {"body": f"<!-- kics-finding-v3:{fingerprint} -->", "state": "open"},
            {"body": f"<!-- kics-finding-v3:{fingerprint} -->", "state": "open"},
        ]
        with mock.patch.object(kics_pr_manager, "gh", return_value=prs):
            with self.assertRaisesRegex(
                kics_pr_manager.GitHubAPIError, "Multiple open pull requests"
            ):
                kics_pr_manager.prefetch_all_kics_prs("token", "owner/repo")

    def test_find_pr_does_not_use_legacy_ids(self):
        item = finding()
        self.assertIsNone(
            kics_pr_manager.find_pr(
                item, {item["similarity_id"]: {"state": "open"}}
            )
        )

    def test_load_findings_marks_duplicate_semantic_identities_ambiguous(self):
        first = finding()
        duplicate = dict(first, similarity_id="c" * 64, line=99)
        data = {
            "queries": [{
                "query_id": first["query_id"],
                "query_name": first["query_name"],
                "severity": first["severity"],
                "files": [first, duplicate],
            }]
        }
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results.json"
            results.write_text(json.dumps(data))

            loaded = kics_pr_manager.load_findings(str(results))

        self.assertEqual(len(loaded), 2)
        self.assertTrue(all(item["ambiguous"] for item in loaded))

    def test_load_findings_fingerprint_ignores_location(self):
        first = finding()
        data = {
            "queries": [{
                "query_id": first["query_id"],
                "query_name": first["query_name"],
                "severity": first["severity"],
                "files": [first],
            }]
        }
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results.json"
            results.write_text(json.dumps(data))
            original = kics_pr_manager.load_findings(str(results))[0]
            data["queries"][0]["files"][0]["line"] = 99
            results.write_text(json.dumps(data))
            moved = kics_pr_manager.load_findings(str(results))[0]

        self.assertEqual(original["fingerprint"], moved["fingerprint"])

    def test_load_findings_fingerprint_changes_with_semantics(self):
        first = finding()
        data = {
            "queries": [{
                "query_id": first["query_id"],
                "query_name": first["query_name"],
                "severity": first["severity"],
                "files": [first],
            }]
        }
        with tempfile.TemporaryDirectory() as directory:
            results = Path(directory) / "results.json"
            results.write_text(json.dumps(data))
            original = kics_pr_manager.load_findings(str(results))[0]
            data["queries"][0]["files"][0]["actual_value"] = "changed"
            results.write_text(json.dumps(data))
            changed = kics_pr_manager.load_findings(str(results))[0]

        self.assertNotEqual(original["fingerprint"], changed["fingerprint"])

    def test_ambiguous_finding_skips_git_operations(self):
        item = dict(finding(), ambiguous=True)
        with mock.patch.object(kics_pr_manager, "create_branch_from_origin") as create:
            result = kics_pr_manager.process_finding(
                item, {}, "token", "owner/repo", "main", False, "main", set(), [1]
            )

        self.assertEqual(result, "ambiguous")
        create.assert_not_called()

    def test_unsupported_v3_finding_skips_git_operations(self):
        item = dict(finding(), v3_supported=False)
        with mock.patch.object(kics_pr_manager, "create_branch_from_origin") as create:
            result = kics_pr_manager.process_finding(
                item, {}, "token", "owner/repo", "main", False, "main", set(), [1]
            )

        self.assertEqual(result, "unsupported")
        create.assert_not_called()

    def test_unsupported_targets_rejected_before_lookups_or_mutations(self):
        for file_name in ("stack/Dockerfile", "stack/Dockerfile.dev", "stack/config.json"):
            for dry_run in (False, True):
                with self.subTest(file_name=file_name, dry_run=dry_run):
                    item = dict(finding(), file_name=file_name)
                    budget = [1]
                    with (
                        mock.patch.multiple(
                            kics_pr_manager,
                            fingerprint_match_on_disk=mock.DEFAULT,
                            find_pr=mock.DEFAULT,
                            apply_exclude_file=mock.DEFAULT,
                            open_pr=mock.DEFAULT,
                        ) as operations,
                        mock.patch.object(
                            Path, "write_text", side_effect=AssertionError("disk write")
                        ),
                        mock.patch.object(
                            kics_pr_manager.subprocess, "run",
                            side_effect=AssertionError("git command"),
                        ),
                        mock.patch.object(
                            kics_pr_manager, "urlopen",
                            side_effect=AssertionError("network request"),
                        ),
                        mock.patch("sys.stdout", new_callable=io.StringIO) as output,
                    ):
                        result = kics_pr_manager.process_finding(
                            item, {}, "token", "owner/repo", "main", dry_run,
                            "main", set(), budget,
                        )

                    self.assertEqual(result, "unsupported")
                    self.assertIn("unsupported target", output.getvalue())
                    self.assertEqual(budget, [1])
                    for operation in operations.values():
                        operation.assert_not_called()

    def test_main_reports_unsupported_target_and_exits_nonzero(self):
        with (
            mock.patch("sys.argv", [
                str(SCRIPT), "--kics", "results.json", "--repo", "owner/repo",
                "--token", "token", "--dry-run",
            ]),
            mock.patch.object(
                kics_pr_manager, "load_findings",
                return_value=[dict(finding(), file_name="stack/Dockerfile")],
            ),
            mock.patch.object(kics_pr_manager, "ensure_label"),
            mock.patch.object(kics_pr_manager, "prefetch_all_kics_prs", return_value={}),
            mock.patch.object(kics_pr_manager, "current_branch", return_value="main"),
            mock.patch.object(
                Path, "write_text", side_effect=AssertionError("disk write")
            ),
            mock.patch.object(
                kics_pr_manager.subprocess, "run",
                side_effect=AssertionError("git command"),
            ),
            mock.patch.object(
                kics_pr_manager, "urlopen", side_effect=AssertionError("network request")
            ),
            mock.patch("sys.stdout", new_callable=io.StringIO) as output,
        ):
            with self.assertRaises(SystemExit) as raised:
                kics_pr_manager.main()

        self.assertNotEqual(raised.exception.code, 0)
        self.assertIn("could not receive semantic suppression PRs", str(raised.exception))
        self.assertRegex(output.getvalue(), r"unsupported\s+: 1\b")

    def test_load_findings_rejects_non_string_semantic_fields(self):
        for field, value in (
            ("search_key", None),
            ("search_key", 1),
            ("actual_value", None),
            ("actual_value", 1),
        ):
            with self.subTest(field=field, value=value):
                item = dict(finding(), **{field: value})
                data = {
                    "queries": [{
                        "query_id": item["query_id"],
                        "query_name": item["query_name"],
                        "severity": item["severity"],
                        "files": [item],
                    }]
                }
                with tempfile.TemporaryDirectory() as directory:
                    results = Path(directory) / "results.json"
                    results.write_text(json.dumps(data))
                    loaded = kics_pr_manager.load_findings(str(results))

                self.assertFalse(loaded[0]["v3_supported"])

    def test_prefetch_fails_closed_on_later_page_error(self):
        page = [{"body": "", "state": "closed"}] * 100
        with mock.patch.object(
            kics_pr_manager,
            "gh",
            side_effect=[page, kics_pr_manager.GitHubAPIError("rate limited")],
        ):
            with self.assertRaises(kics_pr_manager.GitHubAPIError):
                kics_pr_manager.prefetch_all_kics_prs("token", "owner/repo")

    def test_prefetch_rejects_invalid_api_data(self):
        with mock.patch.object(kics_pr_manager, "gh", return_value=None):
            with self.assertRaises(kics_pr_manager.GitHubAPIError):
                kics_pr_manager.prefetch_all_kics_prs("token", "owner/repo")

    def test_gh_allows_only_expected_not_found(self):
        not_found = HTTPError("url", 404, "missing", {}, io.BytesIO(b"missing"))
        try:
            with mock.patch.object(kics_pr_manager, "urlopen", side_effect=not_found):
                self.assertIsNone(
                    kics_pr_manager.gh(
                        "GET", "/missing", "token", allow_not_found=True
                    )
                )
        finally:
            not_found.close()

        server_error = HTTPError("url", 500, "error", {}, io.BytesIO(b"error"))
        try:
            with mock.patch.object(kics_pr_manager, "urlopen", side_effect=server_error):
                with self.assertRaises(kics_pr_manager.GitHubAPIError):
                    kics_pr_manager.gh("GET", "/broken", "token")
        finally:
            server_error.close()

    def test_open_pr_state_skips_all_git_operations(self):
        item = finding()
        existing = {
            item["fingerprint"]: {"state": "open", "number": 42, "merged_at": None}
        }
        with (
            mock.patch.object(kics_pr_manager, "excl_path", return_value=Path("missing")),
            mock.patch.object(kics_pr_manager, "fingerprint_match_on_disk", return_value=""),
            mock.patch.object(kics_pr_manager, "create_branch_from_origin") as create,
        ):
            result = kics_pr_manager.process_finding(
                item, existing, "token", "owner/repo", "main", False, "main", set(), [1]
            )

        self.assertEqual(result, "open")
        create.assert_not_called()

    def test_untracked_remote_branch_fails_before_checkout(self):
        item = finding()
        with (
            mock.patch.object(kics_pr_manager, "excl_path", return_value=Path("missing")),
            mock.patch.object(kics_pr_manager, "fingerprint_match_on_disk", return_value=""),
            mock.patch.object(kics_pr_manager, "remote_branch_exists", return_value=True),
            mock.patch.object(kics_pr_manager, "create_branch_from_origin") as create,
            mock.patch.object(kics_pr_manager, "open_pr") as open_pr,
            mock.patch.object(kics_pr_manager.subprocess, "run"),
        ):
            result = kics_pr_manager.process_finding(
                item, {}, "token", "owner/repo", "main", False, "main", set(), [1]
            )

        self.assertEqual(result, "error")
        create.assert_not_called()
        open_pr.assert_not_called()

    def test_dry_run_respects_pr_budget(self):
        for file_name in ("stack/compose.yaml", "stack/compose.yml"):
            with self.subTest(file_name=file_name):
                item = dict(finding(), file_name=file_name)
                with (
                    mock.patch.object(
                        kics_pr_manager, "excl_path", return_value=Path("missing")
                    ),
                    mock.patch.object(
                        kics_pr_manager, "fingerprint_match_on_disk", return_value=""
                    ),
                    mock.patch.object(
                        kics_pr_manager, "apply_exclude_file"
                    ) as apply_exclude,
                    mock.patch.object(
                        kics_pr_manager.subprocess, "run",
                        side_effect=AssertionError("git command"),
                    ),
                    mock.patch.object(
                        kics_pr_manager, "urlopen",
                        side_effect=AssertionError("network request"),
                    ),
                ):
                    exhausted = kics_pr_manager.process_finding(
                        item, {}, "token", "owner/repo", "main", True, "main", set(), [0]
                    )
                    available = kics_pr_manager.process_finding(
                        item, {}, "token", "owner/repo", "main", True, "main", set(), [1]
                    )

                self.assertEqual(exhausted, "rate-limited")
                self.assertEqual(available, "would-open")
                apply_exclude.assert_not_called()

    def test_pr_limit_is_bounded_positive_integer(self):
        self.assertEqual(kics_pr_manager.bounded_positive_integer("20"), 20)
        for value in ("0", "101", "nope"):
            with self.subTest(value=value):
                with self.assertRaises(kics_pr_manager.argparse.ArgumentTypeError):
                    kics_pr_manager.bounded_positive_integer(value)


if __name__ == "__main__":
    unittest.main()
