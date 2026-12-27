#!/usr/bin/env python3
"""Tests of the two scripts that let a CI run do less: ci_changes.sh (skips the Rust steps for
docs) and ci_reuse.py (skips a push whose pull request's run passed on the same tree).

    python3 -m unittest scripts/test_ci_gates.py

ci_changes.sh runs for real, on small git repositories made here; ci_reuse.py's calls to git and
GitHub are replaced. A refusal is checked with its reason: one that comes from another rule would
hide a rule that no longer works.
"""
import contextlib
import importlib.util
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
spec = importlib.util.spec_from_file_location("ci_reuse", ROOT / "scripts/ci_reuse.py")
ci_reuse = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ci_reuse)
WORKFLOW = (ROOT / ".github/workflows/test.yml").read_text()


class Changes(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        # The event and the output are beside the repository: in it, they would be changed files.
        self.event, self.output = Path(tmp.name) / "event", Path(tmp.name) / "output"
        self.repo = Path(tmp.name) / "repo"
        (self.repo / "scripts").mkdir(parents=True)
        shutil.copy(ROOT / "scripts/ci_changes.sh", self.repo / "scripts")
        self.env = {k: v for k, v in os.environ.items() if not k.startswith(("GIT_", "GITHUB_"))}
        self.env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL="/dev/null")
        for who in ("AUTHOR", "COMMITTER"):
            self.env.update({f"GIT_{who}_NAME": "Test", f"GIT_{who}_EMAIL": "test@example.com"})
        self.git("init", "-q", "-b", "main")
        self.base = self.commit("crates/a.rs", "docs/a.md", text="as it was\n")

    def git(self, *args):
        r = subprocess.run(["git", *args], cwd=self.repo, env=self.env, check=True, capture_output=True, text=True)
        return r.stdout.strip()

    def commit(self, *paths, text="changed\n"):
        for path in paths:
            f = self.repo / path
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(text)
        self.git("add", "-A")
        self.git("commit", "-q", "--allow-empty", "-m", "x")
        return self.git("rev-parse", "HEAD")

    def gate(self, name="push", **event):
        """What it wrote for the workflow, and the line that says why."""
        self.event.write_text(json.dumps({"before": self.base, "forced": False, **event}))
        self.output.write_text("")
        env = dict(self.env, GITHUB_EVENT_NAME=name, GITHUB_EVENT_PATH=str(self.event), GITHUB_OUTPUT=str(self.output))
        r = subprocess.run(["bash", "scripts/ci_changes.sh"], cwd=self.repo, env=env, check=True, capture_output=True, text=True)
        return dict(line.split("=", 1) for line in self.output.read_text().splitlines()), r.stdout

    def runs(self, why, name="push", **event):
        out, said = self.gate(name, **event)
        self.assertEqual(out["rust"], "true", said)
        self.assertIn(why, said)

    def skips(self, name="push", **event):
        out, said = self.gate(name, **event)
        self.assertEqual(out["rust"], "false", said)

    def test_docs_alone_skip(self):
        for path in ("docs/a.md", "docs/a.png", "site/index.html", "scrub/README", "scripts/site/build.py", "README.md", "crates/broker/README.md"):
            with self.subTest(path):
                self.git("reset", "-q", "--hard", self.base)
                self.commit(path)
                self.skips()

    def test_anything_else_runs(self):
        for path in ("crates/a.rs", "Cargo.lock", ".github/workflows/test.yml", "scripts/ci_changes.sh.bak", "image/Dockerfile",
                     "docs/quickstart.md", "examples/README.md", "crates/docs/a.rs"):
            with self.subTest(path):
                self.git("reset", "-q", "--hard", self.base)
                self.commit(path)
                self.runs(f"{path} changed")

    def test_one_file_among_docs_is_enough(self):
        self.commit("docs/a.md", "crates/a.rs", "site/z.html")
        self.runs("crates/a.rs changed (one of 3 files")

    def test_code_that_goes_away_runs(self):
        self.git("rm", "-q", "crates/a.rs")
        self.commit()
        self.runs("crates/a.rs changed")
        self.git("reset", "-q", "--hard", self.base)
        self.git("mv", "crates/a.rs", "docs/moved.md")
        self.commit()
        self.runs("crates/a.rs changed")

    def test_every_commit_of_a_push_counts(self):
        self.commit("crates/a.rs")
        self.commit("docs/a.md")
        self.runs("crates/a.rs changed")

    def test_a_push_without_a_base_to_trust_runs(self):
        self.commit("docs/a.md")
        self.skips()
        self.runs("no earlier commit", before="0" * 40)
        self.runs("no earlier commit", before="")
        self.runs("not in this checkout", before="f" * 40)
        for forced in (True, None, "false"):
            self.runs("a force push, or an event that does not say", forced=forced)
        self.git("checkout", "-q", "--orphan", "other")
        self.commit("docs/a.md", text="another history\n")
        self.runs("is not an ancestor of HEAD")

    def test_no_change_runs(self):
        self.commit()
        self.runs("no file changed")

    def test_another_event_runs(self):
        self.commit("docs/a.md")
        for name in ("workflow_dispatch", "schedule", ""):
            self.runs("is not a pull request or a push", name)

    def merge(self, base_file=None, head_file="docs/a.md"):
        """A pull request's checkout: its head, from the first commit, merged into its base."""
        self.git("checkout", "-q", "-B", "head", self.base)
        self.commit(head_file)
        self.git("checkout", "-q", "-B", "main", self.base)
        if base_file:
            self.commit(base_file)
        self.git("merge", "-q", "--no-ff", "-m", "merge", "head")

    def test_a_pull_request_is_its_own_changes(self):
        self.merge()
        self.assertEqual(self.gate("pull_request")[0], {"rust": "false", "head_tested": "true"})
        self.merge(head_file="crates/a.rs")
        self.runs("crates/a.rs changed", "pull_request")
        self.assertEqual(self.gate("pull_request")[0]["head_tested"], "true")

    def test_a_base_that_moved_is_not_the_heads_tree(self):
        self.merge(base_file="crates/b.rs")
        self.assertEqual(self.gate("pull_request")[0], {"rust": "false", "head_tested": "false"})

    def test_a_pull_request_that_is_no_merge_runs(self):
        self.commit("docs/a.md")
        self.runs("not the pull request's merge commit", "pull_request")
        self.assertEqual(self.gate("pull_request")[0]["head_tested"], "false")

    def test_the_workflow_reads_what_it_writes(self):
        self.commit("docs/a.md")
        for key in self.gate()[0]:
            self.assertIn(f"steps.changes.outputs.{key} == 'true'", WORKFLOW)


SHA, HEAD, TREE = "a" * 40, "b" * 40, "c" * 40


class Reuse(unittest.TestCase):
    def setUp(self):
        self.checkout = SHA
        self.pulls = [{"number": 7, "merged_at": "2026-01-01", "merge_commit_sha": SHA, "base": {"ref": "main"}, "head": {"sha": HEAD}}]
        self.head = {"commit": {"tree": {"sha": TREE}}}
        self.run_ = {"id": 30, "name": "test", "app": {"slug": "github-actions"}, "status": "completed", "conclusion": "success"}
        self.checks = {"total_count": 1, "check_runs": [self.run_]}
        self.job = {"run_id": 4, "workflow_name": "test", "head_sha": HEAD, "conclusion": "success",
                    "steps": [{"name": "build", "conclusion": "success"}, {"name": "reusable", "conclusion": "success"}]}

    def get(self, path):
        answers = {f"/repos/o/r/commits/{SHA}/pulls?per_page=100": self.pulls, f"/repos/o/r/commits/{HEAD}": self.head,
                   f"/repos/o/r/commits/{HEAD}/check-runs?per_page=100": self.checks, "/repos/o/r/actions/jobs/30": self.job}
        return answers[path]

    def main(self, get=None):
        """What it wrote for the workflow, and the line it printed."""
        git = {("rev-parse", "HEAD"): self.checkout, ("rev-parse", "HEAD^{tree}"): TREE}
        said = io.StringIO()
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "output"
            env = {"GITHUB_REPOSITORY": "o/r", "GITHUB_SHA": SHA, "GITHUB_OUTPUT": str(out)}
            with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(ci_reuse, "git", lambda *a: git[a]), \
                    mock.patch.object(ci_reuse, "get", get or self.get), contextlib.redirect_stdout(said):
                self.assertEqual(ci_reuse.main(), 0)
            return out.read_text(), said.getvalue()

    def refuses(self, why, get=None):
        out, said = self.main(get)
        self.assertEqual(out, "reuse=false\n", said)
        self.assertIn(why, said)

    def test_the_same_tree_passed_and_marked_is_reused(self):
        self.assertEqual(self.main(), ("reuse=true\n", f"ci_reuse: reused pr=7 head={HEAD} tree={TREE} run=4 check_run=30\n"))

    def test_another_tree_or_checkout(self):
        self.head["commit"]["tree"]["sha"] = "d" * 40
        self.refuses("differs from PR #7 head")
        self.checkout = "e" * 40
        self.refuses("the checkout is not")

    def test_not_one_pull_request_merged_into_main_as_this_commit(self):
        good = self.pulls[0]
        for wrong in ({"merged_at": None}, {"merge_commit_sha": HEAD}, {"base": {"ref": "release"}}):
            with self.subTest(wrong):
                self.pulls = [{**good, **wrong}]
                self.refuses("0 merged pull requests")
        self.pulls = [good, {**good, "number": 8}]
        self.refuses("2 merged pull requests")
        self.pulls = [good] + [{**good, "merged_at": None}] * 99
        self.refuses("more than one page")

    def test_a_run_that_did_not_pass(self):
        for wrong in ({"conclusion": "failure"}, {"conclusion": "cancelled"}, {"conclusion": "skipped"}, {"status": "in_progress"}):
            with self.subTest(wrong):
                self.checks["check_runs"] = [{**self.run_, **wrong}]
                self.refuses("test check run 30 is")

    def test_only_the_latest_test_run_of_actions_counts(self):
        self.checks = {"total_count": 2, "check_runs": [{**self.run_, "id": 31, "conclusion": "failure"}, self.run_]}
        self.refuses("test check run 31 is completed/failure")
        for wrong in ({"name": "client"}, {"app": {"slug": "another"}}, {"app": None}):
            with self.subTest(wrong):
                self.checks = {"total_count": 1, "check_runs": [{**self.run_, **wrong}]}
                self.refuses("has no test check run")
        self.checks = {"total_count": 2, "check_runs": [self.run_]}
        self.refuses("more than one page")

    def test_the_job_is_the_workflows_on_that_head(self):
        good = self.job
        for wrong in ({"workflow_name": "macos"}, {"head_sha": SHA}, {"conclusion": "failure"}):
            with self.subTest(wrong):
                self.job = {**good, **wrong}
                self.refuses("is not a passed test job")

    def test_a_run_without_the_mark(self):
        for steps in (None, [], [{"name": "build", "conclusion": "success"}], [{"name": "reusable", "conclusion": "skipped"}]):
            with self.subTest(steps):
                self.job["steps"] = steps
                self.refuses("did not mark its tree")

    def test_any_error_runs_everything(self):
        for error in (OSError("no network"), TimeoutError("slow"), ValueError("not JSON")):
            with self.subTest(error):
                self.refuses("the lookup failed", mock.Mock(side_effect=error))
        for name in ("pulls", "head", "checks", "job"):
            good = getattr(self, name)
            with self.subTest(name):
                setattr(self, name, {"message": "Not Found"})
                self.assertEqual(self.main()[0], "reuse=false\n")
            setattr(self, name, good)

    def test_the_workflow_marks_and_reads_what_this_does(self):
        last = WORKFLOW.rstrip().rsplit("      - ", 1)[1]
        self.assertTrue(last.startswith(f"name: {ci_reuse.MARK}\n"), "the mark is the job's last step")
        self.assertIn("steps.changes.outputs.rust == 'true' && steps.changes.outputs.head_tested == 'true'", last)
        self.assertIn("steps.reuse.outputs.reuse != 'true'", WORKFLOW)


if __name__ == "__main__":
    unittest.main()
