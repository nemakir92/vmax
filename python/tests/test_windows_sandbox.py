"""End-to-end tests of the Windows sandbox (restricted low-integrity token + Job Object), run by the `windows` CI job.

Run on Windows:  cargo build && python python/tests/test_windows_sandbox.py -v
Skipped elsewhere.
"""
import json
import os
import shutil
import subprocess
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BIN = os.environ.get("VMAX_BIN", os.path.join(ROOT, "target", "debug", "vmax.exe"))


@unittest.skipUnless(os.name == "nt", "Windows only")
class WindowsSandbox(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.home = os.path.join(self.tmp, "home")
        self.repo = os.path.join(self.tmp, "repo")
        os.makedirs(self.home)
        os.makedirs(self.repo)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def env(self):
        return {**os.environ, "VMAX_HOME": self.home, "VMAX_NO_KEYCHAIN": "1", "VMAX_NO_UPDATE_CHECK": "1"}

    def run_vmax(self, script, *args):
        sp = os.path.join(self.tmp, "script.json")
        with open(sp, "w") as f:
            json.dump(script, f)
        env = {**self.env(), "VMAX_MOCK_SCRIPT": sp}
        p = subprocess.run([BIN, "-p", "task", "-m", "mock/m", "--output-format", "stream-json", *args],
                           cwd=self.repo, env=env, capture_output=True, text=True, stdin=subprocess.DEVNULL, timeout=300)
        events = [json.loads(l) for l in p.stdout.splitlines() if l.startswith("{")]
        self.assertTrue(events and events[-1]["type"] == "result", p.stdout + p.stderr)
        return events

    @staticmethod
    def bash_outputs(events):
        return [e for e in events if e["type"] == "tool_end" and e["name"] == "Bash"]

    def test_doctor_reports_a_working_sandbox(self):
        p = subprocess.run([BIN, "doctor"], cwd=self.repo, env=self.env(), capture_output=True, text=True,
                           encoding="utf-8", stdin=subprocess.DEVNULL, timeout=300)
        self.assertIn("RestrictedToken", p.stdout, p.stdout + p.stderr)
        self.assertIn("commands run inside the sandbox", p.stdout, p.stdout + p.stderr)

    def test_bypass_mode_runs_commands_confined_to_the_workspace(self):
        secret = os.path.join(self.home, "notes.txt")
        with open(secret, "w") as f:
            f.write("SECRET-NOTE")
        ev = self.run_vmax([
            # Commands run in PowerShell on Windows.
            [{"tool": "Bash", "input": {"command": "Set-Content inside.txt inside; $env:VMAX_SANDBOX; (Get-Location).Path; [Environment]::CurrentDirectory; (Resolve-Path inside.txt).Path"}}],
            # Absolute paths: PowerShell may run from a drive rooted at the workspace, where
            # `..` cannot climb above the root.
            [{"tool": "Bash", "input": {"command": f"Set-Content '{os.path.join(self.tmp, 'outside.txt')}' escaped"}}],
            [{"tool": "Bash", "input": {"command": f"Get-Content '{secret}'"}}],
            [{"tool": "Bash", "input": {"command": "git --version"}}],
            [{"text": "done"}]], "--permission-mode", "bypass")
        outs = self.bash_outputs(ev)
        self.assertEqual(len(outs), 4, ev)
        self.assertFalse(outs[0]["is_error"], outs[0])
        self.assertIn("restricted-token", outs[0]["output"])
        self.assertTrue(os.path.exists(os.path.join(self.repo, "inside.txt")), (self.repo, outs[0]["output"]))
        self.assertTrue(outs[1]["is_error"], outs[1])
        self.assertFalse(os.path.exists(os.path.join(self.tmp, "outside.txt")))
        self.assertTrue(outs[2]["is_error"], outs[2])
        self.assertNotIn("SECRET-NOTE", outs[2]["output"])
        # Native tools on PATH (here Git for Windows' git.exe) still run.
        self.assertFalse(outs[3]["is_error"], outs[3])
        self.assertIn("git version", outs[3]["output"])

    def test_timeout_kills_the_whole_process_tree(self):
        # A background child that would write a file later must die with the command.
        ev = self.run_vmax([
            [{"tool": "Bash", "input": {"command": "Start-Process -NoNewWindow powershell -ArgumentList '-NoProfile','-Command','Start-Sleep 8; Set-Content late.txt late'; Start-Sleep 60", "timeout_secs": 3}}],
            [{"text": "done"}]], "--permission-mode", "bypass")
        out = self.bash_outputs(ev)[0]
        self.assertTrue(out["is_error"])
        self.assertIn("timed out", out["output"])
        import time
        time.sleep(8)
        self.assertFalse(os.path.exists(os.path.join(self.repo, "late.txt")))


if __name__ == "__main__":
    unittest.main()
