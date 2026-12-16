"""End-to-end tests of background tasks in V-max Server (Project K, K5): a task runs in its own
sandbox and its own Git worktree, commits on its own branch, waits for answers on the task board,
takes follow-ups, can be stopped and removed, and stays inside its organisation and the projects
shared with you. A fake Anthropic API stands in for the model provider.

Run:  cargo build && python3 -m unittest python/tests/test_tasks.py -v
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wsclient import Http  # noqa: E402
from test_server import BIN, ORG_KEY, PASSWORD, SANDBOX, free_port  # noqa: E402
from test_api import Api, until  # noqa: E402


def git(cwd, *args):
    p = subprocess.run(["git", "-c", "user.name=Ana", "-c", "user.email=ana@example.com",
                        "-c", "safe.directory=*", *args], cwd=cwd,
                       capture_output=True, text=True, timeout=30)
    assert p.returncode == 0, p.stderr
    return p.stdout


# With VMAX_TEST_RUNNER_IMAGE set (an image with git, see test_server_docker.py), tasks run in
# Docker containers instead of bubblewrap.
IMAGE = os.environ.get("VMAX_TEST_RUNNER_IMAGE")


@unittest.skipUnless((SANDBOX or IMAGE) and shutil.which("git"), "needs bubblewrap (or Docker) and git")
class Tasks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.data = os.path.join(cls.tmp, "data")
        cls.fake_log = os.path.join(cls.tmp, "fake.log")
        cls.fport = free_port()
        cls.fake = subprocess.Popen([sys.executable, os.path.join(HERE, "fake_provider.py"), str(cls.fport), cls.fake_log],
                                    stdout=subprocess.PIPE, text=True)
        cls.fake.stdout.readline()
        cls.port = free_port()
        out = cls.vmax("init", "--admin", "boss", "--listen", f"127.0.0.1:{cls.port}").stdout
        boss_link = out.split("/invite/")[1].split()[0]
        out = cls.vmax("org", "create", "beta", "--name", "Beta", "--admin", "zed").stdout
        zed_link = out.split("/invite/")[1].split()[0]
        cfg_path = os.path.join(cls.data, "server.json")
        with open(cfg_path) as f:
            cfg = json.load(f)
        cfg["providers"]["anthropic"]["base_url"] = f"http://127.0.0.1:{cls.fport}"
        cfg["providers"]["anthropic"]["api_key_env"] = "VMAX_TEST_NO_SUCH_VAR"
        cfg["sandbox"]["driver"] = "docker" if IMAGE else "bwrap"
        if IMAGE:
            cfg["sandbox"]["docker"] = {"image": IMAGE, "network": "vmax-test-tasks", "mount_binary": True}
        cfg["egress_port"] = 0
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        p = subprocess.run([BIN, "server", "--data", cls.data, "set-key", "anthropic"], input=ORG_KEY + "\n",
                           capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, p.stderr
        args = [BIN, "server", "--data", cls.data, "start"]
        if os.geteuid() == 0:
            args.append("--allow-root")
        cls.log = open(os.path.join(cls.tmp, "server.log"), "w")
        cls.srv = subprocess.Popen(args, stdout=cls.log, stderr=subprocess.STDOUT)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        cls.boss = cls.accept(boss_link)
        cls.zed = cls.accept(zed_link)
        # Viewers may not run tasks; members may. Admins allow plan, default and accept-edits.
        cls.ana = cls.person("ana")
        cls.tia = cls.person("tia")
        cls.vic = cls.person("vic", role="viewer")
        cls.ana_api = cls.key(cls.ana, ["read", "run"])
        cls.tia_api = cls.key(cls.tia, ["read", "run"])
        cls.zed_api = cls.key(cls.zed, ["read", "run"])
        cls.vic_api = cls.key(cls.vic, ["read"])
        st, p = cls.ana_api.req("POST", "/api/v1/projects", {"name": "app"})
        assert st == 201, p
        cls.pid = p["id"]
        _, me = cls.ana_api.req("GET", "/api/v1/me")
        cls.repo = os.path.join(cls.data, "users", str(me["user"]["id"]), "work", "app")
        git(cls.repo, "init", "-q", "-b", "main")
        with open(os.path.join(cls.repo, "README.md"), "w") as f:
            f.write("# app\n")
        git(cls.repo, "add", ".")
        git(cls.repo, "commit", "-q", "-m", "first")
        if IMAGE and os.geteuid() == 0:
            # Sandboxes run as the sandbox account; the project is theirs, as one they made would be.
            subprocess.run(["chown", "-R", "1000:1000", cls.repo], check=True)
        st, p = cls.ana_api.req("POST", "/api/v1/projects", {"name": "notes"})
        assert st == 201, p
        cls.notes = p["id"]

    @classmethod
    def tearDownClass(cls):
        cls.srv.terminate()
        try:
            cls.srv.wait(timeout=15)
        except subprocess.TimeoutExpired:
            cls.srv.kill()
        cls.fake.kill()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    @classmethod
    def vmax(cls, *args):
        p = subprocess.run([BIN, "server", "--data", cls.data, *args], capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, p.stderr
        return p

    @classmethod
    def accept(cls, token, name="Someone"):
        h = Http("127.0.0.1", cls.port)
        st, r = h.req("POST", "/api/invite", {"token": token, "password": PASSWORD, "name": name})
        assert st == 200, (st, r)
        return h

    @classmethod
    def person(cls, name, role="member"):
        st, r = cls.boss.req("POST", "/api/v1/invites", {"username": name, "role": role})
        assert st == 201, r
        return cls.accept(r["link"].split("/invite/")[1], name.title())

    @classmethod
    def key(cls, browser, scopes):
        st, r = browser.req("POST", "/api/v1/api-keys", {"name": "tasks", "scopes": scopes})
        assert st == 201, r
        return Api(cls.port, r["key"])

    def wait_for(self, api, tid, pred, timeout=90):
        deadline, t = time.time() + timeout, None
        while time.time() < deadline:
            st, t = api.req("GET", f"/api/v1/tasks/{tid}")
            self.assertEqual(st, 200, t)
            if pred(t):
                return t
            time.sleep(0.3)
        self.fail(f"task never got there: {t}")

    def new_task(self, prompt, project=None, **extra):
        st, t = self.ana_api.req("POST", f"/api/v1/projects/{project or self.pid}/tasks", {"prompt": prompt, **extra})
        self.assertEqual(st, 201, t)
        return t

    # ── tests ──

    def test_a_task_works_on_its_own_branch(self):
        t = self.new_task("Please make a file for the greeting", title="Greeting file")
        self.assertEqual((t["status"], t["title"], t["permission_mode"]), ("queued", "Greeting file", "accept-edits"))
        self.assertTrue(t["branch"].startswith("vmax/task-"))
        q, conn = self.ana_api.events(f"/api/v1/tasks/{t['id']}/events")
        until(q, lambda e: e[0] == "task/end", timeout=120)
        conn.close()
        t = self.wait_for(self.ana_api, t["id"], lambda x: x["status"] not in ("queued", "running"))
        self.assertEqual(t["status"], "done", t)
        self.assertEqual(t["result"], "file written")
        self.assertEqual(t["changes"]["commits"], 1)
        self.assertEqual([f["path"] for f in t["changes"]["files"]], ["hello.txt"])
        self.assertIsNotNone(t["base"])
        self.assertNotEqual(t["head"], t["base"])
        self.assertGreater(t["cost_usd"], 0)
        # The person's own checkout is untouched; the branch is in their repository.
        self.assertFalse(os.path.exists(os.path.join(self.repo, "hello.txt")))
        self.assertIn(t["branch"], git(self.repo, "branch", "--list", "vmax/*"))
        self.assertEqual(git(self.repo, "show", f"{t['branch']}:hello.txt"), "hi\n")
        # The diff and the log.
        st, d = self.ana_api.req("GET", f"/api/v1/tasks/{t['id']}/diff")
        self.assertEqual(st, 200, d)
        self.assertIn("+hi", d["diff"])
        st, lg = self.ana_api.req("GET", f"/api/v1/tasks/{t['id']}/log")
        kinds = [e["type"] for e in lg["data"]]
        for k in ("user", "tool", "tool_result", "assistant", "status"):
            self.assertIn(k, kinds)
        self.assertIn("background task", lg["data"][0]["text"])
        st, later = self.ana_api.req("GET", f"/api/v1/tasks/{t['id']}/log?after={lg['after']}")
        self.assertEqual(later["data"], [])
        # Billed through the gateway with the organisation's key.
        with open(self.fake_log) as f:
            self.assertIn(ORG_KEY, [json.loads(line)["key"] for line in f])

        # ── who can see it ──
        st, mine = self.ana_api.req("GET", f"/api/v1/tasks?project_id={self.pid}&status=done")
        self.assertIn(t["id"], [x["id"] for x in mine["data"]])
        self.assertTrue(next(x for x in mine["data"] if x["id"] == t["id"])["can_manage"])
        for other in (self.tia_api, self.zed_api):
            self.assertEqual(other.req("GET", f"/api/v1/tasks/{t['id']}")[0], 404)
            self.assertNotIn(t["id"], [x["id"] for x in other.req("GET", "/api/v1/tasks")[1]["data"]])
            self.assertEqual(other.req("GET", f"/api/v1/tasks/{t['id']}/diff")[0], 404)
        # Shared with the organisation: teammates read it, but only its author changes it.
        st, _ = self.ana_api.req("PATCH", f"/api/v1/projects/{self.pid}", {"visibility": "org"})
        self.assertEqual(st, 200)
        try:
            st, seen = self.tia_api.req("GET", f"/api/v1/tasks/{t['id']}")
            self.assertEqual((st, seen["can_manage"]), (200, False))
            self.assertEqual(self.tia_api.req("GET", f"/api/v1/tasks/{t['id']}/diff")[0], 200)
            self.assertEqual(self.tia_api.req("GET", f"/api/v1/tasks/{t['id']}/log")[0], 200)
            self.assertEqual(self.tia_api.req("POST", f"/api/v1/tasks/{t['id']}/messages", {"text": "more"})[0], 403)
            self.assertEqual(self.tia_api.req("DELETE", f"/api/v1/tasks/{t['id']}")[0], 403)
            self.assertEqual(self.tia_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "x"})[0], 403)
            # Another organisation still sees nothing.
            self.assertEqual(self.zed_api.req("GET", f"/api/v1/tasks/{t['id']}")[0], 404)
        finally:
            self.ana_api.req("PATCH", f"/api/v1/projects/{self.pid}", {"visibility": "private"})

        # ── a follow-up runs again in the same copy and conversation ──
        session = t["session_id"]
        st, f = self.ana_api.req("POST", f"/api/v1/tasks/{t['id']}/messages", {"text": "thanks, anything else?"})
        self.assertEqual((st, f["status"]), (202, "queued"))
        self.assertEqual(self.ana_api.req("POST", f"/api/v1/tasks/{t['id']}/messages", {"text": "again"})[0], 409)
        t2 = self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "done" and x["result"] != "file written")
        self.assertEqual(t2["result"], "Hello from the fake model")
        self.assertEqual(t2["session_id"], session)
        self.assertEqual(t2["changes"]["commits"], 1)
        self.assertGreater(t2["cost_usd"], t["cost_usd"])

        # ── removed with its branch ──
        st, r = self.ana_api.req("DELETE", f"/api/v1/tasks/{t['id']}?delete_branch=true")
        self.assertEqual((st, r["branch_deleted"]), (200, True), r)
        self.assertEqual(git(self.repo, "branch", "--list", "vmax/*").strip(), "")
        self.assertFalse(os.path.exists(os.path.join(os.path.dirname(self.repo), ".vmax-tasks", t["id"])))
        self.assertEqual(self.ana_api.req("GET", f"/api/v1/tasks/{t['id']}")[0], 404)

    def test_a_task_waits_for_an_answer(self):
        t = self.new_task("make a file please", permission_mode="default")
        t = self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "needs_input")
        self.assertEqual(len(t["pending"]), 1)
        req = t["pending"][0]
        self.assertEqual((req["kind"], req["tool"]), ("approval", "Write"))
        # Only its author answers.
        self.assertEqual(self.tia_api.req("POST", f"/api/v1/tasks/{t['id']}/approvals/{req['requestId']}",
                                          {"decision": "once"})[0], 404)
        self.assertEqual(self.ana_api.req("POST", f"/api/v1/tasks/{t['id']}/approvals/{req['requestId']}",
                                          {"decision": "maybe"})[0], 400)
        st, r = self.ana_api.req("POST", f"/api/v1/tasks/{t['id']}/approvals/{req['requestId']}", {"decision": "once"})
        self.assertEqual(st, 200, r)
        t = self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "done")
        self.assertEqual(t["changes"]["files"][0]["path"], "hello.txt")
        st, lg = self.ana_api.req("GET", f"/api/v1/tasks/{t['id']}/log")
        self.assertIn("request", [e["type"] for e in lg["data"]])
        self.assertIn("answered", [e["type"] for e in lg["data"]])
        self.ana_api.req("DELETE", f"/api/v1/tasks/{t['id']}?delete_branch=true")

    def test_an_organisation_limit_queues_tasks(self):
        self.vmax("org", "limits", "default", "--tasks", "1")
        try:
            first = self.new_task("make a file", permission_mode="default")
            self.wait_for(self.ana_api, first["id"], lambda x: x["status"] == "needs_input")
            second = self.new_task("hello")
            time.sleep(6)  # the scheduler looks at least every 5 seconds
            self.assertEqual(self.ana_api.req("GET", f"/api/v1/tasks/{second['id']}")[1]["status"], "queued")
            # Another organisation isn't held up.
            st, p = self.zed_api.req("POST", "/api/v1/projects", {"name": "zapp"})
            self.assertEqual(st, 201, p)
            st, z = self.zed_api.req("POST", f"/api/v1/projects/{p['id']}/tasks", {"prompt": "hello"})
            self.assertEqual(st, 201, z)
            self.wait_for(self.zed_api, z["id"], lambda x: x["status"] == "failed")  # not a Git repository
            # When the first ends, the second runs.
            self.ana_api.req("POST", f"/api/v1/tasks/{first['id']}/cancel")
            self.wait_for(self.ana_api, second["id"], lambda x: x["status"] == "done")
        finally:
            self.vmax("org", "limits", "default", "--tasks", "0")

    def test_stopping_failing_and_rules(self):
        # Stopped while it waits: the work so far is kept on the branch, unfinished.
        t = self.new_task("make a file", permission_mode="default")
        self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "needs_input")
        self.assertEqual(self.ana_api.req("DELETE", f"/api/v1/tasks/{t['id']}")[0], 409)
        st, r = self.ana_api.req("POST", f"/api/v1/tasks/{t['id']}/cancel")
        self.assertEqual(st, 200, r)
        t = self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "stopped")
        self.assertEqual(t["error"], "stopped by request")
        self.assertEqual(t["changes"]["commits"], 0)
        self.assertEqual(self.ana_api.req("POST", f"/api/v1/tasks/{t['id']}/cancel")[0], 409)
        st, r = self.ana_api.req("DELETE", f"/api/v1/tasks/{t['id']}")
        self.assertEqual((st, r["branch_deleted"]), (200, False))
        self.assertIn(t["branch"], git(self.repo, "branch", "--list", "vmax/*"))
        git(self.repo, "branch", "-D", t["branch"])

        # A project that isn't a Git repository: the task fails and says why.
        t = self.new_task("hello", project=self.notes)
        t = self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "failed")
        self.assertIn("isn't a Git repository", t["error"])
        self.assertIsNone(t["base"])

        # Rules.
        self.assertEqual(self.vic_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "x"})[0], 403)
        self.assertEqual(self.ana_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "  "})[0], 400)
        st, r = self.ana_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "x", "permission_mode": "bypass"})
        self.assertEqual(st, 400, r)
        st, r = self.ana_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "x", "model": "openai/gpt-x"})
        self.assertIn(st, (201, 400))
        if st == 201:
            self.ana_api.req("POST", f"/api/v1/tasks/{r['id']}/cancel")
        self.assertEqual(self.ana_api.req("GET", "/api/v1/tasks?status=sleeping")[0], 400)
        self.assertEqual(self.ana_api.req("GET", "/api/v1/tasks/not-a-task")[0], 404)
        # Idempotent: the same key queues one task.
        h = {"Idempotency-Key": "task-once-1"}
        st1, a = self.ana_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "hello"}, headers=h)
        st2, b = self.ana_api.req("POST", f"/api/v1/projects/{self.pid}/tasks", {"prompt": "hello"}, headers=h)
        self.assertEqual((st1, st2, a["id"]), (201, 201, b["id"]))
        self.wait_for(self.ana_api, a["id"], lambda x: x["status"] == "done")
        # An admin can stop anyone's task, with the admin scope.
        t = self.new_task("make a file", permission_mode="default")
        self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "needs_input")
        boss_api = self.key(self.boss, ["read", "run", "admin"])
        self.assertEqual(boss_api.req("POST", f"/api/v1/tasks/{t['id']}/cancel")[0], 200)
        self.wait_for(self.ana_api, t["id"], lambda x: x["status"] == "stopped")
        # Everything is in the organisation's audit log.
        st, a = boss_api.req("GET", "/api/v1/audit-log")
        actions = {e["action"] for e in a["data"]}
        for x in ("task-created", "task-started", "task-done", "task-stopped", "task-stop", "task-removed"):
            self.assertIn(x, actions)


if __name__ == "__main__":
    unittest.main()
