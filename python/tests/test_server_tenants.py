"""Cross-tenant tests of V-max Server: two organisations on one server must not be able to read,
change or even detect each other's people, invites, terminals, conversations, projects or teams.
Every endpoint that takes an id is called with the other organisation's ids, and must answer
exactly as it does for an id that doesn't exist. Also: projects shared with a team, the viewer
role and the operator's `vmax server org` commands.

Run:  cargo build && python3 -m unittest python/tests/test_server_tenants.py -v
"""
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wsclient import Http, WS  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BIN = os.environ.get("VMAX_BIN", os.path.join(ROOT, "target", "debug", "vmax"))
PASSWORD = "a long enough password"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


class Tenants(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.data = os.path.join(cls.tmp, "data")
        cls.port = free_port()
        out = cls.vmax("init", "--admin", "boss", "--listen", f"127.0.0.1:{cls.port}").stdout
        boss_link = out.split("/invite/")[1].split()[0]
        out = cls.vmax("org", "create", "beta", "--name", "Beta Corp", "--admin", "zed").stdout
        zed_link = out.split("/invite/")[1].split()[0]
        cfg_path = os.path.join(cls.data, "server.json")
        with open(cfg_path) as f:
            cfg = json.load(f)
        cfg["sandbox"]["driver"] = "none"
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        args = [BIN, "server", "--data", cls.data, "start", "--allow-no-sandbox"]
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
        cls.boss = cls.accept(boss_link, "The Boss")
        cls.zed = cls.accept(zed_link, "Zed")
        cls.ana = cls.invite(cls.boss, "ana")
        cls.bea = cls.invite(cls.zed, "bea")
        cls.ana_id = cls.uid(cls.boss, "ana")
        cls.bea_id = cls.uid(cls.zed, "bea")

        # Organisation A's things: a project, a team, a terminal, an open invite, a conversation.
        st, r = cls.ana.req("POST", "/api/projects", {"name": "app"})
        assert st == 200, r
        cls.pa = r["id"]
        st, r = cls.bea.req("POST", "/api/projects", {"name": "app"})
        assert st == 200, r
        cls.pb = r["id"]
        st, r = cls.boss.req("POST", "/api/admin/teams", {"name": "Core"})
        assert st == 200, r
        cls.ta = r["id"]
        assert cls.boss.req("PATCH", f"/api/admin/teams/{cls.ta}", {"members": [cls.ana_id]})[0] == 200
        st, r = cls.zed.req("POST", "/api/admin/teams", {"name": "Core"})
        assert st == 200, r
        cls.tb = r["id"]
        cls.term_a = cls.terminal(cls.ana)
        st, r = cls.boss.req("POST", "/api/admin/invites", {"username": "later", "role": "member"})
        assert st == 200, r
        _, o = cls.boss.req("GET", "/api/admin/overview")
        cls.inv_a = o["invites"][0]["id"]
        cls.conv_a = "conv-of-ana"
        # As the relay records it when ana talks in the project.
        pg = os.environ.get("VMAX_SERVER_DATABASE_URL")
        if pg:
            sql = ("SET vmax.global = 'on'; INSERT INTO conversations(org_id, id, user_id, project, project_id, title, created, updated) "
                   f"SELECT id, '{cls.conv_a}', {cls.ana_id}, 'app', '{cls.pa}', 'Fix login', 1, 1 FROM organisations WHERE slug='default'")
            subprocess.run(["psql", pg, "-qc", sql], check=True)
        else:
            db = sqlite3.connect(os.path.join(cls.data, "vmax.db"))
            org_a = db.execute("SELECT id FROM organisations WHERE slug='default'").fetchone()[0]
            db.execute("INSERT INTO conversations(org_id, id, user_id, project, project_id, title, created, updated) "
                       "VALUES(?, ?, ?, 'app', ?, 'Fix login', 1, 1)", (org_a, cls.conv_a, cls.ana_id, cls.pa))
            db.commit()
            db.close()

    @classmethod
    def tearDownClass(cls):
        cls.srv.terminate()
        try:
            cls.srv.wait(timeout=15)
        except subprocess.TimeoutExpired:
            cls.srv.kill()
        cls.log.close()
        shutil.rmtree(cls.tmp, ignore_errors=True)

    # ── helpers ──
    @classmethod
    def vmax(cls, *args, ok=True):
        p = subprocess.run([BIN, "server", "--data", cls.data, *args], capture_output=True, text=True, timeout=30)
        if ok:
            assert p.returncode == 0, p.stderr
        return p

    @classmethod
    def accept(cls, token, name):
        h = Http("127.0.0.1", cls.port)
        st, r = h.req("POST", "/api/invite", {"token": token, "password": PASSWORD, "name": name})
        assert st == 200, (st, r)
        return h

    @classmethod
    def invite(cls, admin, name, role="member"):
        st, r = admin.req("POST", "/api/admin/invites", {"username": name, "role": role})
        assert st == 200, r
        return cls.accept(r["link"].split("/invite/")[1], name.title())

    @classmethod
    def uid(cls, admin, name):
        _, o = admin.req("GET", "/api/admin/overview")
        return next(u["id"] for u in o["users"] if u["username"] == name)

    @classmethod
    def terminal(cls, h):
        _, s = Http("127.0.0.1", cls.port).req("POST", "/api/cli/start", {"name": "laptop"})
        st, r = h.req("POST", "/api/cli/approve", {"code": s["code"], "allow": True})
        assert st == 200, r
        _, t = h.req("GET", "/api/me/terminals")
        return t["terminals"][0]["id"]

    def same_as_missing(self, h, method, path, foreign, missing, body=None):
        """The answer for another organisation's id equals the answer for an id that doesn't exist."""
        b1 = json.loads(json.dumps(body).replace("{ID}", str(foreign))) if body is not None else None
        b2 = json.loads(json.dumps(body).replace("{ID}", str(missing))) if body is not None else None
        st1, r1 = h.req(method, path.replace("{ID}", str(foreign)), b1)
        st2, r2 = h.req(method, path.replace("{ID}", str(missing)), b2)
        norm = lambda r, i: json.loads(json.dumps(r).replace(str(i), "<id>"))  # noqa: E731
        self.assertEqual((st1, norm(r1, foreign)), (st2, norm(r2, missing)), f"{method} {path}")
        self.assertGreaterEqual(st1, 400, f"{method} {path} must not succeed: {r1}")
        return st1

    # ── tests ──
    def test_ids_of_another_organisation_look_like_missing_ones(self):
        z, b = self.zed, self.bea
        nid = uuid.uuid4()
        checks = [
            (z, "PATCH", "/api/admin/users/{ID}", self.ana_id, 999999, {"active": False}),
            (z, "PATCH", "/api/admin/users/{ID}", self.ana_id, 999999, {"role": "admin"}),
            (z, "POST", "/api/admin/users/{ID}/reset", self.ana_id, 999999, None),
            (z, "POST", "/api/admin/users/{ID}/stop", self.ana_id, 999999, None),
            (z, "PATCH", "/api/admin/teams/{ID}", self.ta, nid, {"name": "Taken over"}),
            (z, "PATCH", "/api/admin/teams/{ID}", self.ta, nid, {"members": [self.bea_id]}),
            (z, "DELETE", "/api/admin/teams/{ID}", self.ta, nid, None),
            (z, "GET", "/api/projects/{ID}", self.pa, nid, None),
            (z, "PATCH", "/api/projects/{ID}", self.pa, nid, {"visibility": "org"}),
            (z, "DELETE", "/api/projects/{ID}", self.pa, nid, None),
            (b, "GET", "/api/projects/{ID}", self.pa, nid, None),
            (b, "PATCH", "/api/projects/{ID}", self.pa, nid, {"visibility": "org"}),
            # Their own team or project, pointed at the other organisation's people or team.
            (z, "PATCH", f"/api/admin/teams/{self.tb}", self.ana_id, 999999, {"members": ["{ID}"]}),
            (z, "PATCH", f"/api/projects/{self.pb}", self.ta, nid, {"visibility": "team", "team_id": "{ID}"}),
        ]
        for h, m, path, foreign, missing, body in checks:
            with self.subTest(f"{m} {path}"):
                self.same_as_missing(h, m, path, foreign, missing, body)
        # Endpoints that answer {"ok": false} rather than an error: same answer, nothing changes.
        for h, m, path, foreign, missing, body in [
            (z, "DELETE", "/api/admin/invites/{ID}", self.inv_a, "f" * 12, None),
            (b, "DELETE", "/api/me/terminals/{ID}", self.term_a, 999999, None),
            (b, "PUT", "/api/conversations/{ID}", self.conv_a, "no-such-conversation", {"title": "x"}),
            (b, "DELETE", "/api/conversations/{ID}", self.conv_a, "no-such-conversation", None),
        ]:
            with self.subTest(f"{m} {path}"):
                r1 = h.req(m, path.replace("{ID}", str(foreign)), body)
                r2 = h.req(m, path.replace("{ID}", str(missing)), body)
                self.assertEqual(r1, r2)
                self.assertEqual(r1[1].get("ok"), False)

        # Organisation A is exactly as it was.
        self.assertEqual(self.ana.req("GET", "/api/me")[0], 200)
        _, o = self.boss.req("GET", "/api/admin/overview")
        ana = next(u for u in o["users"] if u["username"] == "ana")
        self.assertEqual((ana["active"], ana["role"]), (True, "member"))
        self.assertIn(self.inv_a, [i["id"] for i in o["invites"]])
        _, t = self.boss.req("GET", "/api/admin/teams")
        core = next(x for x in t["teams"] if x["id"] == self.ta)
        self.assertEqual((core["name"], core["members"]), ("Core", [self.ana_id]))
        _, p = self.ana.req("GET", f"/api/projects/{self.pa}")
        self.assertEqual(p["project"]["visibility"], "private")
        self.assertEqual([c["title"] for c in p["conversations"]], ["Fix login"])
        self.assertIn(self.term_a, [x["id"] for x in self.ana.req("GET", "/api/me/terminals")[1]["terminals"]])

    def test_lists_show_only_the_callers_organisation(self):
        a_names = {"boss", "ana", "later"}
        _, o = self.zed.req("GET", "/api/admin/overview")
        self.assertEqual(o["org"]["name"], "Beta Corp")
        self.assertFalse(a_names & {u["username"] for u in o["users"]})
        self.assertFalse(a_names & {i["username"] for i in o["invites"]})
        self.assertEqual([t["id"] for t in self.zed.req("GET", "/api/admin/teams")[1]["teams"]], [self.tb])
        self.assertEqual([p["id"] for p in self.zed.req("GET", "/api/admin/projects")[1]["projects"]], [self.pb])
        log = json.dumps(self.zed.req("GET", "/api/admin/log")[1])
        for n in ["boss", "ana", "later", self.pa]:
            self.assertNotIn(n, log.replace("Beta Corp", ""))
        _, u = self.zed.req("GET", "/api/admin/usage?days=30")
        self.assertTrue(all(r["user_id"] != self.ana_id for r in u["by_user"]))
        _, pr = self.bea.req("GET", "/api/projects")
        self.assertEqual(([p["id"] for p in pr["projects"]], pr["shared"]), ([self.pb], []))
        self.assertEqual(self.bea.req("GET", "/api/conversations")[1]["conversations"], [])
        _, me = self.bea.req("GET", "/api/me")
        self.assertEqual((me["org"]["name"], me["teams"]), ("Beta Corp", []))
        # And the other way round.
        _, o = self.boss.req("GET", "/api/admin/overview")
        self.assertFalse({"zed", "bea"} & {u["username"] for u in o["users"]})
        self.assertNotIn(self.pb, [p["id"] for p in self.boss.req("GET", "/api/admin/projects")[1]["projects"]])

    def test_sign_in_lands_in_ones_own_organisation(self):
        h = Http("127.0.0.1", self.port)
        st, _ = h.req("POST", "/api/login", {"username": "zed", "password": PASSWORD})
        self.assertEqual(st, 200)
        _, me = h.req("GET", "/api/me")
        self.assertEqual((me["org"]["name"], me["user"]["role"]), ("Beta Corp", "owner"))

    def test_sharing_a_project_with_a_team(self):
        mia = self.invite(self.boss, "mia")
        mia_id = self.uid(self.boss, "mia")
        st, r = self.ana.req("POST", "/api/projects", {"name": "shared-app"})
        self.assertEqual(st, 200, r)
        pid = r["id"]
        # Private: mia can't see it, and it looks like nothing is there.
        self.assertEqual(mia.req("GET", f"/api/projects/{pid}")[0], 404)
        # People share only with their own teams; ana is in Core, mia is not yet.
        team = self.boss.req("POST", "/api/admin/teams", {"name": "Web"})[1]["id"]
        st, r = self.ana.req("PATCH", f"/api/projects/{pid}", {"visibility": "team", "team_id": team})
        self.assertEqual(st, 400, r)
        st, r = self.ana.req("PATCH", f"/api/projects/{pid}", {"visibility": "team", "team_id": self.ta, "repo_url": "https://github.com/acme/app"})
        self.assertEqual(st, 200, r)
        self.assertEqual(mia.req("GET", f"/api/projects/{pid}")[0], 404)
        self.boss.req("PATCH", f"/api/admin/teams/{self.ta}", {"members": [self.ana_id, mia_id]})
        _, mine = mia.req("GET", "/api/projects")
        self.assertIn(pid, [p["id"] for p in mine["shared"]])
        st, p = mia.req("GET", f"/api/projects/{pid}")
        self.assertEqual((st, p["project"]["owner"], p["can_manage"]), (200, "ana", False))
        # Readers can't change it; the owner and admins can.
        self.assertEqual(mia.req("PATCH", f"/api/projects/{pid}", {"visibility": "org"})[0], 403)
        self.assertEqual(mia.req("DELETE", f"/api/projects/{pid}")[0], 403)
        self.assertEqual(self.boss.req("PATCH", f"/api/projects/{pid}", {"visibility": "org"})[0], 200)
        # Admins manage every project but read conversations only of projects shared with them.
        st, r = self.ana.req("POST", "/api/projects", {"name": "private-notes"})
        self.assertEqual(st, 200, r)
        self.assertEqual(self.boss.req("GET", f"/api/projects/{r['id']}")[0], 404)
        self.assertIn(r["id"], [p["id"] for p in self.boss.req("GET", "/api/admin/projects")[1]["projects"]])
        self.assertEqual(self.boss.req("DELETE", f"/api/projects/{r['id']}")[0], 200)
        # Bad values are refused.
        self.assertEqual(self.ana.req("PATCH", f"/api/projects/{pid}", {"repo_url": "file:///etc/passwd"})[0], 400)
        self.assertEqual(self.ana.req("PATCH", f"/api/projects/{pid}", {"visibility": "everyone"})[0], 400)
        # Deleting the team makes its projects private again.
        self.ana.req("PATCH", f"/api/projects/{pid}", {"visibility": "team", "team_id": self.ta})
        tmp_team = self.boss.req("POST", "/api/admin/teams", {"name": "Temp"})[1]["id"]
        self.boss.req("PATCH", f"/api/projects/{pid}", {"visibility": "team", "team_id": tmp_team})
        self.assertEqual(self.boss.req("DELETE", f"/api/admin/teams/{tmp_team}")[0], 200)
        self.assertEqual(self.ana.req("GET", f"/api/projects/{pid}")[1]["project"]["visibility"], "private")
        actions = [e["action"] for e in self.boss.req("GET", "/api/admin/log")[1]["log"]]
        for a in ["team-created", "team-updated", "team-deleted", "project-updated", "project-removed"]:
            self.assertIn(a, actions)

    def test_viewers_read_but_run_nothing(self):
        vic = self.invite(self.boss, "vic", role="viewer")
        _, me = vic.req("GET", "/api/me")
        self.assertEqual((me["user"]["role"], me["can_run"]), ("viewer", False))
        self.assertEqual(vic.req("POST", "/api/projects", {"name": "mine"})[0], 403)
        # No sandbox: the relay says why.
        w = WS("127.0.0.1", self.port, cookie=vic.cookie)
        self.assertEqual(w.status, 101)
        m = w.recv()
        self.assertEqual(m["method"], "server/error")
        self.assertIn("viewer", m["params"]["message"])
        # No terminal (and so no model calls from one).
        _, s = Http("127.0.0.1", self.port).req("POST", "/api/cli/start", {"name": "x"})
        self.assertEqual(vic.req("POST", "/api/cli/approve", {"code": s["code"], "allow": True})[0], 403)
        # They read what is shared with them.
        vic_id = self.uid(self.boss, "vic")
        st, r = self.ana.req("POST", "/api/projects", {"name": "for-viewers"})
        self.assertEqual(st, 200, r)
        self.ana.req("PATCH", f"/api/projects/{r['id']}", {"visibility": "org"})
        self.assertIn(r["id"], [p["id"] for p in vic.req("GET", "/api/projects")[1]["shared"]])
        self.assertEqual(vic.req("GET", f"/api/projects/{r['id']}")[0], 200)
        # Admins can make anyone a viewer, and back.
        self.assertEqual(self.boss.req("PATCH", f"/api/admin/users/{vic_id}", {"role": "member"})[0], 200)
        self.assertTrue(vic.req("GET", "/api/me")[1]["can_run"])

    def test_operator_limits_on_an_organisation(self):
        ben = self.invite(self.zed, "ben")
        _, p = ben.req("POST", "/api/v1/projects", {"name": "ben-app"})
        out = self.vmax("org", "limits", "beta", "--sandboxes", "1", "--budget", "25", "--tasks", "3").stdout
        self.assertIn("beta: sandboxes 1, tasks at once 3, monthly budget $25.00", out)
        try:
            # Its admins see the limits but can't change them.
            _, pol = self.zed.req("GET", "/api/v1/policy")
            self.assertEqual(pol["limits"], {"sandboxes": 1, "budget_usd": 25.0, "tasks": 3})
            self.zed.req("PUT", "/api/v1/policy", {"limits": {"sandboxes": 99}, "limit_sandboxes": 99})
            self.assertEqual(self.zed.req("GET", "/api/v1/policy")[1]["limits"]["sandboxes"], 1)
            # One sandbox at a time for the organisation; other organisations are unaffected.
            # (Without a sandbox these sessions can't open their folders, but the sandboxes start,
            # which is what the limit counts.)
            st, r = self.bea.req("POST", f"/api/v1/projects/{self.pb}/sessions", {})
            self.assertNotEqual(st, 503, r)
            st, r = ben.req("POST", f"/api/v1/projects/{p['id']}/sessions", {})
            self.assertEqual(st, 503, r)
            self.assertIn("limit of 1 running sessions", r["error"]["message"])
            st, r = self.ana.req("POST", f"/api/v1/projects/{self.pa}/sessions", {})
            self.assertNotEqual(st, 503, r)
        finally:
            self.vmax("org", "limits", "beta", "--sandboxes", "0", "--budget", "none", "--tasks", "0")
        self.assertIn("sandboxes unlimited, tasks at once unlimited, monthly budget unlimited",
                      self.vmax("org", "limits", "beta").stdout)

    def test_operator_commands(self):
        out = self.vmax("org", "list").stdout
        self.assertRegex(out, r"default\s+My organisation")
        self.assertRegex(out, r"beta\s+Beta Corp")
        out = self.vmax("status", "--org", "beta").stdout
        self.assertIn("organisation: Beta Corp (beta)", out)
        self.assertIn("zed", out)
        self.assertNotIn("boss", out)
        p = self.vmax("add-user", "--org", "beta", "--viewer", "watcher")
        self.assertIn("/invite/", p.stdout)
        p = self.vmax("org", "create", "gamma", "--name", "G", "--admin", "ana", ok=False)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("already has an account", p.stderr)
        p = self.vmax("org", "create", "beta", "--name", "Again", "--admin", "newbie", ok=False)
        self.assertIn("taken", p.stderr)
        p = self.vmax("status", "--org", "nope", ok=False)
        self.assertIn("no organisation", p.stderr)


if __name__ == "__main__":
    unittest.main()
