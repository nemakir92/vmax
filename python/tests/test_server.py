"""End-to-end tests of V-max Server (`vmax server`): accounts, the WebSocket relay, the key gateway,
budgets, approvals across tabs, the sandbox and the admin API. A fake Anthropic API stands in for
the model provider.

Run:  cargo build && python3 -m unittest python/tests/test_server.py -v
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
from wsclient import Http, WS  # noqa: E402

ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
BIN = os.environ.get("VMAX_BIN", os.path.join(ROOT, "target", "debug", "vmax"))
ORG_KEY = "sk-ant-org-key-0000-1111"
PASSWORD = "a long enough password"


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def bwrap_works():
    try:
        return subprocess.run(["bwrap", "--unshare-user-try", "--unshare-pid", "--ro-bind", "/", "/", "--dev", "/dev",
                               "--proc", "/proc", "true"], capture_output=True, timeout=10).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


SANDBOX = bwrap_works()


class Server(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.data = os.path.join(cls.tmp, "data")
        cls.fake_log = os.path.join(cls.tmp, "fake.log")
        fport = free_port()
        cls.fport = fport
        cls.fake = subprocess.Popen([sys.executable, os.path.join(HERE, "fake_provider.py"), str(fport), cls.fake_log],
                                    stdout=subprocess.PIPE, text=True)
        cls.fake.stdout.readline()
        try:
            cls._start()
        except Exception:
            cls.fake.kill()
            if getattr(cls, "srv", None):
                cls.srv.kill()
            raise

    @classmethod
    def _start(cls):
        cls.port = free_port()
        out = cls.vmax("init", "--admin", "boss", "--listen", f"127.0.0.1:{cls.port}").stdout
        cls.admin_link = out.split("/invite/")[1].split()[0]
        cfg_path = os.path.join(cls.data, "server.json")
        with open(cfg_path) as f:
            cfg = json.load(f)
        cfg["providers"]["anthropic"]["base_url"] = f"http://127.0.0.1:{cls.fport}"
        cfg["providers"]["anthropic"]["api_key_env"] = "VMAX_TEST_NO_SUCH_VAR"
        cfg["sandbox"]["driver"] = "bwrap" if SANDBOX else "none"
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        p = subprocess.run([BIN, "server", "--data", cls.data, "set-key", "anthropic"], input=ORG_KEY + "\n",
                           capture_output=True, text=True, timeout=30)
        assert p.returncode == 0, p.stderr
        args = [BIN, "server", "--data", cls.data, "start"] + ([] if SANDBOX else ["--allow-no-sandbox"])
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
        # The first admin signs up with the link from `init`.
        cls.admin = Http("127.0.0.1", cls.port)
        st, _ = cls.admin.req("POST", "/api/invite", {"token": cls.admin_link, "password": PASSWORD, "name": "The Boss"})
        assert st == 200, st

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

    # ── helpers ──
    def member(self, name):
        """A new signed-in member account."""
        st, r = self.admin.req("POST", "/api/admin/invites", {"username": name, "role": "member"})
        self.assertEqual(st, 200, r)
        token = r["link"].split("/invite/")[1]
        h = Http("127.0.0.1", self.port)
        st, r = h.req("POST", "/api/invite", {"token": token, "password": PASSWORD, "name": name.title()})
        self.assertEqual(st, 200, r)
        return h

    def user_id(self, name):
        _, o = self.admin.req("GET", "/api/admin/overview")
        return next(u["id"] for u in o["users"] if u["username"] == name)

    def ws(self, h):
        w = WS("127.0.0.1", self.port, cookie=h.cookie)
        self.assertEqual(w.status, 101)
        hello = w.recv()
        self.assertEqual(hello["method"], "server/hello")
        return w

    def turn(self, w, sid, text, approve="once"):
        """Send text; answer approvals; return (final assistant text, all messages)."""
        r = w.call("session/send", {"sessionId": sid, "text": text})
        self.assertIn("result", r, r)
        seen, last = [], None
        while True:
            m = w.recv(90)
            seen.append(m)
            if m.get("method") == "approval/request" and approve:
                w.call("approval/respond", {"requestId": m["params"]["requestId"], "decision": approve})
            if m.get("method") == "session/event":
                e = m["params"]["event"]
                if e["type"] == "assistant_text":
                    last = e["text"]
                # A finished turn ends with "done" and then goes idle; a failed one only goes idle.
                if e["type"] == "agent_status" and e.get("agent") == "main" and e.get("status") == "idle":
                    return last, seen

    def fake_keys(self):
        with open(self.fake_log) as f:
            return [json.loads(l)["key"] for l in f if l.strip()]

    # ── tests ──
    def test_sign_in_and_rate_limit(self):
        h = Http("127.0.0.1", self.port)
        st, _ = h.req("GET", "/api/me")
        self.assertEqual(st, 401)
        st, _ = h.req("POST", "/api/login", {"username": "boss", "password": PASSWORD})
        self.assertEqual(st, 200)
        st, me = h.req("GET", "/api/me")
        self.assertEqual((st, me["admin"]), (200, True))
        st, hdrs, _ = h.req("POST", "/api/login", {"username": "boss", "password": PASSWORD}, raw=True)
        cookie = hdrs["set-cookie"]
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        # Wrong passwords: locked out after five, even for unknown names.
        bad = Http("127.0.0.1", self.port)
        codes = [bad.req("POST", "/api/login", {"username": "nobody-here", "password": "wrong password!"})[0] for _ in range(6)]
        self.assertEqual(codes[:5], [401] * 5)
        self.assertEqual(codes[5], 429)
        # Links work once.
        st, _ = Http("127.0.0.1", self.port).req("POST", "/api/invite", {"token": self.admin_link, "password": PASSWORD})
        self.assertEqual(st, 404)

    def test_cross_site_requests_are_refused(self):
        h = self.member("csrf")
        st, _ = h.req("POST", "/api/projects", {"name": "x"}, headers={"x-vmax": "0"})
        self.assertEqual(st, 403)
        st, _ = h.req("POST", "/api/projects", {"name": "x"}, headers={"origin": "https://evil.example"})
        self.assertEqual(st, 403)
        st, _ = h.req("POST", "/api/projects", {"name": "x"}, headers={"origin": f"http://127.0.0.1:{self.port}"})
        self.assertEqual(st, 200)
        for w, code in [(WS("127.0.0.1", self.port, cookie=h.cookie, origin="https://evil.example"), 403), (WS("127.0.0.1", self.port), 401)]:
            self.assertEqual(w.status, code)
            w.close()
        st, hdrs, _ = h.req("GET", "/app", raw=True)
        self.assertIn("script-src 'self'", hdrs["content-security-policy"])
        self.assertEqual(hdrs["x-content-type-options"], "nosniff")

    def test_chat_uses_the_org_key_through_the_gateway(self):
        h = self.member("chat")
        w = self.ws(h)
        r = w.call("session/create", {"project": "", "cwd": "/etc"})
        self.assertEqual(r["result"]["cwd"], "/work")
        sid = r["result"]["sessionId"]
        text, _ = self.turn(w, sid, "hello there")
        self.assertEqual(text, "Hello from the fake model")
        self.assertEqual(self.fake_keys()[-1], ORG_KEY)
        # Listed with its first message as the title; spend counted by the gateway.
        _, c = h.req("GET", "/api/conversations")
        self.assertEqual(c["conversations"][0]["title"], "hello there")
        _, me = h.req("GET", "/api/me")
        self.assertGreater(me["budget"]["spent_usd"], 0)
        # Resume in a new connection.
        w.close()
        w2 = self.ws(h)
        r = w2.call("session/history", {"sessionId": sid})
        self.assertTrue(any(b.get("text") == "hello there" for m in r["result"]["messages"] for b in m["content"]))
        w2.close()
        # Working in a folder (here made on disk, as from inside the sandbox) makes it a project
        # of theirs, holding its conversations.
        os.makedirs(os.path.join(self.data, "users", str(self.user_id("chat")), "work", "notes"))
        w3 = self.ws(h)
        sid = w3.call("session/create", {"project": "notes"})["result"]["sessionId"]
        self.turn(w3, sid, "first note")
        w3.close()
        _, p = h.req("GET", "/api/projects")
        notes = next(x for x in p["projects"] if x["name"] == "notes")
        self.assertEqual((notes["owner"], notes["visibility"]), ("chat", "private"))
        _, d = h.req("GET", f"/api/projects/{notes['id']}")
        self.assertEqual([c["title"] for c in d["conversations"]], ["first note"])

    def test_relay_refuses_what_the_server_does_not_allow(self):
        h = self.member("rules")
        w = self.ws(h)
        sid = w.call("session/create", {})["result"]["sessionId"]
        for method, params in [
            ("session/setMode", {"sessionId": sid, "mode": "bypass"}),
            ("auth/login", {"provider": "anthropic", "key": "sk-x"}),
            ("shutdown", {}),
            ("session/create", {"project": "../other"}),
            ("session/create", {"permissionMode": "bypass"}),
        ]:
            r = w.call(method, params)
            self.assertIn("error", r, method)
        w.close()

    def test_approvals_are_shared_between_tabs(self):
        h = self.member("tabs")
        a = self.ws(h)
        sid = a.call("session/create", {"project": ""})["result"]["sessionId"]
        a.call("session/send", {"sessionId": sid, "text": "please make a file"})
        req, _ = a.until(lambda m: m.get("method") == "approval/request")
        # A second tab opened now still sees the open request, and answers it.
        b = WS("127.0.0.1", self.port, cookie=h.cookie)
        hello = b.recv()
        self.assertIn(sid, [s["sessionId"] for s in hello["params"]["sessions"]])
        replay = b.recv()
        self.assertEqual(replay["params"]["requestId"], req["params"]["requestId"])
        b.call("approval/respond", {"requestId": req["params"]["requestId"], "decision": "once"})
        done, seen = a.until(lambda m: m.get("method") == "session/event" and m["params"]["event"]["type"] == "agent_status"
                             and m["params"]["event"].get("status") == "idle", 90)
        self.assertTrue(any(m.get("method") == "server/answered" for m in seen))
        uid = self.user_id("tabs")
        with open(os.path.join(self.data, "users", str(uid), "work", "hello.txt")) as f:
            self.assertEqual(f.read(), "hi\n")
        a.close()
        b.close()

    @unittest.skipUnless(SANDBOX, "bubblewrap is not usable here")
    def test_sandbox_hides_the_server_and_other_people(self):
        other = self.member("neighbour")
        w = self.ws(other)
        sid = w.call("session/create", {})["result"]["sessionId"]
        self.turn(w, sid, "run: echo secret-of-neighbour > /work/mine.txt")
        w.close()
        h = self.member("prober")
        w = self.ws(h)
        sid = w.call("session/create", {})["result"]["sessionId"]
        out, _ = self.turn(w, sid, f"run: ls {self.data} 2>&1; ls /home; cat /work/../*/work/mine.txt 2>&1; "
                                   "grep -rl secret-of-neighbour /home /work /tmp /opt 2>/dev/null | head -3; echo ENV=$(env | grep -c VMAX_GATEWAY_TOKEN); "
                                   "tr '\\0' ' ' < /proc/1/cmdline | grep -c vgw- ; touch /usr/x 2>&1")
        self.assertIn("No such file or directory", out)
        self.assertNotIn("secret-of-neighbour", out.replace("grep -rl secret-of-neighbour", ""))
        self.assertIn("ENV=0", out)
        self.assertIn("Read-only file system", out)
        self.assertNotIn("master.key", out)
        w.close()

    def test_own_keys_and_budgets(self):
        h = self.member("frugal")
        uid = self.user_id("frugal")
        w = self.ws(h)
        sid = w.call("session/create", {})["result"]["sessionId"]
        # Budget used up: the gateway refuses before calling the provider.
        n = len(self.fake_keys())
        self.admin.req("PATCH", f"/api/admin/users/{uid}", {"budget_usd": 0})
        _, seen = self.turn(w, sid, "hello")
        self.assertIn("monthly budget", json.dumps(seen))
        self.assertEqual(len(self.fake_keys()), n)
        # Own keys: refused until the person adds one, then theirs is used.
        st, _ = h.req("PUT", "/api/me/keys/anthropic", {"key": "sk-ant-mine-1234567"})
        self.assertEqual(st, 403)
        self.admin.req("PATCH", f"/api/admin/users/{uid}", {"key_mode": "own"})
        _, seen = self.turn(w, sid, "hello again")
        self.assertIn("add a key for anthropic in Settings", json.dumps(seen))
        st, r = h.req("PUT", "/api/me/keys/anthropic", {"key": "sk-ant-mine-1234567"})
        self.assertEqual((st, r["hint"]), (200, "…4567"))
        text, _ = self.turn(w, sid, "and now")
        self.assertEqual(text, "Hello from the fake model")
        self.assertEqual(self.fake_keys()[-1], "sk-ant-mine-1234567")
        # Keys are never shown back, only their last characters.
        _, me = h.req("GET", "/api/me")
        self.assertNotIn("sk-ant-mine", json.dumps(me))
        _, o = self.admin.req("GET", "/api/admin/overview")
        self.assertNotIn(ORG_KEY, json.dumps(o))
        self.assertNotIn("sk-ant-mine", json.dumps(o))
        w.close()

    def test_model_allowlist(self):
        h = self.member("picky")
        self.admin.req("PUT", "/api/admin/settings", {"allowed_models": ["openai/"]})
        try:
            w = self.ws(h)
            r = w.call("session/create", {"model": "anthropic/claude-opus-5-5"})
            self.assertIn("not allowed", r["error"]["message"])
            sid = w.call("session/create", {})["result"]["sessionId"]
            _, seen = self.turn(w, sid, "hello")
            self.assertIn("is not allowed on this server", json.dumps(seen))
            w.close()
        finally:
            self.admin.req("PUT", "/api/admin/settings", {"allowed_models": []})

    def test_admin_controls(self):
        h = self.member("worker")
        st, _ = h.req("GET", "/api/admin/overview")
        self.assertEqual(st, 403)
        st, hdrs, _ = h.req("GET", "/admin", raw=True)
        self.assertEqual((st, hdrs.get("location")), (303, "/app"))
        uid = self.user_id("worker")
        w = self.ws(h)
        w.call("session/create", {})
        _, o = self.admin.req("GET", "/api/admin/overview")
        self.assertIsNotNone(next(u for u in o["users"] if u["id"] == uid)["runner"])
        # Disabling signs the person out and stops their session.
        st, _ = self.admin.req("PATCH", f"/api/admin/users/{uid}", {"active": False})
        self.assertEqual(st, 200)
        self.assertEqual(h.req("GET", "/api/me")[0], 401)
        time.sleep(6)
        _, o = self.admin.req("GET", "/api/admin/overview")
        self.assertIsNone(next(u for u in o["users"] if u["id"] == uid)["runner"])
        # The last admin can't lock themselves out.
        boss = self.user_id("boss")
        st, r = self.admin.req("PATCH", f"/api/admin/users/{boss}", {"role": "member"})
        self.assertEqual(st, 400)
        # Password links replace the password and sign out every browser.
        self.admin.req("PATCH", f"/api/admin/users/{uid}", {"active": True})
        st, r = self.admin.req("POST", f"/api/admin/users/{uid}/reset")
        token = r["link"].split("/invite/")[1]
        h2 = Http("127.0.0.1", self.port)
        self.assertEqual(h2.req("POST", "/api/invite", {"token": token, "password": "another long password"})[0], 200)
        self.assertEqual(h2.req("GET", "/api/me")[1]["user"]["username"], "worker")
        # Every action is logged.
        _, lg = self.admin.req("GET", "/api/admin/log")
        actions = [e["action"] for e in lg["log"]]
        for a in ["invite", "account-created", "user-updated", "password-link", "password-set"]:
            self.assertIn(a, actions)
        # Bad policies are refused.
        st, _ = self.admin.req("PUT", "/api/admin/settings", {"policy": {"disable": "everything"}})
        self.assertEqual(st, 400)

    def test_organisation(self):
        # Everything lives in one organisation; the first admin owns it.
        _, o = self.admin.req("GET", "/api/admin/overview")
        self.assertEqual((o["org"]["name"], o["org"]["slug"]), ("My organisation", "default"))
        self.assertIn(o["server"]["database"], ("sqlite", "postgres"))
        self.assertEqual(next(u for u in o["users"] if u["username"] == "boss")["role"], "owner")
        boss = self.user_id("boss")
        st, r = self.admin.req("PATCH", f"/api/admin/users/{boss}", {"role": "admin"})
        self.assertEqual(st, 400, r)
        self.assertIn("owner", r["error"])
        # Admins rename it; members see the name but can't change it.
        st, _ = self.admin.req("PUT", "/api/admin/settings", {"org_name": "  Acme Robotics "})
        self.assertEqual(st, 200)
        h = self.member("orgmember")
        _, me = h.req("GET", "/api/me")
        self.assertEqual(me["org"]["name"], "Acme Robotics")
        self.assertEqual(h.req("PUT", "/api/admin/settings", {"org_name": "Mine"})[0], 403)
        self.assertEqual(self.admin.req("PUT", "/api/admin/settings", {"org_name": "  "})[0], 400)
        _, lg = self.admin.req("GET", "/api/admin/log")
        self.assertIn("organisation-renamed", [e["action"] for e in lg["log"]])
        # The operator sees it too.
        out = self.vmax("status").stdout
        self.assertIn("organisation: Acme Robotics (default)", out)
        self.assertIn("database:", out)

    def test_vmax_ops_for_admins(self):
        h = self.member("opsuser")
        w = self.ws(h)
        sid = w.call("session/create", {})["result"]["sessionId"]
        self.turn(w, sid, "hello")
        w.close()
        st, s = self.admin.req("GET", "/admin/ops/api/summary?days=1")
        self.assertEqual(st, 200)
        self.assertIn("opsuser", [u["user"] for u in s.get("users", [])])
        self.assertNotIn(self.data, json.dumps(s))
        self.assertEqual(h.req("GET", "/admin/ops/api/summary")[0], 403)
        st, u = self.admin.req("GET", "/api/admin/usage?days=7")
        self.assertTrue(u["by_day"])

    def test_links_made_in_a_sandbox_are_not_followed(self):
        victim = self.member("victim")
        w = self.ws(victim)
        w.call("session/create", {})
        w.close()
        victim_work = os.path.join(self.data, "users", str(self.user_id("victim")), "work")
        h = self.member("linker")
        base = os.path.join(self.data, "users", str(self.user_id("linker")))
        os.makedirs(os.path.join(base, "home"), exist_ok=True)
        os.makedirs(os.path.join(base, "work"), exist_ok=True)
        # As if made from inside the sandbox: links pointing at another person's folder.
        os.symlink(victim_work, os.path.join(base, "home", "uploads"))
        os.symlink(victim_work, os.path.join(base, "work", "sneaky"))
        st, r = h.req("POST", "/api/upload", {"mime": "image/png", "data": "aGVsbG8="})
        self.assertEqual(st, 200, r)
        self.assertEqual([f for f in os.listdir(victim_work) if f.startswith("paste-")], [])
        self.assertFalse(os.path.islink(os.path.join(base, "home", "uploads")))
        st, r = h.req("GET", "/api/files?project=sneaky&q=")
        self.assertEqual(st, 400)
        _, p = h.req("GET", "/api/projects")
        self.assertNotIn("sneaky", [x["name"] for x in p["projects"]])

    def test_gateway_needs_a_live_token(self):
        h = Http("127.0.0.1", self.port)
        st, r = h.req("POST", "/gw/anthropic/v1/messages", {"model": "x"}, headers={"x-api-key": "vgw-made-up"})
        self.assertEqual(st, 401)
        st, r = h.req("POST", "/gw/anthropic/v1/messages", {"model": "x"})
        self.assertEqual(st, 401)


if __name__ == "__main__":
    unittest.main()
