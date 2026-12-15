"""End-to-end tests of API v1 (`/api/v1`) of V-max Server: API keys and scopes, projects, agent
sessions with live server-sent events and approvals, administration, errors, paging, rate limits,
idempotent session starts, the OpenAPI description, and isolation between organisations. A fake
Anthropic API stands in for the model provider.

Run:  cargo build && python3 -m unittest python/tests/test_api.py -v
"""
import http.client
import json
import os
import queue
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wsclient import Http  # noqa: E402
from test_server import BIN, ORG_KEY, PASSWORD, SANDBOX, free_port  # noqa: E402


class Api:
    """A program using an API key: no cookies, no browser headers."""

    def __init__(self, port, key):
        self.port, self.key = port, key

    def req(self, method, path, body=None, headers=None, raw=False):
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=90)
        h = {"authorization": f"Bearer {self.key}"}
        if body is not None:
            h["content-type"] = "application/json"
        h.update(headers or {})
        c.request(method, path, body=json.dumps(body) if body is not None else None, headers=h)
        r = c.getresponse()
        data = r.read()
        hdrs = {k.lower(): v for k, v in r.getheaders()}
        c.close()
        try:
            out = json.loads(data) if data else {}
        except ValueError:
            out = {"_text": data.decode(errors="replace")}
        return (r.status, hdrs, out) if raw else (r.status, out)

    def events(self, path):
        """Server-sent events from `path`, read in the background into a queue of (event, data)."""
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=120)
        c.request("GET", path, headers={"authorization": f"Bearer {self.key}", "accept": "text/event-stream"})
        r = c.getresponse()
        q = queue.Queue()
        if r.status != 200:
            q.put(("_status", r.status))
            return q, c

        def pump():
            ev, data = None, []
            try:
                while True:
                    line = r.readline()
                    if not line:
                        break
                    line = line.decode().rstrip("\r\n")
                    if line.startswith("event:"):
                        ev = line[6:].strip()
                    elif line.startswith("data:"):
                        data.append(line[5:].strip())
                    elif line == "" and ev:
                        q.put((ev, json.loads("\n".join(data))))
                        ev, data = None, []
            except Exception:  # the connection was closed under us
                pass
            q.put(("_closed", None))

        threading.Thread(target=pump, daemon=True).start()
        return q, c


def until(q, pred, timeout=90):
    seen, deadline = [], time.time() + timeout
    while time.time() < deadline:
        try:
            item = q.get(timeout=1)
        except queue.Empty:
            continue
        seen.append(item)
        if pred(item):
            return item, seen
        if item[0] == "_closed":
            break
    raise AssertionError(f"not seen; got {[s[0] for s in seen]}")


class ApiV1(unittest.TestCase):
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
        cls.boss = cls.accept(boss_link)
        cls.zed = cls.accept(zed_link)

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

    def person(self, admin, name, role="member"):
        st, r = admin.req("POST", "/api/v1/invites", {"username": name, "role": role})
        self.assertEqual(st, 201, r)
        return self.accept(r["link"].split("/invite/")[1], name.title())

    def key(self, browser, scopes, name="test key", **extra):
        st, r = browser.req("POST", "/api/v1/api-keys", {"name": name, "scopes": scopes, **extra})
        self.assertEqual(st, 201, r)
        self.assertTrue(r["key"].startswith("vk_"))
        return Api(self.port, r["key"]), r

    # ── tests ──
    def test_every_route_is_described_and_needs_a_credential(self):
        st, doc = Http("127.0.0.1", self.port).req("GET", "/api/v1/openapi.json")
        self.assertEqual((st, doc["openapi"]), (200, "3.1.0"))
        bad = Api(self.port, "vk_" + "0" * 64)
        n = 0
        for path, ops in doc["paths"].items():
            for method, op in ops.items():
                if op.get("security") == []:
                    continue
                url = path.replace("{id}", "x").replace("{request}", "y").replace("{provider}", "anthropic")
                st, r = bad.req(method.upper(), url, {} if method in ("post", "put", "patch") else None)
                self.assertEqual((st, r.get("error", {}).get("code")), (401, "unauthorized"), f"{method} {path}")
                self.assertIn("x-scope", op)
                n += 1
        self.assertGreater(n, 30)

    def test_api_keys_and_scopes(self):
        h = self.person(self.boss, "kay")
        reader, info = self.key(h, ["read"], name="dashboard", expires_days=30)
        # Shown once: listed by prefix only.
        _, keys = h.req("GET", "/api/v1/api-keys")
        k = next(x for x in keys["data"] if x["id"] == info["id"])
        self.assertEqual((k["name"], k["scopes"], k["prefix"]), ("dashboard", ["read"], info["key"][:11]))
        self.assertNotIn(info["key"], json.dumps(keys))
        self.assertIsNotNone(k["expires"])
        st, me = reader.req("GET", "/api/v1/me")
        self.assertEqual((st, me["credential"], me["scopes"], me["user"]["username"]), (200, "api_key", ["read"], "kay"))
        # Scopes are enforced, with a clear error.
        st, r = reader.req("POST", "/api/v1/projects", {"name": "nope"})
        self.assertEqual((st, r["error"]["code"]), (403, "forbidden"))
        self.assertIn("'run' scope", r["error"]["message"])
        # A key can't make keys; a member can't give themselves admin.
        self.assertEqual(reader.req("POST", "/api/v1/api-keys", {"name": "x", "scopes": ["read"]})[0], 403)
        self.assertEqual(h.req("POST", "/api/v1/api-keys", {"name": "x", "scopes": ["admin"]})[0], 403)
        self.assertEqual(h.req("POST", "/api/v1/api-keys", {"name": "x", "scopes": ["root"]})[0], 400)
        self.assertEqual(h.req("POST", "/api/v1/api-keys", {"name": "", "scopes": ["read"]})[0], 400)
        # Viewers get read keys only.
        v = self.person(self.boss, "vee", role="viewer")
        self.assertEqual(v.req("POST", "/api/v1/api-keys", {"name": "x", "scopes": ["run"]})[0], 403)
        # Revoked keys stop working.
        self.assertEqual(reader.req("DELETE", f"/api/v1/api-keys/{info['id']}")[0], 200)
        st, r = reader.req("GET", "/api/v1/me")
        self.assertEqual((st, r["error"]["code"]), (401, "unauthorized"))
        # Disabling the member revokes their keys; a demoted admin's key loses the admin scope.
        runner, _ = self.key(h, ["read", "run"])
        kid = self.uid("kay")
        self.boss.req("PATCH", f"/api/v1/members/{kid}", {"active": False})
        self.assertEqual(runner.req("GET", "/api/v1/me")[0], 401)
        self.boss.req("PATCH", f"/api/v1/members/{kid}", {"active": True})
        lead = self.person(self.boss, "lead", role="admin")
        adm, _ = self.key(lead, ["read", "admin"])
        self.assertEqual(adm.req("GET", "/api/v1/members")[0], 200)
        self.boss.req("PATCH", f"/api/v1/members/{self.uid('lead')}", {"role": "member"})
        self.assertEqual(adm.req("GET", "/api/v1/members")[0], 403)
        self.assertEqual(adm.req("GET", "/api/v1/me")[1]["scopes"], ["read"])
        actions = [e["action"] for e in self.boss.req("GET", "/api/v1/audit-log")[1]["data"]]
        self.assertIn("api-key-created", actions)
        self.assertIn("api-key-revoked", actions)

    def uid(self, name):
        _, m = self.boss.req("GET", "/api/v1/members?limit=100")
        return next(u["id"] for u in m["data"] if u["username"] == name)

    def test_sessions_events_and_approvals(self):
        h = self.person(self.boss, "sam")
        api, _ = self.key(h, ["read", "run"])
        st, p = api.req("POST", "/api/v1/projects", {"name": "api-app"})
        self.assertEqual((st, p["access"], p["visibility"]), (201, "owner", "private"))
        self.assertEqual(api.req("POST", "/api/v1/projects", {"name": "api-app"})[0], 409)
        # Start a session; the same Idempotency-Key gives the same answer.
        idem = {"idempotency-key": str(uuid.uuid4())}
        st, hd, s = api.req("POST", f"/api/v1/projects/{p['id']}/sessions", {}, headers=idem, raw=True)
        self.assertEqual(st, 201, s)
        st2, hd2, s2 = api.req("POST", f"/api/v1/projects/{p['id']}/sessions", {}, headers=idem, raw=True)
        self.assertEqual((st2, s2["id"], hd2.get("idempotent-replayed")), (201, s["id"], "true"))
        sid = s["id"]
        # Live events, then a message.
        q, conn = api.events(f"/api/v1/sessions/{sid}/events")
        st, r = api.req("POST", f"/api/v1/sessions/{sid}/messages", {"text": "hello there"})
        self.assertEqual((st, r), (202, {"accepted": True}))
        _, seen = until(q, lambda e: e[0] == "session/event" and e[1]["event"]["type"] == "agent_status"
                        and e[1]["event"].get("status") == "idle")
        texts = [e[1]["event"].get("text") for e in seen if e[0] == "session/event" and e[1]["event"]["type"] == "assistant_text"]
        self.assertIn("Hello from the fake model", texts)
        # An approval, answered through the API.
        api.req("POST", f"/api/v1/sessions/{sid}/messages", {"text": "please make a file"})
        (_, req), _ = until(q, lambda e: e[0] == "approval/request")
        self.assertEqual(api.req("POST", f"/api/v1/sessions/{sid}/approvals/nope", {"decision": "once"})[0], 404)
        self.assertEqual(api.req("POST", f"/api/v1/sessions/{sid}/approvals/{req['requestId']}", {"decision": "maybe"})[0], 400)
        st, r = api.req("POST", f"/api/v1/sessions/{sid}/approvals/{req['requestId']}", {"decision": "once"})
        self.assertEqual((st, r), (200, {"answered": True}))
        until(q, lambda e: e[0] == "session/event" and e[1]["event"]["type"] == "agent_status"
              and e[1]["event"].get("status") == "idle")
        conn.close()
        with open(os.path.join(self.data, "users", str(self.uid("sam")), "work", "api-app", "hello.txt")) as f:
            self.assertEqual(f.read(), "hi\n")
        # Listed, readable, renamable.
        _, ls = api.req("GET", f"/api/v1/sessions?project_id={p['id']}")
        self.assertEqual([x["id"] for x in ls["data"]], [sid])
        st, d = api.req("GET", f"/api/v1/sessions/{sid}")
        self.assertEqual((st, d["title"], d["live"]), (200, "hello there", True))
        self.assertTrue(any(b.get("text") == "hello there" for m in d["messages"] for b in m["content"]))
        self.assertEqual(api.req("PATCH", f"/api/v1/sessions/{sid}", {"title": "Greeting"})[1]["title"], "Greeting")
        self.assertEqual(api.req("POST", f"/api/v1/sessions/{sid}/interrupt")[0], 200)
        # Starting with a prompt does both in one call.
        st, s3 = api.req("POST", f"/api/v1/projects/{p['id']}/sessions", {"prompt": "hello again"})
        self.assertEqual((st, s3["prompt_sent"]), (201, True))
        # Only the owner starts sessions in a project; others can't see private ones at all.
        other, _ = self.key(self.person(self.boss, "olga"), ["read", "run"])
        self.assertEqual(other.req("POST", f"/api/v1/projects/{p['id']}/sessions", {})[0], 404)
        self.assertEqual(other.req("GET", f"/api/v1/sessions/{sid}")[0], 404)
        self.assertEqual(other.req("POST", f"/api/v1/sessions/{sid}/messages", {"text": "hi"})[0], 404)
        api.req("PATCH", f"/api/v1/projects/{p['id']}", {"visibility": "org"})
        st, r = other.req("POST", f"/api/v1/projects/{p['id']}/sessions", {})
        self.assertEqual((st, r["error"]["code"]), (403, "forbidden"))
        _, shared = other.req("GET", f"/api/v1/sessions?project_id={p['id']}")
        self.assertIn(sid, [x["id"] for x in shared["data"]])
        # Usage counts what the sessions spent.
        _, u = api.req("GET", "/api/v1/usage?days=7")
        self.assertGreater(sum(d["cost_usd"] for d in u["me"]["by_day"]), 0)
        self.assertNotIn("organisation", u)
        # The organisation's own monthly limit (set by the operator) stops model calls.
        self.vmax("org", "limits", "default", "--budget", "0")
        try:
            q2, conn2 = api.events(f"/api/v1/sessions/{s3['id']}/events")
            api.req("POST", f"/api/v1/sessions/{s3['id']}/messages", {"text": "hello once more"})
            _, seen = until(q2, lambda e: e[0] == "session/event" and e[1]["event"]["type"] == "agent_status"
                            and e[1]["event"].get("status") == "idle")
            conn2.close()
            self.assertTrue(any("monthly limit" in json.dumps(e[1]) for e in seen), [e[0] for e in seen])
        finally:
            self.vmax("org", "limits", "default", "--budget", "none")
        # Remove from the list.
        self.assertEqual(api.req("DELETE", f"/api/v1/sessions/{sid}")[0], 200)
        self.assertEqual(api.req("DELETE", f"/api/v1/sessions/{sid}")[0], 404)

    def test_administration(self):
        adm, _ = self.key(self.boss, ["read", "run", "admin"])
        st, inv = adm.req("POST", "/api/v1/invites", {"username": "newbie", "role": "viewer"})
        self.assertEqual(st, 201, inv)
        _, invs = adm.req("GET", "/api/v1/invites")
        iid = next(i["id"] for i in invs["data"] if i["username"] == "newbie")
        self.assertEqual(adm.req("DELETE", f"/api/v1/invites/{iid}")[0], 200)
        self.assertEqual(adm.req("DELETE", f"/api/v1/invites/{iid}")[0], 404)
        st, t = adm.req("POST", "/api/v1/teams", {"name": "API team"})
        self.assertEqual(st, 201)
        boss_id = self.uid("boss")
        st, t2 = adm.req("PATCH", f"/api/v1/teams/{t['id']}", {"members": [boss_id], "name": "API team 2"})
        self.assertEqual((st, t2["members"], t2["name"]), (200, [boss_id], "API team 2"))
        self.assertEqual(adm.req("DELETE", f"/api/v1/teams/{t['id']}")[0], 200)
        st, pk = adm.req("PUT", "/api/v1/provider-keys/openai", {"key": "sk-openai-test-1234"})
        self.assertEqual((st, pk["hint"]), (200, "…1234"))
        _, pks = adm.req("GET", "/api/v1/provider-keys")
        self.assertEqual(next(k for k in pks["data"] if k["provider"] == "openai")["hint"], "…1234")
        self.assertNotIn("sk-openai-test-1234", json.dumps(pks))
        self.assertEqual(adm.req("DELETE", "/api/v1/provider-keys/openai")[0], 200)
        self.assertEqual(adm.req("PUT", "/api/v1/provider-keys/nope", {"key": "sk-123456789"})[0], 404)
        st, pol = adm.req("PUT", "/api/v1/policy", {"default_budget_usd": 12, "org_name": "API Org"})
        self.assertEqual((st, pol["default_budget_usd"], pol["org_name"]), (200, 12.0, "API Org"))
        self.assertEqual(adm.req("PUT", "/api/v1/policy", {"egress_allow": ["not a host"]})[0], 400)
        _, u = adm.req("GET", "/api/v1/usage")
        self.assertIn("organisation", u)
        # Paging.
        for n in ["pa1", "pa2", "pa3"]:
            self.person(self.boss, n)
        _, p1 = adm.req("GET", "/api/v1/members?limit=2")
        self.assertEqual(len(p1["data"]), 2)
        _, p2 = adm.req("GET", f"/api/v1/members?limit=2&cursor={p1['next_cursor']}")
        self.assertTrue(set(x["id"] for x in p1["data"]).isdisjoint(x["id"] for x in p2["data"]))
        st, r = adm.req("GET", "/api/v1/members?limit=500")
        self.assertEqual((st, r["error"]["code"]), (400, "bad_request"))
        # The owner can't be demoted through the API either.
        st, r = adm.req("PATCH", f"/api/v1/members/{boss_id}", {"role": "member"})
        self.assertEqual(st, 400)

    def test_errors_headers_and_rate_limit(self):
        h = self.person(self.boss, "rita")
        api, _ = self.key(h, ["read"])
        st, hd, r = api.req("GET", f"/api/v1/projects/{uuid.uuid4()}", raw=True)
        self.assertEqual((st, r["error"]["code"]), (404, "not_found"))
        self.assertEqual(hd["ratelimit-limit"], "120")
        self.assertIn("ratelimit-remaining", hd)
        # A browser call that changes something still needs the anti-forgery header.
        c = http.client.HTTPConnection("127.0.0.1", self.port, timeout=30)
        c.request("POST", "/api/v1/projects", body="{}", headers={"cookie": h.cookie, "content-type": "application/json"})
        self.assertEqual(c.getresponse().status, 403)
        c.close()
        # Bursts beyond the limit are refused, per credential.
        burst, _ = self.key(h, ["read"])
        codes = [burst.req("GET", "/api/v1/me")[0] for _ in range(125)]
        self.assertIn(429, codes)
        st, hd, r = burst.req("GET", "/api/v1/me", raw=True)
        self.assertEqual((st, r["error"]["code"], hd["ratelimit-remaining"]), (429, "rate_limited", "0"))
        self.assertEqual(api.req("GET", "/api/v1/me")[0], 200)

    def test_organisations_stay_apart(self):
        h = self.person(self.boss, "alma")
        a, _ = self.key(h, ["read", "run"])
        _, p = a.req("POST", "/api/v1/projects", {"name": "secret"})
        _, s = a.req("POST", f"/api/v1/projects/{p['id']}/sessions", {"prompt": "hello there"})
        zk, _ = self.key(self.zed, ["read", "run", "admin"])
        missing = str(uuid.uuid4())
        for m, path, body in [
            ("GET", "/api/v1/projects/{ID}", None),
            ("PATCH", "/api/v1/projects/{ID}", {"visibility": "org"}),
            ("DELETE", "/api/v1/projects/{ID}", None),
            ("POST", "/api/v1/projects/{ID}/sessions", {}),
            ("GET", "/api/v1/projects/{ID}/files", None),
            ("GET", "/api/v1/sessions?project_id={ID}", None),
        ]:
            r1 = zk.req(m, path.replace("{ID}", p["id"]), body)
            r2 = zk.req(m, path.replace("{ID}", missing), body)
            self.assertEqual(json.dumps(r1).replace(p["id"], "X"), json.dumps(r2).replace(missing, "X"), path)
            self.assertEqual(r1[0], 404, path)
        for m, path, body in [
            ("GET", "/api/v1/sessions/{ID}", None),
            ("POST", "/api/v1/sessions/{ID}/messages", {"text": "hi"}),
            ("PATCH", "/api/v1/sessions/{ID}", {"title": "x"}),
            ("GET", "/api/v1/sessions/{ID}/events", None),
        ]:
            r1 = zk.req(m, path.replace("{ID}", s["id"]), body)
            r2 = zk.req(m, path.replace("{ID}", "no-such-session"), body)
            self.assertEqual((r1[0], r1[1]), (r2[0], r2[1]), path)
            self.assertEqual(r1[0], 404, path)
        self.assertEqual(zk.req("PATCH", f"/api/v1/members/{self.uid('alma')}", {"active": False})[0], 404)
        self.assertTrue(all(x["username"] != "alma" for x in zk.req("GET", "/api/v1/members?limit=100")[1]["data"]))
        self.assertTrue(all(k["user"] != "alma" for k in zk.req("GET", "/api/v1/api-keys?all=true")[1]["data"]))
        self.assertEqual(a.req("GET", "/api/v1/me")[0], 200)


if __name__ == "__main__":
    unittest.main()
