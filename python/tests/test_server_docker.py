"""End-to-end tests of V-max Server's Docker runner: sessions run in a locked-down container per
person on an internal network, with no route to the internet or to other sandboxes, and only the
server's gateway and allowlist proxy reachable.

Needs Docker and a runner image; skipped otherwise. Build a local test image from any image with
bash and git plus this build of vmax at /usr/local/bin/vmax, then:

    VMAX_TEST_RUNNER_IMAGE=vmax-runner:test python3 -m unittest python/tests/test_server_docker.py -v
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
import unittest
import uuid

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from wsclient import Http  # noqa: E402
from test_server import BIN, ORG_KEY, PASSWORD, free_port  # noqa: E402
from test_api import Api, until  # noqa: E402

IMAGE = os.environ.get("VMAX_TEST_RUNNER_IMAGE", "")


def docker(*args, check=True):
    p = subprocess.run(["docker", *args], capture_output=True, text=True, timeout=120)
    if check and p.returncode != 0:
        raise AssertionError(f"docker {' '.join(args)}: {p.stderr}")
    return p.stdout.strip()


def docker_ok():
    if not IMAGE or not shutil.which("docker"):
        return False
    p = subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True, timeout=30)
    return p.returncode == 0


PROBE = r'''
probe() { ( exec 3<>/dev/tcp/$1/$2 ) 2>/tmp/e & p=$!
  for i in 1 2 3 4 5 6; do sleep 0.5; kill -0 $p 2>/dev/null || break; done
  if kill -0 $p 2>/dev/null; then kill $p; echo "$1:$2 blocked"
  else wait $p && echo "$1:$2 open" || echo "$1:$2 closed"; fi; }
'''


@unittest.skipUnless(docker_ok(), "needs Docker and VMAX_TEST_RUNNER_IMAGE")
class DockerRunner(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        cls.data = os.path.join(cls.tmp, "data")
        cls.net = f"vmax-test-{uuid.uuid4().hex[:8]}"
        cls.instance = hashlib.sha256(cls.data.encode()).hexdigest()[:12]
        cls.fport = free_port()
        cls.fake = subprocess.Popen([sys.executable, os.path.join(HERE, "fake_provider.py"), str(cls.fport),
                                     os.path.join(cls.tmp, "fake.log")], stdout=subprocess.PIPE, text=True)
        cls.fake.stdout.readline()
        cls.port = free_port()
        out = cls.vmax("init", "--admin", "boss", "--listen", f"127.0.0.1:{cls.port}").stdout
        cls.boss_link = out.split("/invite/")[1].split()[0]
        out = cls.vmax("org", "create", "beta", "--name", "Beta", "--admin", "zed").stdout
        cls.zed_link = out.split("/invite/")[1].split()[0]
        cfg_path = os.path.join(cls.data, "server.json")
        with open(cfg_path) as f:
            cfg = json.load(f)
        cfg["providers"]["anthropic"]["base_url"] = f"http://127.0.0.1:{cls.fport}"
        cfg["providers"]["anthropic"]["api_key_env"] = "VMAX_TEST_NO_SUCH_VAR"
        cfg["egress_port"] = free_port()
        cfg["sandbox"].update({"driver": "docker", "memory_mb": 768, "max_processes": 300, "cpus": 1.5,
                               "docker": {"image": IMAGE, "network": cls.net}})
        with open(cfg_path, "w") as f:
            json.dump(cfg, f)
        for org in ([], ["--org", "beta"]):
            p = subprocess.run([BIN, "server", "--data", cls.data, "set-key", "anthropic", *org], input=ORG_KEY + "\n",
                               capture_output=True, text=True, timeout=30)
            assert p.returncode == 0, p.stderr
        cls.start()
        cls.boss = cls.accept(cls.boss_link)
        cls.zed = cls.accept(cls.zed_link)

    @classmethod
    def start(cls):
        cls.log = open(os.path.join(cls.tmp, "server.log"), "a")
        cls.srv = subprocess.Popen([BIN, "server", "--data", cls.data, "start"], stdout=cls.log, stderr=subprocess.STDOUT)
        for _ in range(150):
            try:
                socket.create_connection(("127.0.0.1", cls.port), timeout=0.2).close()
                return
            except OSError:
                if cls.srv.poll() is not None:
                    raise AssertionError(open(os.path.join(cls.tmp, "server.log")).read())
                time.sleep(0.1)

    @classmethod
    def stop(cls):
        cls.srv.terminate()
        try:
            cls.srv.wait(timeout=20)
        except subprocess.TimeoutExpired:
            cls.srv.kill()
        cls.log.close()

    @classmethod
    def tearDownClass(cls):
        cls.stop()
        cls.fake.kill()
        ids = docker("ps", "-aq", "--filter", f"label=vmax.instance={cls.instance}", check=False).split()
        if ids:
            docker("rm", "-f", *ids, check=False)
        docker("network", "rm", cls.net, check=False)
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

    def person(self, admin, name):
        st, r = admin.req("POST", "/api/v1/invites", {"username": name, "role": "member"})
        self.assertEqual(st, 201, r)
        h = self.accept(r["link"].split("/invite/")[1], name.title())
        st, k = h.req("POST", "/api/v1/api-keys", {"name": "t", "scopes": ["read", "run"]})
        self.assertEqual(st, 201, k)
        return h, Api(self.port, k["key"])

    def container_of(self, uid):
        ids = docker("ps", "-q", "--filter", f"label=vmax.instance={self.instance}", "--filter", f"label=vmax.user={uid}").split()
        self.assertEqual(len(ids), 1, ids)
        return json.loads(docker("inspect", ids[0]))[0]

    def uid(self, admin, name):
        _, m = admin.req("GET", "/api/v1/members?limit=100")
        return next(u["id"] for u in m["data"] if u["username"] == name)

    def chat(self, api, project):
        _, p = api.req("POST", "/api/v1/projects", {"name": project})
        st, s = api.req("POST", f"/api/v1/projects/{p['id']}/sessions", {})
        self.assertEqual(st, 201, s)
        q, conn = api.events(f"/api/v1/sessions/{s['id']}/events")
        api.req("POST", f"/api/v1/sessions/{s['id']}/messages", {"text": "hello there"})
        _, seen = until(q, lambda e: e[0] == "session/event" and e[1]["event"]["type"] == "agent_status"
                        and e[1]["event"].get("status") == "idle")
        texts = [e[1]["event"].get("text") for e in seen if e[0] == "session/event" and e[1]["event"]["type"] == "assistant_text"]
        self.assertIn("Hello from the fake model", texts, [e[0] + ":" + json.dumps(e[1])[:200] for e in seen])
        return s["id"], q, conn

    # ── tests ──
    def test_sessions_run_in_a_locked_down_container(self):
        h, api = self.person(self.boss, "dora")
        sid, q, conn = self.chat(api, "app")
        uid = self.uid(self.boss, "dora")
        c = self.container_of(uid)
        hc = c["HostConfig"]
        self.assertTrue(hc["ReadonlyRootfs"])
        self.assertEqual(hc["CapDrop"], ["ALL"])
        self.assertIn("no-new-privileges", hc["SecurityOpt"])
        self.assertEqual((hc["Memory"], hc["PidsLimit"], hc["NanoCpus"]), (768 * 1024 * 1024, 300, 1_500_000_000))
        self.assertEqual(hc["NetworkMode"], self.net)
        self.assertNotEqual(c["Config"]["User"].split(":")[0], "0")
        self.assertFalse(hc.get("Privileged"))
        certs = {os.environ.get(k) for k in ("SSL_CERT_FILE", "VMAX_CA_BUNDLE")} - {None, ""}
        mounts = sorted(m["Destination"] for m in c["Mounts"] if m["Destination"] not in certs)
        self.assertEqual(mounts, ["/home/vmax", "/opt/vmax/gitconfig", "/opt/vmax/policy.json", "/work"])
        self.assertTrue(all(not m["RW"] for m in c["Mounts"] if m["Destination"] in certs))
        self.assertTrue(all(m["RW"] is False for m in c["Mounts"] if m["Destination"].startswith("/opt")))
        users_dir = os.path.join(self.data, "users", str(uid))
        self.assertTrue(all(m["Source"].startswith(users_dir) or m["Source"].startswith(os.path.join(self.data, "runtime"))
                            for m in c["Mounts"] if m["Destination"] not in certs))
        # The gateway token is in its environment, not on its command line.
        self.assertFalse(any("vgw-" in a for a in c["Args"]))
        self.assertTrue(any(e.startswith("VMAX_GATEWAY_TOKEN=vgw-") for e in c["Config"]["Env"]))
        # A file written through an approval lands in the person's folder.
        api.req("POST", f"/api/v1/sessions/{sid}/messages", {"text": "please make a file"})
        (_, req), _ = until(q, lambda e: e[0] == "approval/request")
        api.req("POST", f"/api/v1/sessions/{sid}/approvals/{req['requestId']}", {"decision": "once"})
        until(q, lambda e: e[0] == "session/event" and e[1]["event"]["type"] == "agent_status"
              and e[1]["event"].get("status") == "idle")
        conn.close()
        with open(os.path.join(users_dir, "work", "app", "hello.txt")) as f:
            self.assertEqual(f.read(), "hi\n")
        # Stopping the session removes the container.
        st, _ = self.boss.req("POST", f"/api/admin/users/{uid}/stop")
        self.assertEqual(st, 200)
        for _ in range(50):
            if not docker("ps", "-aq", "--filter", f"label=vmax.user={uid}", "--filter", f"label=vmax.instance={self.instance}"):
                break
            time.sleep(0.2)
        self.assertEqual(docker("ps", "-aq", "--filter", f"label=vmax.user={uid}", "--filter", f"label=vmax.instance={self.instance}"), "")

    def test_network_is_closed_except_for_the_server(self):
        _, a = self.person(self.boss, "nina")
        _, b = self.person(self.zed, "omar")
        self.chat(a, "one")
        self.chat(b, "two")
        ca = self.container_of(self.uid(self.boss, "nina"))
        cb = self.container_of(self.uid(self.zed, "omar"))
        b_ip = next(iter(cb["NetworkSettings"]["Networks"].values()))["IPAddress"]
        gw = docker("network", "inspect", "-f", "{{range .IPAM.Config}}{{.Gateway}}{{end}}", self.net)
        env = dict(e.split("=", 1) for e in ca["Config"]["Env"])
        self.assertIn(f"@{gw}:", env["HTTPS_PROXY"])
        self.assertEqual(env["VMAX_GATEWAY"], f"http://{gw}:{self.port}")
        self.assertEqual(docker("exec", ca["Id"], "bash", "-c", "echo ok > /tmp/t && cat /tmp/t && touch /work/one/x && echo w"), "ok\nw")
        self.assertNotEqual(subprocess.run(["docker", "exec", ca["Id"], "touch", "/etc/x"], capture_output=True).returncode, 0)
        out = docker("exec", ca["Id"], "bash", "-c", PROBE + f"""
probe {gw} {self.port}; probe {b_ip} 22; probe 1.1.1.1 443; probe 169.254.169.254 80""")
        self.assertIn(f"{gw}:{self.port} open", out)
        self.assertIn(f"{b_ip}:22 blocked", out)
        self.assertRegex(out, r"1\.1\.1\.1:443 (blocked|closed)")
        self.assertNotIn("1.1.1.1:443 open", out)
        self.assertNotIn("169.254.169.254:80 open", out)
        # Organisations never share a container.
        self.assertNotEqual(ca["Id"], cb["Id"])
        self.assertNotEqual(ca["Config"]["Labels"]["vmax.org"], cb["Config"]["Labels"]["vmax.org"])

    def test_restart_removes_leftovers_and_refuses_an_open_network(self):
        # A container a crash left behind is removed on the next start.
        docker("run", "-d", "--label", f"vmax.instance={self.instance}", "--network", "none",
               IMAGE, "bash", "-c", "while true; do sleep 1; done")
        type(self).stop()
        type(self).start()
        for _ in range(50):
            if not docker("ps", "-aq", "--filter", f"label=vmax.instance={self.instance}"):
                break
            time.sleep(0.2)
        self.assertEqual(docker("ps", "-aq", "--filter", f"label=vmax.instance={self.instance}"), "")
        # A network with a route out is refused.
        open_net = f"vmax-open-{uuid.uuid4().hex[:6]}"
        docker("network", "create", open_net)
        try:
            cfg_path = os.path.join(self.data, "server.json")
            with open(cfg_path) as f:
                cfg = json.load(f)
            bad = dict(cfg)
            bad["sandbox"] = dict(cfg["sandbox"], docker=dict(cfg["sandbox"]["docker"], network=open_net))
            with open(cfg_path, "w") as f:
                json.dump(bad, f)
            p = subprocess.run([BIN, "server", "--data", self.data, "start"], capture_output=True, text=True, timeout=60)
            self.assertNotEqual(p.returncode, 0)
            self.assertIn("lets sandboxes reach the internet or each other", p.stderr)
        finally:
            with open(cfg_path, "w") as f:
                json.dump(cfg, f)
            docker("network", "rm", open_net, check=False)


if __name__ == "__main__":
    unittest.main()
