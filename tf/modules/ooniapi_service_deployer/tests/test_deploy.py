"""deploy.py's logic, with the host, S3 and the clock stubbed: which slot a
deploy replaces, what it does when the slot or nginx fails, and what it
reads from AWS. No SSH, AWS or containers.
    python3 -m unittest discover -s tf/modules/ooniapi_service_deployer/tests"""
import importlib.util
import os
import re
import subprocess
import tempfile
import types
import unittest
from unittest import mock

HERE = os.path.dirname(os.path.abspath(__file__))
MODULE = os.path.join(HERE, "..")

spec = importlib.util.spec_from_file_location("deploy", os.path.join(MODULE, "files", "deploy.py"))
deploy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(deploy)
deploy.log.disabled = True  # the tests check results, not log lines

SERVICE, PORT_A, PORT_B = "oonirun", "18021", "18022"
UPSTREAM_PATH = f"/etc/nginx/conf.d/{SERVICE}-upstream.conf"
ACTIVE_SLOT_PATH = f"/etc/ooniapi/{SERVICE}/active_slot"


def upstream_template():
    """nginx_upstream.conf.tftpl as Terraform renders it into the deploy bucket"""
    with open(os.path.join(MODULE, "templates", "nginx_upstream.conf.tftpl")) as f:
        text = f.read()
    for var, value in (("service_name", SERVICE), ("host_port_a", PORT_A), ("host_port_b", PORT_B)):
        text = text.replace("${" + var + "}", value)
    assert "${" not in text, "the template has variables these tests don't fill in"
    return text


def upstream(live):
    """The upstream file a deploy to slot `live` writes"""
    return (upstream_template()
            .replace("__STATE_A__", "" if live == "a" else "down")
            .replace("__STATE_B__", "" if live == "b" else "down")
            .replace("__CACHE_VERSION__", "old-tag"))


# what the ooniapi_gateway role seeds before a service's first deploy
SEEDED = f"""map "" $ooniapi_cache_version_{SERVICE} {{
    default "";
}}
upstream {SERVICE} {{
    server 127.0.0.1:{PORT_A};
    server 127.0.0.1:{PORT_B} down;
}}
"""


class FakeHost:
    """The commands deploy.py runs on a host, acting on a dict of files"""

    def __init__(self, files, since_flip=10_000, healthy=True, nginx_ok=lambda content: True):
        self.files = dict(files)
        self.since_flip = since_flip
        self.healthy = healthy          # bool, or a list of results, one per check
        self.nginx_ok = nginx_ok        # upstream content -> whether nginx -t passes
        self.commands = []

    def run(self, cmd):
        self.commands.append(cmd)
        m = re.fullmatch(r"cat (\S+) 2>/dev/null \|\| (true|echo a)", cmd)
        if m:
            return self.files.get(m.group(1), "" if m.group(2) == "true" else "a\n")
        if cmd.startswith("echo $(( $(date +%s) - $(stat -c %Y "):
            return f"{self.since_flip}\n"
        m = re.fullmatch(r"sudo install -m \d+ -o root -g root (\S+) (\S+) && rm -f \S+", cmd)
        if m:
            self.files[m.group(2)] = self.files.pop(m.group(1))
            return ""
        m = re.fullmatch(r"sudo mv (\S+) (\S+)", cmd)
        if m:
            self.files[m.group(2)] = self.files.pop(m.group(1))
            return ""
        m = re.fullmatch(r"echo (\w) \| sudo tee (\S+) > /dev/null", cmd)
        if m:
            self.files[m.group(2)] = m.group(1) + "\n"
            return ""
        if cmd in ("sudo systemctl daemon-reload", "sudo systemctl reload nginx") or cmd.startswith("sudo systemctl restart "):
            return ""
        raise AssertionError(f"unexpected command: {cmd}")

    def succeeds(self, cmd):
        self.commands.append(cmd)
        if "/health" in cmd:
            if isinstance(self.healthy, list):
                return self.healthy.pop(0) if self.healthy else False
            return self.healthy
        if cmd == "sudo nginx -t":
            return self.nginx_ok(self.files.get(UPSTREAM_PATH, ""))
        raise AssertionError(f"unexpected command: {cmd}")

    def did(self, prefix):
        return [c for c in self.commands if c.startswith(prefix)]


class FakeClock:
    def __init__(self):
        self.now, self.slept = 0.0, []

    def monotonic(self):
        return self.now

    def sleep(self, s):
        self.slept.append(s)
        self.now += s


def ctx(**kw):
    return {"service": SERVICE, "user": "deploy", "bucket": "b", "image_tag": "20261124-abc1234",
            "host_port_a": PORT_A, "host_port_b": PORT_B, "health_check_timeout": 120,
            "drain_timeout": 300, "env_file": "TOKEN=x\n", **kw}


def run_deploy(host, **ctx_kw):
    """deploy_host() against host; returns (exit message or None, clock)"""
    clock = FakeClock()
    s3 = {f"{SERVICE}/{SERVICE}-upstream.conf": upstream_template(),
          f"{SERVICE}/{SERVICE}-a.container": "Image=docker.io/ooni/api-oonirun:__IMAGE_TAG__\n",
          f"{SERVICE}/{SERVICE}-b.container": "Image=docker.io/ooni/api-oonirun:__IMAGE_TAG__\n"}

    def scp(user, h, local, remote):
        with open(local) as f:
            host.files[remote] = f.read()

    with tempfile.TemporaryDirectory() as tmp, \
            mock.patch.object(deploy.tempfile, "tempdir", tmp), \
            mock.patch.object(deploy, "time", clock), \
            mock.patch.object(deploy, "ssh", lambda u, h, c: host.run(c)), \
            mock.patch.object(deploy, "ssh_output", lambda u, h, c: host.run(c)), \
            mock.patch.object(deploy, "ssh_succeeds", lambda u, h, c: host.succeeds(c)), \
            mock.patch.object(deploy, "scp", scp), \
            mock.patch.object(deploy, "s3_fetch", lambda bucket, key: s3[key]):
        try:
            deploy.deploy_host("backend-hel.ooni.org", ctx(**ctx_kw))
        except SystemExit as e:
            return str(e), clock
    return None, clock


class TestServingSlot(unittest.TestCase):
    def test_the_slot_the_rendered_template_has_in_rotation(self):
        self.assertEqual(deploy.serving_slot(upstream("a"), ctx()), "a")
        self.assertEqual(deploy.serving_slot(upstream("b"), ctx()), "b")

    def test_the_seeded_placeholder(self):
        self.assertEqual(deploy.serving_slot(SEEDED, ctx()), "a")

    def test_none_without_exactly_one_slot_in_rotation(self):
        both_up = upstream("a").replace(" down;", ";")
        both_down = upstream("a").replace(f"{PORT_A} ;", f"{PORT_A} down;")
        self.assertEqual(deploy.serving_slot(both_down, ctx()), None, both_down)
        for text in ("", both_up, "upstream x {\n    server 127.0.0.1:9999;\n}\n"):
            self.assertIsNone(deploy.serving_slot(text, ctx()), text)


class TestEnvFile(unittest.TestCase):
    def test_one_line_per_secret(self):
        self.assertEqual(deploy.env_file({"A": "1", "B_2": "x=y z"}), "A=1\nB_2=x=y z\n")

    def test_refuses_what_an_env_file_cant_hold(self):
        for secrets in ({"1A": "x"}, {"A-B": "x"}, {"A": "two\nlines"}):
            with self.assertRaises(SystemExit, msg=secrets):
                deploy.env_file(secrets)


class TestRunOutput(unittest.TestCase):
    def test_returns_stdout_and_leaves_stderr_to_the_log(self):
        # a failing command's stderr must reach the job log, not be captured
        # and lost (ssh's "Host key verification failed" was)
        with mock.patch.object(deploy.subprocess, "run", wraps=subprocess.run) as spy:
            self.assertEqual(deploy.run_output(["sh", "-c", "echo out; echo err >&2"]), "out\n")
        kwargs = spy.call_args.kwargs
        self.assertEqual(kwargs.get("stdout"), subprocess.PIPE)
        self.assertNotIn("stderr", kwargs)
        self.assertNotIn("capture_output", kwargs)

    def test_a_failure_raises(self):
        with self.assertRaises(subprocess.CalledProcessError):
            deploy.run_output(["sh", "-c", "exit 255"])


class TestKnownHosts(unittest.TestCase):
    def known_hosts(self, hosts, params):
        def run_output(cmd):
            name = cmd[cmd.index("--name") + 1]
            if name not in params:
                raise subprocess.CalledProcessError(254, cmd)
            return params[name]
        with mock.patch.object(deploy, "run_output", run_output):
            return deploy.known_hosts(hosts, "/keys/")

    def test_each_hosts_lines(self):
        params = {"/keys/h1": "h1 ssh-ed25519 AAA1\nh1 ssh-rsa BBB1\n", "/keys/h2": "h2 ssh-ed25519 AAA2"}
        self.assertEqual(self.known_hosts(["h1", "h2"], params),
                         "h1 ssh-ed25519 AAA1\nh1 ssh-rsa BBB1\nh2 ssh-ed25519 AAA2\n")

    def test_a_missing_parameter_stops_the_deploy(self):
        with self.assertRaisesRegex(SystemExit, "run it for that host"):
            self.known_hosts(["h1"], {})

    def test_keys_for_another_host_or_none_stop_the_deploy(self):
        for value in ("h2 ssh-ed25519 AAA\n", "\n"):
            with self.assertRaisesRegex(SystemExit, "doesn't hold known_hosts lines for h1"):
                self.known_hosts(["h1"], {"/keys/h1": value})


class TestDeployHost(unittest.TestCase):
    def test_first_deploy_goes_to_slot_b(self):
        host = FakeHost({UPSTREAM_PATH: SEEDED})
        err, _ = run_deploy(host)
        self.assertIsNone(err)
        self.assertEqual(deploy.serving_slot(host.files[UPSTREAM_PATH], ctx()), "b")
        self.assertIn('default "20261124-abc1234";', host.files[UPSTREAM_PATH], "the new cache version")
        self.assertEqual(host.files[ACTIVE_SLOT_PATH], "b\n")
        self.assertEqual(host.files[f"/etc/ooniapi/{SERVICE}/b.env"], "TOKEN=x\n")
        self.assertEqual(host.files[f"/etc/containers/systemd/{SERVICE}-b.container"],
                         "Image=docker.io/ooni/api-oonirun:20261124-abc1234\n")
        self.assertEqual(host.did("sudo systemctl restart"), [f"sudo systemctl restart {SERVICE}-b.service"])
        self.assertEqual(len(host.did("sudo systemctl reload nginx")), 1)

    def test_deploys_alternate_slots(self):
        host = FakeHost({UPSTREAM_PATH: SEEDED})
        for want in ("b", "a", "b"):
            self.assertIsNone(run_deploy(host)[0])
            self.assertEqual(deploy.serving_slot(host.files[UPSTREAM_PATH], ctx()), want)

    def test_the_upstream_file_wins_over_a_stale_active_slot(self):
        # killed after the reload, before active_slot was written: nginx serves b
        host = FakeHost({UPSTREAM_PATH: upstream("b"), ACTIVE_SLOT_PATH: "a\n"})
        self.assertIsNone(run_deploy(host)[0])
        self.assertEqual(host.did("sudo systemctl restart"), [f"sudo systemctl restart {SERVICE}-a.service"],
                         "restarts the idle slot, not the live one")

    def test_active_slot_is_only_a_fallback_without_an_upstream_file(self):
        host = FakeHost({ACTIVE_SLOT_PATH: "b\n"})
        self.assertIsNone(run_deploy(host)[0])
        self.assertEqual(host.did("sudo systemctl restart"), [f"sudo systemctl restart {SERVICE}-a.service"])

    def test_waits_for_the_last_flip_to_drain(self):
        host = FakeHost({UPSTREAM_PATH: upstream("a")}, since_flip=100)
        err, clock = run_deploy(host)
        self.assertIsNone(err)
        self.assertEqual(clock.slept[0], 200)

    def test_no_wait_after_the_drain_timeout(self):
        host = FakeHost({UPSTREAM_PATH: upstream("a")}, since_flip=300)
        err, clock = run_deploy(host)
        self.assertIsNone(err)
        self.assertNotIn(300, clock.slept)
        self.assertTrue(all(s == 2 for s in clock.slept), clock.slept)

    def test_needs_two_health_checks_in_a_row(self):
        host = FakeHost({UPSTREAM_PATH: upstream("a")}, healthy=[True, False, True, True])
        self.assertIsNone(run_deploy(host)[0])
        self.assertEqual(len(host.did("curl ")), 4)

    def test_an_unhealthy_slot_leaves_the_live_one_alone(self):
        before = upstream("a")
        host = FakeHost({UPSTREAM_PATH: before}, healthy=False)
        err, clock = run_deploy(host, health_check_timeout=20)
        self.assertRegex(err, "slot b not healthy after")
        self.assertGreater(clock.now, 20)
        self.assertEqual(host.files[UPSTREAM_PATH], before)
        self.assertFalse(host.did("sudo systemctl reload nginx"))
        self.assertFalse(host.did("sudo mv"))

    def test_an_upstream_nginx_rejects_is_rolled_back(self):
        before = upstream("a")
        host = FakeHost({UPSTREAM_PATH: before}, nginx_ok=lambda content: content == before)
        err, _ = run_deploy(host)
        self.assertRegex(err, "restored slot a's, which is still serving")
        self.assertEqual(host.files[UPSTREAM_PATH], before)
        self.assertFalse(host.did("sudo systemctl reload nginx"))
        self.assertNotIn(ACTIVE_SLOT_PATH, host.files)

    def test_says_so_when_nginx_was_broken_before_the_deploy(self):
        host = FakeHost({UPSTREAM_PATH: upstream("a")}, nginx_ok=lambda content: False)
        err, _ = run_deploy(host)
        self.assertRegex(err, "broken independently of this deploy")
        self.assertFalse(host.did("sudo systemctl reload nginx"))


if __name__ == "__main__":
    unittest.main()
