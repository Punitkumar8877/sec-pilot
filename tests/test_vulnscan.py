"""Vulnerability scanner tests: runs the fake lab on localhost (no internet needed)."""

import asyncio
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "examples"))

from secpilot import export as EX  # noqa: E402
from secpilot.scope import ScopeError  # noqa: E402
from secpilot.tools import vulnscan as V  # noqa: E402

LAB_PORTS = [2222, 2121, 8080, 33306, 6379, 9200, 2375]


def _start_lab():
    import importlib.util
    spec = importlib.util.spec_from_file_location("vuln_lab", os.path.join(ROOT, "examples", "vuln-lab.py"))
    lab = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(lab)
    loop = asyncio.new_event_loop()
    threading.Thread(target=lambda: loop.run_until_complete(lab.main()), daemon=True).start()
    for _ in range(50):
        if all(V._open("127.0.0.1", p, 0.2) for p in LAB_PORTS):
            return
        time.sleep(0.1)


class Versions(unittest.TestCase):
    def test_compare(self):
        self.assertTrue(V.between("7.2p2", None, "7.4"))
        self.assertFalse(V.between("9.8p1", "8.5", "9.8"))
        self.assertTrue(V.between("9.3p1", "8.5", "9.8"))
        self.assertTrue(V.between("1.0.1e", "1.0.1", "1.0.1g"))
        self.assertFalse(V.between("1.0.1g", "1.0.1", "1.0.1g"))
        self.assertTrue(V.between("2.4.49", "2.4.49", "2.4.50"))

    def test_fingerprint(self):
        fp = V.fingerprint("Server: Apache/2.4.49 (Unix) OpenSSL/1.0.1e\nX-Powered-By: PHP/7.4.3")
        self.assertIn(("apache", "2.4.49"), fp)
        self.assertIn(("openssl", "1.0.1e"), fp)
        self.assertIn(("php", "7.4.3"), fp)
        self.assertEqual(V.fingerprint("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3"), [("openssh", "8.9p1")])

    def test_regresshion(self):
        ids = {v["id"] for v in V.known_vulns("openssh", "9.3p1")}
        self.assertIn("CVE-2024-6387", ids)
        self.assertNotIn("CVE-2024-6387", {v["id"] for v in V.known_vulns("openssh", "9.8p1")})


class Scope(unittest.TestCase):
    def test_blocks(self):
        with self.assertRaises(ScopeError):
            V.scan_vulnerabilities("8.8.8.8", nvd=False)
        with self.assertRaises(ValueError):
            V.expand_targets("10.0.0.0/16")


class LabScan(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _start_lab()
        cls.r = V.scan_vulnerabilities("127.0.0.1", LAB_PORTS, nvd=False)

    def test_services(self):
        svc = {s["port"]: s for s in self.r["services"]}
        self.assertEqual(set(svc), set(LAB_PORTS))
        self.assertEqual(svc[2222]["service"], "ssh")
        self.assertEqual(svc[2121]["service"], "ftp")
        self.assertEqual(svc[33306]["service"], "mysql")
        self.assertIn("apache 2.4.49", svc[8080]["product"])

    def test_findings(self):
        rules = {f["rule"] for f in self.r["findings"]}
        for r in ("CVE-2011-2523", "CVE-2021-41773", "CVE-2014-0160", "CVE-2016-10009", "redis-noauth", "unauth-api", "ftp-anon"):
            self.assertIn(r, rules)

    def test_exports(self):
        d = tempfile.mkdtemp()
        for ext in ("json", "csv", "html", "pdf"):
            p = EX.export(self.r, os.path.join(d, f"r.{ext}"))
            self.assertGreater(os.path.getsize(p), 200)


class NVD(unittest.TestCase):
    def test_parse(self):
        data = {"vulnerabilities": [{"cve": {"id": "CVE-2099-0001", "cisaExploitAdd": "2099-01-01",
                                             "descriptions": [{"lang": "en", "value": "Test bug"}],
                                             "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 9.1}}]}}}]}
        with tempfile.TemporaryDirectory() as d, mock.patch.object(V, "CACHE_DIR", d), \
                mock.patch.object(V, "get_json", return_value=data) as gj, mock.patch.object(V.time, "sleep"):
            out = V.nvd_vulns("openssh", "7.2p2")
            url = gj.call_args[0][0]
        self.assertIn("virtualMatchString=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A7.2%3Ap2", url)
        self.assertEqual(out[0]["severity"], "critical")
        self.assertTrue(out[0]["kev"])


if __name__ == "__main__":
    unittest.main()
