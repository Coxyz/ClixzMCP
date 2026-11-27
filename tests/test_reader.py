"""Le résumé de compose que lit service_read.

Lancer depuis la racine du dépôt :
    /opt/repos/clixz/.venv/bin/python -m unittest discover -s tests
"""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

from clixz_reader import ClixzReader  # noqa: E402

_COMPOSE = """\
services:
  periphery:
    image: komodo-periphery:2
    command: ["--token", "s3cr3t-value"]
    user: "0:0"
    privileged: true
    network_mode: host
    pid: host
    ipc: host
    userns_mode: host
    cap_drop: [ALL]
    cap_add: [CHOWN, DAC_OVERRIDE, FOWNER]
    group_add: ["1005"]
    devices:
      - /dev/serial/by-id/usb-zigbee:/dev/ttyUSB0
    sysctls:
      net.ipv4.ip_forward: 1
    environment:
      PERIPHERY_PASSKEY: do-not-show-me
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /srv/docker:/services
      - /:/host:ro
      - ./data:/data
      - type: bind
        source: /proc
        target: /host/proc
    pids_limit: 200
    mem_limit: 384m
    memswap_limit: 512m
    logging:
      driver: json-file
      options: { max-size: 10m, max-file: "3" }
"""


class ComposeSummaryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.svc = Path(self._tmp.name)
        (self.svc / "compose.yaml").write_text(_COMPOSE, encoding="utf-8")
        reader = ClixzReader.__new__(ClixzReader)
        self.summary = reader.compose(self.svc)["services"]["periphery"]

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_privileges_are_shown(self) -> None:
        # #49 : sans cap_add, on a conclu à tort que periphery avait besoin du GID 1005.
        s = self.summary
        self.assertEqual(["CHOWN", "DAC_OVERRIDE", "FOWNER"], s["cap_add"])
        self.assertEqual(["1005"], s["group_add"])
        self.assertIs(True, s["privileged"])
        self.assertEqual("host", s["network_mode"])
        self.assertEqual(("host", "host", "host"), (s["pid"], s["ipc"], s["userns_mode"]))
        self.assertEqual(["/dev/serial/by-id/usb-zigbee:/dev/ttyUSB0"], s["devices"])
        self.assertEqual(["net.ipv4.ip_forward"], s["sysctls"])
        self.assertEqual((200, "512m"), (s["pids_limit"], s["memswap_limit"]))
        self.assertEqual({"driver": "json-file", "options": {"max-size": "10m", "max-file": "3"}},
                         s["logging"])

    def test_sensitive_mounts_are_flagged(self) -> None:
        self.assertEqual(
            ["/var/run/docker.sock", "/", "/proc"],
            [m["source"] for m in self.summary["sensitive_mounts"]],
        )

    def test_long_form_volumes_are_readable(self) -> None:
        self.assertIn("/proc:/host/proc", self.summary["volumes"])

    def test_no_value_that_may_be_a_secret(self) -> None:
        text = repr(self.summary)
        self.assertNotIn("s3cr3t-value", text)       # command
        self.assertNotIn("do-not-show-me", text)     # environment
        self.assertEqual(["PERIPHERY_PASSKEY"], self.summary["environment_keys"])


if __name__ == "__main__":
    unittest.main()
