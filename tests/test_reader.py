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


def _tree(root: Path) -> ClixzReader:
    """Un root_dir temporaire : apps/{web,hidden}, ia/mcp, et secret/x hors config."""
    for rel in ("apps/web", "apps/hidden", "ia/mcp", "secret/x"):
        (root / rel).mkdir(parents=True)
    config = root / "config.yaml"
    config.write_text(
        f"root_dir: {root}\n"
        "categories:\n"
        "  apps: { user: svc_apps, group: svc_apps }\n"
        "  ia: { user: svc_ia, group: svc_ia }\n"
        f"exclude:\n  - {root}/apps/hidden\n",
        encoding="utf-8",
    )
    return ClixzReader(config_path=str(config))


class ResolveTests(unittest.TestCase):
    """Un nom ne désigne qu'un service réel : jamais un chemin construit à partir de lui."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.reader = _tree(Path(self._tmp.name))

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_full_and_short_names_resolve(self) -> None:
        self.assertEqual(("apps", "web"), self.reader.resolve("apps/web")[:2])
        self.assertEqual(("ia", "mcp"), self.reader.resolve("mcp")[:2])

    def test_traversal_is_not_found(self) -> None:
        for name in ("apps/../ia/mcp", "../apps/web", "apps/web/..", "apps/./web", "apps/web/sub",
                     "apps/", "/apps/web", "apps//web"):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, "introuvable"):
                self.reader.resolve(name)

    def test_unknown_category_is_not_found(self) -> None:
        with self.assertRaisesRegex(ValueError, "introuvable"):
            self.reader.resolve("secret/x")

    def test_excluded_service_is_not_found(self) -> None:
        with self.assertRaisesRegex(ValueError, "introuvable"):
            self.reader.resolve("apps/hidden")

    def test_symlinked_service_dir_is_not_a_service(self) -> None:
        (Path(self._tmp.name) / "apps" / "link").symlink_to(Path(self._tmp.name) / "secret" / "x")
        with self.assertRaisesRegex(ValueError, "introuvable"):
            self.reader.resolve("apps/link")

    def test_listing_an_unknown_category_is_empty(self) -> None:
        # service_list(category=...) : la catégorie vient du MCP, elle n'ouvre aucun dossier.
        for category in ("..", "secret", "apps/..", "/etc"):
            with self.subTest(category=category):
                self.assertEqual([], self.reader.list_service_paths(category))


class ComposeTextTests(unittest.TestCase):
    """Le compose tel qu'il est écrit, pour service_compose."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.svc = Path(self._tmp.name)
        self.reader = ClixzReader.__new__(ClixzReader)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_text_is_returned_as_written(self) -> None:
        # Commentaires, command, environment avec sa valeur : rien n'est masqué.
        text = ('# en tête\nservices:\n  app:\n    command: ["--x"]\n'
                '    environment:\n      TZ: Europe/Paris  # défaut\n')
        (self.svc / "compose.yaml").write_text(text, encoding="utf-8")
        self.assertEqual({"present": True, "bytes": len(text.encode()), "text": text},
                         self.reader.compose_text(self.svc))

    def test_missing_compose(self) -> None:
        self.assertEqual({"present": False}, self.reader.compose_text(self.svc))

    def test_symlink_is_refused(self) -> None:
        (self.svc / ".env").write_text("SECRET=1\n", encoding="utf-8")
        (self.svc / "compose.yaml").symlink_to(self.svc / ".env")
        out = self.reader.compose_text(self.svc)
        self.assertEqual({"error"}, set(out))
        self.assertNotIn("SECRET", out["error"])

    def test_directory_is_refused(self) -> None:
        (self.svc / "compose.yaml").mkdir()
        self.assertEqual({"error"}, set(self.reader.compose_text(self.svc)))

    def test_too_big_is_refused_without_content(self) -> None:
        (self.svc / "compose.yaml").write_text("# x\n" + "a" * 262144, encoding="utf-8")
        out = self.reader.compose_text(self.svc)
        self.assertEqual({"error"}, set(out))
        self.assertNotIn("aaaa", out["error"])

    def test_largest_allowed_size_passes(self) -> None:
        (self.svc / "compose.yaml").write_text("#" * 262143 + "\n", encoding="utf-8")
        self.assertEqual(262144, self.reader.compose_text(self.svc)["bytes"])

    def test_control_characters_are_removed(self) -> None:
        (self.svc / "compose.yaml").write_bytes(b"services:\r\n  a:\x1b[31m\x00\n\timage: x\n")
        self.assertEqual("services:\n  a:[31m\n\timage: x\n", self.reader.compose_text(self.svc)["text"])

    def test_non_utf8_is_refused(self) -> None:
        (self.svc / "compose.yaml").write_bytes(b"services: \xff\n")
        self.assertEqual({"error"}, set(self.reader.compose_text(self.svc)))


if __name__ == "__main__":
    unittest.main()
