"""service_compose, et service_read sans le résumé du compose.

Il faut le paquet `mcp` ; lancer depuis la racine du dépôt :
    uv run --no-project --with 'mcp>=1.8,<2' --with PyYAML --with 'pyjwt[crypto]' \
        python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

# Mode chemin-secret : pas d'IdP à joindre pour importer le serveur.
os.environ.pop("OAUTH_ISSUER", None)

import server  # noqa: E402
from clixz_reader import ClixzReader  # noqa: E402

COMPOSE = """\
# Le serveur web.
services:
  web:
    image: nginx:stable
    command: ["nginx", "-g", "daemon off;"]
    ports:
      - "127.0.0.1:8080:80"
    environment:
      TZ: Europe/Paris
"""


class ServiceTools(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        root = Path(self._tmp.name)
        svc = root / "apps" / "web"
        svc.mkdir(parents=True)
        (svc / "compose.yaml").write_text(COMPOSE, encoding="utf-8")
        (svc / "service.yaml").write_text("name: Web\ndescription: Le site.\npublic: false\n",
                                          encoding="utf-8")
        (root / "etc").mkdir()
        (root / "etc" / "compose.yaml").write_text("hors service\n", encoding="utf-8")
        config = root / "config.yaml"
        config.write_text(f"root_dir: {root}\ncategories:\n  apps: {{ user: a, group: a }}\n",
                          encoding="utf-8")
        patcher = mock.patch.object(server, "_reader", lambda: ClixzReader(config_path=str(config)))
        patcher.start()
        self.addCleanup(patcher.stop)
        self.addCleanup(self._tmp.cleanup)

    def _tool(self, name: str, **arguments):
        """Le résultat structuré d'un outil, comme le reçoit le client."""
        result = asyncio.run(server.mcp.call_tool(name, arguments))
        # mcp 1.x rend (contenu, structuré) ou une liste de contenus.
        if isinstance(result, tuple):
            structured = result[1]
            return structured.get("result", structured)
        return json.loads(result[0].text)

    def test_service_compose_returns_the_file(self) -> None:
        out = self._tool("service_compose", service="web")
        self.assertEqual(
            {"service": "apps/web", "present": True, "bytes": len(COMPOSE.encode()), "text": COMPOSE},
            out,
        )

    def test_service_compose_refuses_traversal(self) -> None:
        for name in ("apps/../etc", "apps/../../etc", "../etc", "etc"):
            with self.subTest(name=name):
                out = self._tool("service_compose", service=name)
                self.assertEqual({"error"}, set(out))
                self.assertIn("introuvable", out["error"])

    def test_service_read_has_no_compose_key(self) -> None:
        out = self._tool("service_read", service="web")
        self.assertEqual(("web", "Web"), (out["key"], out["name"]))
        self.assertNotIn("compose", out)

    def test_service_list_keeps_image_and_ports(self) -> None:
        [item] = self._tool("service_list")
        self.assertEqual(("nginx:stable", ["127.0.0.1:8080:80"]), (item["image"], item["ports"]))

    def test_service_compose_is_read_only(self) -> None:
        tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
        self.assertIs(True, tools["service_compose"].annotations.readOnlyHint)


if __name__ == "__main__":
    unittest.main()
