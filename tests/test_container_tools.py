"""Les arguments de container_logs, validés avant d'atteindre clixz-mcpd.

Il faut le paquet `mcp` ; lancer depuis la racine du dépôt :
    uv run --no-project --with 'mcp>=1.8,<2' --with PyYAML --with 'pyjwt[crypto]' \
        python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

# Mode chemin-secret : pas d'IdP à joindre pour importer le serveur.
os.environ.pop("OAUTH_ISSUER", None)

import server  # noqa: E402
from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402


class ContainerLogsArguments(unittest.TestCase):
    def setUp(self) -> None:
        self.relayed = mock.Mock(return_value={"lines": []})
        patcher = mock.patch.object(server, "_relayed", self.relayed)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _call(self, **arguments):
        return asyncio.run(server.mcp.call_tool("container_logs", {"container": "mosquitto", **arguments}))

    def _refused(self, **arguments) -> None:
        with self.assertRaises(ToolError):
            self._call(**arguments)
        self.relayed.assert_not_called()

    def test_defaults(self) -> None:
        self._call()
        self.relayed.assert_called_once_with("container-logs", name="mosquitto", tail=200)

    def test_since_is_sent_in_seconds(self) -> None:
        self._call(tail=10, since_minutes=10080)
        self.relayed.assert_called_once_with("container-logs", name="mosquitto", tail=10, since=604800)

    def test_bool_tail_is_refused(self) -> None:
        # Le bug d'origine : `true` devenait tail=1 sans erreur.
        self._refused(tail=True)
        self._refused(tail=False)

    def test_float_and_text_tail_are_refused(self) -> None:
        self._refused(tail=1.0)
        self._refused(tail="abc")

    def test_tail_bounds(self) -> None:
        self._refused(tail=0)
        self._refused(tail=1001)
        self._call(tail=1000)
        self.relayed.assert_called_once()

    def test_bool_since_is_refused(self) -> None:
        self._refused(since_minutes=True)

    def test_zero_since_is_refused_not_ignored(self) -> None:
        # 0 voulait dire « sans limite » ; c'est maintenant une erreur.
        self._refused(since_minutes=0)

    def test_since_bound(self) -> None:
        self._refused(since_minutes=10081)

    def test_schema_carries_the_bounds(self) -> None:
        tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
        props = tools["container_logs"].inputSchema["properties"]
        self.assertEqual((props["tail"]["minimum"], props["tail"]["maximum"]), (1, 1000))
        since = next(s for s in props["since_minutes"]["anyOf"] if s.get("type") == "integer")
        self.assertEqual((since["minimum"], since["maximum"]), (1, 10080))


if __name__ == "__main__":
    unittest.main()
