"""Les outils unit_* : arguments validés avant la passerelle, requêtes exactes, plan unit-fix.

Il faut le paquet `mcp` ; lancer depuis la racine du dépôt :
    uv run --no-project --with 'mcp>=1.8,<2' --with PyYAML --with 'pyjwt[crypto]' \
        python -m unittest discover -s tests
"""

from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "app"))

# Mode chemin-secret : pas d'IdP à joindre pour importer le serveur.
os.environ.pop("OAUTH_ISSUER", None)

import clixz_runner  # noqa: E402
import server  # noqa: E402
from mcp.server.fastmcp.exceptions import ToolError  # noqa: E402


def _tool(tool_name: str, /, **arguments):
    return asyncio.run(server.mcp.call_tool(tool_name, arguments))


class UnitReads(unittest.TestCase):
    def setUp(self) -> None:
        self.cli = mock.Mock(return_value={"units": []})
        self.relayed = mock.Mock(return_value={"lines": []})
        for name, fake in (("_cli", self.cli), ("_relayed", self.relayed)):
            patcher = mock.patch.object(server, name, fake)
            patcher.start()
            self.addCleanup(patcher.stop)

    def test_list_read_status_check_calls(self) -> None:
        _tool("unit_list")
        self.cli.assert_called_with("unit-ls")
        _tool("unit_read", name="backup-nas")
        self.cli.assert_called_with("unit-show", name="backup-nas")
        _tool("unit_status", name="backup-nas")
        self.cli.assert_called_with("unit-status", name="backup-nas")
        _tool("unit_check")
        self.cli.assert_called_with("unit-check")
        _tool("unit_check", name="backup-nas", verbose=True)
        self.cli.assert_called_with("unit-check", name="backup-nas", verbose=True)
        self.relayed.assert_not_called()

    def test_bad_name_refused_before_gateway(self) -> None:
        # unit_fix passe par _call (plan), pas par _cli ni _relayed : il faut le surveiller aussi.
        call = mock.Mock(return_value={"ok": True, "plan": {}})
        with mock.patch.object(server, "_call", call):
            for bad in ("../x", "A", "x\n", "-x", "a b", "", "x" * 65, "a/b", "a;b"):
                for tool in ("unit_read", "unit_status", "unit_logs", "unit_check", "unit_fix"):
                    with self.subTest(tool=tool, name=bad), self.assertRaises(ToolError):
                        _tool(tool, name=bad)
        self.cli.assert_not_called()
        self.relayed.assert_not_called()
        call.assert_not_called()

    def test_name_is_required_for_read_status_logs(self) -> None:
        for tool in ("unit_read", "unit_status", "unit_logs"):
            with self.subTest(tool=tool), self.assertRaises(ToolError):
                _tool(tool)

    def test_verbose_must_be_a_bool(self) -> None:
        with self.assertRaises(ToolError):
            _tool("unit_check", verbose="oui peut-être")
        self.cli.assert_not_called()

    def test_longest_name_is_accepted(self) -> None:
        _tool("unit_read", name="a" + "b" * 63)
        self.cli.assert_called_once()


class UnitLogsArguments(unittest.TestCase):
    def setUp(self) -> None:
        self.relayed = mock.Mock(return_value={"lines": []})
        patcher = mock.patch.object(server, "_relayed", self.relayed)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _refused(self, **arguments) -> None:
        with self.assertRaises(ToolError):
            _tool("unit_logs", name="backup-nas", **arguments)
        self.relayed.assert_not_called()

    def test_defaults(self) -> None:
        _tool("unit_logs", name="backup-nas")
        self.relayed.assert_called_once_with("unit-logs", name="backup-nas", tail=200)

    def test_logs_bounds_and_since_seconds(self) -> None:
        _tool("unit_logs", name="backup-nas", tail=10, since_minutes=10)
        self.relayed.assert_called_once_with("unit-logs", name="backup-nas", tail=10, since=600)

    def test_bool_and_bad_tail_refused(self) -> None:
        self._refused(tail=True)
        self._refused(tail=1.0)
        self._refused(tail=0)
        self._refused(tail=1001)

    def test_bad_since_refused(self) -> None:
        self._refused(since_minutes=True)
        self._refused(since_minutes=0)
        self._refused(since_minutes=10081)

    def test_max_bounds_accepted(self) -> None:
        _tool("unit_logs", name="backup-nas", tail=1000, since_minutes=10080)
        self.relayed.assert_called_once_with("unit-logs", name="backup-nas", tail=1000, since=604800)


class UnitFix(unittest.TestCase):
    PLAN = {"id": "abc123", "action": "unit-fix", "target": "backup-nas", "status": "pending",
            "origin": "mcp", "created_at": "2026-12-02T10:00:00Z", "expires_at": "2026-12-02T11:00:00Z",
            "commands": [["chown", "svc_backup:svc_backup", "/opt/units/backup-nas/run.sh"]],
            "diff": "", "lint": [], "warnings": [], "blocked": [], "request": {"secret": "x"}}

    def test_unit_fix_returns_plan_with_note(self) -> None:
        call = mock.Mock(return_value={"ok": True, "plan": self.PLAN})
        with mock.patch.object(server, "_call", call):
            result = asyncio.run(server.mcp.call_tool("unit_fix", {"name": "backup-nas"}))
        call.assert_called_once_with("plan", action="unit-fix", unit="backup-nas")
        data = _structured(result)
        self.assertEqual(data["id"], "abc123")
        self.assertEqual(data["commands"], self.PLAN["commands"])
        self.assertIn("plan_apply", data["note"])
        self.assertIn("abc123", data["note"])
        self.assertNotIn("request", data)

    def test_blocked_unit_fix_has_its_own_note(self) -> None:
        # La note des services (corrige le compose, ignore.yaml) ne veut rien dire pour une unité.
        blocked = dict(self.PLAN, id=None, commands=[], blocked=["nothing to fix"])
        with mock.patch.object(server, "_call", return_value={"ok": True, "plan": blocked}):
            data = _structured(asyncio.run(server.mcp.call_tool("unit_fix", {"name": "backup-nas"})))
        self.assertEqual(data["blocked"], ["nothing to fix"])
        self.assertIn("Plan REFUSÉ, rien n'est enregistré", data["note"])
        self.assertIn("nothing to fix", data["note"])
        self.assertIn("Seuls les droits se corrigent par plan", data["note"])
        self.assertIn("à la main, par l'opérateur", data["note"])
        self.assertNotIn("compose", data["note"])
        self.assertNotIn("plan_apply", data["note"])

    def test_unit_fix_without_name_is_host_wide(self) -> None:
        call = mock.Mock(return_value={"ok": True, "plan": self.PLAN})
        with mock.patch.object(server, "_call", call):
            _tool("unit_fix")
        call.assert_called_once_with("plan", action="unit-fix")

    def test_unit_fix_gateway_error(self) -> None:
        with mock.patch.object(server, "_call", return_value={"ok": False, "error": "refusé"}):
            data = _structured(asyncio.run(server.mcp.call_tool("unit_fix", {})))
        self.assertEqual(data, {"error": "refusé"})

    def test_unit_fix_is_a_plan_tool_not_read_only(self) -> None:
        tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
        self.assertFalse(tools["unit_fix"].annotations.readOnlyHint)
        self.assertFalse(tools["unit_fix"].annotations.destructiveHint)
        for name in ("unit_list", "unit_read", "unit_status", "unit_logs", "unit_check"):
            self.assertTrue(tools[name].annotations.readOnlyHint, name)

    def test_plan_apply_note_for_unit_fix(self) -> None:
        applied = {"ok": True, "action": "unit-fix", "target": "backup-nas"}
        with mock.patch.object(server, "_call", return_value=dict(applied)):
            data = _structured(asyncio.run(server.mcp.call_tool("plan_apply", {"plan_id": "abc123"})))
        self.assertIn("immédiat", data["next"])
        self.assertIn("Komodo", data["next"])
        self.assertIn("sudo systemctl", data["next"])


class UnitGateway(unittest.TestCase):
    def test_unit_commands_are_allowed_by_the_client_whitelist(self) -> None:
        for cmd in ("unit-ls", "unit-show", "unit-status", "unit-check", "unit-logs"):
            self.assertIn(cmd, clixz_runner.ALLOWED)


class Instructions(unittest.TestCase):
    def test_instructions_mention_units(self) -> None:
        self.assertIn("unit_fix", server.INSTRUCTIONS)
        self.assertIn("à la main", server.INSTRUCTIONS)
        self.assertIn("DONNÉE", server.INSTRUCTIONS.split("unit_*", 1)[1])


class RulesWithUnits(unittest.TestCase):
    """clixz ≥ 2.7 : `ignore` peut viser une unité (service null) et `unit_rules` s'ajoute."""

    RULES = {
        "rules": [{"id": "privileged", "level": "error", "default": "error"}],
        "ignore": [
            {"service": "apps/grafana", "unit": None, "rules": ["latest"], "reason": "voulu"},
            {"service": None, "unit": "backup-nas", "rules": ["unit-mode"], "reason": "partagé"},
        ],
        "unit_rules": [{"id": "unit-mode", "level": "warn", "default": "warn"}],
        "ignore_text": "",
    }

    def test_boxyz_rules_passes_unit_entries_through(self) -> None:
        with mock.patch.object(server, "_cli", return_value=self.RULES) as cli:
            data = _structured(asyncio.run(server.mcp.call_tool("boxyz_rules", {})))
        cli.assert_called_once_with("rules")
        self.assertEqual(data["unit_rules"], self.RULES["unit_rules"])
        self.assertEqual(data["ignore"][1]["unit"], "backup-nas")
        self.assertIsNone(data["ignore"][1]["service"])

    def test_rules_resource_does_not_crash(self) -> None:
        with mock.patch.object(server, "_cli", return_value=self.RULES):
            text = server.res_rules()
        self.assertEqual(json.loads(text)["ignore"][1]["unit"], "backup-nas")

    def test_overview_does_not_crash_or_mislabel(self) -> None:
        # Le résumé ne rend pas `ignore` ; une entrée d'unité ne doit ni le faire échouer
        # ni apparaître comme un service « None ».
        def cli(cmd, **params):
            return self.RULES if cmd == "rules" else {"summary": {}, "services": []}

        plan = {"id": "abc123", "action": "unit-fix", "target": "unit backup-nas",
                "status": "pending", "expires_at": "2026-12-02T11:00:00Z"}

        def relayed(cmd, **params):
            return {"plans": [plan]} if cmd == "plans" else {"error": "absent"}

        with (
            mock.patch.object(server, "_cli", side_effect=cli),
            mock.patch.object(server, "_relayed", side_effect=relayed),
            mock.patch.object(server, "_list_services", return_value=[]),
        ):
            text = server._overview()
        # Un plan d'unité en attente se lit comme tel, sa cible nommée par clixz.
        self.assertIn("- `abc123` unit-fix unit backup-nas (expire 2026-12-02T11:00:00Z)", text)
        self.assertIn("## Services (0)", text)
        self.assertIn("Écarts acceptés : 0.", text)
        self.assertNotIn("None", text)

    def test_docstring_names_unit_entries(self) -> None:
        tools = {t.name: t for t in asyncio.run(server.mcp.list_tools())}
        desc = tools["boxyz_rules"].description
        self.assertIn("unit_rules", desc)
        self.assertIn("unit:", desc)


def _structured(result):
    """Le dict renvoyé par un outil, quelle que soit la forme (contenu, structuré) du SDK."""
    if isinstance(result, tuple):
        content, structured = result
        if isinstance(structured, dict):
            return structured.get("result", structured) if set(structured) == {"result"} else structured
        result = content
    return json.loads(result[0].text)


if __name__ == "__main__":
    unittest.main()
