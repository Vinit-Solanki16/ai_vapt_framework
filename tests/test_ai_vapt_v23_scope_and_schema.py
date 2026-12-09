"""
AI-VAPT 2.3 Python unit tests for scope_validator parity (port 3001, exclusions,
revocation enforcement) and RunStatus llm_usage schema preservation.
Runs cleanly under stdlib unittest on Python 3.11+ without requiring optional deps.
"""

from __future__ import annotations

import ast
import importlib.util
import sys
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def _load_scope_validator_module():
    path = ROOT / "strix" / "core" / "safety" / "scope_validator.py"
    spec = importlib.util.spec_from_file_location("strix_scope_validator_v23", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestAiVaptV23ScopeAndSchema(unittest.TestCase):
    def setUp(self) -> None:
        self.sv = _load_scope_validator_module()
        self._tmpdir = tempfile.TemporaryDirectory()
        self._orig_eng_file = self.sv.ENGAGEMENT_FILE
        self._orig_builtins = {k: dict(v) for k, v in self.sv._BUILTIN_ENGAGEMENTS.items()}
        self.sv.ENGAGEMENT_FILE = Path(self._tmpdir.name) / "engagements.json"

    def tearDown(self) -> None:
        self.sv.ENGAGEMENT_FILE = self._orig_eng_file
        self.sv._BUILTIN_ENGAGEMENTS.clear()
        self.sv._BUILTIN_ENGAGEMENTS.update(self._orig_builtins)
        self._tmpdir.cleanup()

    def test_default_local_includes_port_3001(self) -> None:
        ports = self.sv._BUILTIN_ENGAGEMENTS["default-local"]["allowed_ports"]
        self.assertIn(3001, ports)
        res = self.sv.validate_web_target(
            "http://127.0.0.1:3001/",
            engagement_id="default-local",
            operator_scope_confirmed=True,
        )
        self.assertTrue(res.authorized, f"Expected port 3001 allowed, got: {res.detail}")

    def test_exclusion_blocks_local_and_external_hosts(self) -> None:
        self.sv.register_engagement(
            {
                "id": "eng-excl",
                "name": "Excluded Test",
                "authorization_ref": "V23-EXCL-REF-001",
                "authorized_hosts": ["*.staging.example.test", "127.0.0.1"],
                "excluded_hosts": ["admin.staging.example.test", "127.0.0.1"],
                "allowed_ports": [80, 443, 3001],
                "valid_from": "2020-01-01T00:00:00Z",
                "valid_until": "2099-01-01T00:00:00Z",
                "status": "approved",
                "owner_approval": True,
            }
        )
        blocked_ext = self.sv.validate_web_target(
            "https://admin.staging.example.test/",
            engagement_id="eng-excl",
            operator_scope_confirmed=True,
        )
        self.assertFalse(blocked_ext.authorized)
        self.assertEqual(blocked_ext.authorization_status, "REJECTED_EXCLUDED_HOST")

        blocked_local = self.sv.validate_web_target(
            "http://127.0.0.1:3001/",
            engagement_id="eng-excl",
            operator_scope_confirmed=True,
        )
        self.assertFalse(blocked_local.authorized)
        self.assertEqual(blocked_local.authorization_status, "REJECTED_EXCLUDED_HOST")

    def test_revoked_engagement_is_rejected_fail_closed(self) -> None:
        self.sv.register_engagement(
            {
                "id": "eng-revoked",
                "name": "Revoked Engagement",
                "authorized_hosts": ["api.staging.example.test"],
                "allowed_ports": [443],
                "status": "revoked",
                "owner_approval": False,
            }
        )
        res = self.sv.validate_web_target(
            "https://api.staging.example.test/",
            engagement_id="eng-revoked",
            operator_scope_confirmed=True,
        )
        self.assertFalse(res.authorized)
        self.assertEqual(res.authorization_status, "REJECTED_ENGAGEMENT_UNAPPROVED")

    def test_run_status_schema_declares_llm_usage(self) -> None:
        schemas_src = (ROOT / "strix" / "interface" / "schemas.py").read_text(encoding="utf-8")
        tree = ast.parse(schemas_src)
        run_status_fields: set[str] = set()
        for node in tree.body:
            if isinstance(node, ast.ClassDef) and node.name == "RunStatus":
                for stmt in node.body:
                    if isinstance(stmt, ast.AnnAssign) and isinstance(stmt.target, ast.Name):
                        run_status_fields.add(stmt.target.id)
        self.assertIn("llm_usage", run_status_fields)


if __name__ == "__main__":
    unittest.main()
