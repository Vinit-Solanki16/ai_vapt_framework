"""Pure-stdlib Python regression suite for preserved original Strix GAP-1, GAP-2 & Safety cores."""

from __future__ import annotations

import importlib.util
import sys
import types
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parent.parent


def _load_module_direct(mod_name: str, rel_path: str):
    """Load a strix submodule without triggering heavy optional third-party imports in strix/__init__.py."""
    parts = mod_name.split(".")
    for i in range(1, len(parts)):
        pkg_name = ".".join(parts[:i])
        if pkg_name not in sys.modules:
            pkg = types.ModuleType(pkg_name)
            pkg.__path__ = [str(ROOT / Path(*parts[:i]))]
            sys.modules[pkg_name] = pkg
    spec = importlib.util.spec_from_file_location(mod_name, ROOT / rel_path)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


class TestOriginalStrixCoreRegressions(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.exploit_assessor = _load_module_direct(
            "strix.core.triage.exploit_assessor",
            "strix/core/triage/exploit_assessor.py",
        )
        cls.scoring = _load_module_direct(
            "strix.core.triage.scoring",
            "strix/core/triage/scoring.py",
        )
        try:
            import pydantic  # noqa: F401

            cls.has_pydantic = True
            cls.de_schemas = _load_module_direct(
                "strix.core.decision_engine.schemas",
                "strix/core/decision_engine/schemas.py",
            )
            cls.de_trace = _load_module_direct(
                "strix.core.decision_engine.trace",
                "strix/core/decision_engine/trace.py",
            )
            cls.de_engine = _load_module_direct(
                "strix.core.decision_engine.engine",
                "strix/core/decision_engine/engine.py",
            )
        except ModuleNotFoundError:
            cls.has_pydantic = False

        cls.scope_mod = _load_module_direct(
            "strix.core.safety.scope_validator",
            "strix/core/safety/scope_validator.py",
        )

    def test_gap1_composite_score_matches_validated_formula(self) -> None:
        ExploitAssessment = self.exploit_assessor.ExploitAssessment
        UsabilityRank = self.exploit_assessor.UsabilityRank

        high_assess = ExploitAssessment(
            candidate_id="cand-1",
            usability_rank=UsabilityRank.HIGH,
            reasoning="Verified",
        )
        med_assess = ExploitAssessment(
            candidate_id="cand-2",
            usability_rank=UsabilityRank.MEDIUM,
            reasoning="Partial",
        )
        low_assess = ExploitAssessment(
            candidate_id="cand-3",
            usability_rank=UsabilityRank.LOW,
            reasoning="Low",
        )

        # Expected composite-score weighting: higher usability quality increases the score.
        s_high = self.scoring.calculate_composite_score({"cvss": 9.0, "exposure": 1.0}, high_assess)
        s_med = self.scoring.calculate_composite_score({"cvss": 9.0, "exposure": 1.0}, med_assess)
        s_low = self.scoring.calculate_composite_score({"cvss": 9.0, "exposure": 1.0}, low_assess)

        self.assertAlmostEqual(s_high, 0.9, places=4)
        self.assertAlmostEqual(s_med, 0.72, places=4)
        self.assertAlmostEqual(s_low, 0.585, places=4)
        self.assertGreater(s_high, s_med)
        self.assertGreater(s_med, s_low)

    def test_gap1_rank_action_candidates_sorts_descending(self) -> None:
        ExploitAssessment = self.exploit_assessor.ExploitAssessment
        UsabilityRank = self.exploit_assessor.UsabilityRank
        candidates = [
            {"id": "low-1", "cvss": 4.0},
            {"id": "crit-1", "cvss": 9.8},
            {"id": "med-1", "cvss": 6.5},
        ]
        assessments = {
            "low-1": ExploitAssessment(
                candidate_id="low-1", usability_rank=UsabilityRank.LOW, reasoning="low"
            ),
            "crit-1": ExploitAssessment(
                candidate_id="crit-1", usability_rank=UsabilityRank.HIGH, reasoning="high"
            ),
            "med-1": ExploitAssessment(
                candidate_id="med-1", usability_rank=UsabilityRank.MEDIUM, reasoning="med"
            ),
        }
        ranked = self.scoring.rank_action_candidates(candidates, assessments)
        self.assertEqual([c["id"] for c in ranked], ["crit-1", "med-1", "low-1"])
        self.assertEqual(ranked[0]["usability_rank"], "HIGH")

    def test_gap2_decision_engine_blocks_out_of_scope_and_pivots_after_k_failures(self) -> None:
        if not self.has_pydantic:
            self.skipTest(
                "pydantic is not installed in this container Python (requires Python 3.12 .venv)"
            )
        DecisionEngine = self.de_engine.DecisionEngine
        ActionCandidate = self.de_schemas.ActionCandidate
        CandidateState = self.de_schemas.CandidateState
        Outcome = self.de_schemas.Outcome
        PivotActionType = self.de_schemas.PivotActionType

        engine = DecisionEngine(
            pivot_threshold=2,
            authorized_targets=["http://127.0.0.1:3001"],
        )
        c_oos = ActionCandidate(
            id="c-oos", target="https://unauthorized.example.com/login", endpoint="/login"
        )
        c_ok1 = ActionCandidate(
            id="c-ok1", target="http://127.0.0.1:3001/rest/user/login", endpoint="/rest/user/login"
        )
        c_ok2 = ActionCandidate(
            id="c-ok2", target="http://127.0.0.1:3001/api/Products", endpoint="/api/Products"
        )
        engine.initialize([c_oos, c_ok1, c_ok2])

        # Out-of-scope candidate must be blocked immediately
        self.assertEqual(engine.candidates["c-oos"].state, CandidateState.BLOCKED)
        self.assertIsNotNone(engine.current_candidate)
        self.assertEqual(engine.current_candidate.id, "c-ok1")

        # 1st failure retries (threshold k=2)
        act1 = engine.record_outcome("c-ok1", Outcome.FAIL_TIMEOUT, "timeout 1")
        self.assertEqual(act1.action, PivotActionType.RETRY)
        self.assertNotEqual(act1.action, PivotActionType.REDIRECT)

        # 2nd failure triggers bounded REDIRECT pivot to c-ok2
        act2 = engine.record_outcome("c-ok1", Outcome.FAIL_BLOCKED, "blocked 2")
        self.assertEqual(act2.action, PivotActionType.REDIRECT)
        self.assertEqual(engine.current_candidate.id, "c-ok2")
        self.assertTrue(
            any(ev.type == "REDIRECT" and not ev.pivot_executed for ev in engine.pivot_events)
        )

        # Pivot verification must require a concrete non-empty tool_invocation_id
        with self.assertRaises(ValueError):
            engine.record_pivot_verified("c-ok1", "c-ok2", tool_invocation_id="")

        engine.record_alternative_dispatched("c-ok1", "c-ok2", tool_name="ffuf")
        engine.record_alternative_tool_started(
            "c-ok2", tool_invocation_id="tool-inv-001", tool_name="ffuf"
        )
        engine.record_alternative_tool_completed(
            "c-ok2", tool_invocation_id="tool-inv-001", outcome="completed", detail="HTTP 200"
        )
        verified_ev = engine.record_pivot_verified(
            "c-ok1", "c-ok2", tool_invocation_id="tool-inv-001"
        )
        self.assertIsNotNone(verified_ev)
        self.assertTrue(verified_ev.pivot_executed)
        self.assertEqual(verified_ev.event, "PIVOT_VERIFIED")

    def test_gap2_schema_enums_and_resume_contract_match_bridge(self) -> None:
        """Pure-stdlib contract check ensuring GAP-2 enum names, method signatures, and deployment parity stay aligned."""
        import ast

        de_schema_src = (ROOT / "strix/core/decision_engine/schemas.py").read_text(encoding="utf-8")
        for expected in (
            "FAIL_TIMEOUT",
            "FAIL_BLOCKED",
            "FAIL_ERROR",
            "REDIRECT",
            "RETRY",
            "ADVANCE",
            "COMPLETE",
        ):
            self.assertIn(expected, de_schema_src)
        self.assertNotIn('FAILED = "', de_schema_src)
        self.assertNotIn('PIVOT = "', de_schema_src)

        # Verify DecisionEngine method parameter names via stdlib AST even when pydantic is absent
        engine_tree = ast.parse(
            (ROOT / "strix/core/decision_engine/engine.py").read_text(encoding="utf-8")
        )
        methods: dict[str, list[str]] = {}
        for node in ast.walk(engine_tree):
            if isinstance(node, ast.ClassDef) and node.name == "DecisionEngine":
                for item in node.body:
                    if isinstance(item, ast.FunctionDef):
                        methods[item.name] = [arg.arg for arg in item.args.args]

        self.assertEqual(
            methods.get("record_alternative_dispatched"),
            ["self", "from_candidate_id", "to_candidate_id", "tool_name"],
        )
        self.assertEqual(
            methods.get("record_alternative_tool_started"),
            ["self", "candidate_id", "tool_invocation_id", "tool_name"],
        )
        self.assertEqual(
            methods.get("record_alternative_tool_completed"),
            ["self", "candidate_id", "tool_invocation_id", "outcome", "detail"],
        )

        api_schema_src = (ROOT / "strix/interface/schemas.py").read_text(encoding="utf-8")
        self.assertIn("class ResumeRunRequest", api_schema_src)
        for field_name in ("provider", "model", "api_key", "api_base", "max_turns"):
            self.assertIn(field_name, api_schema_src)

        dockerfile_gw = (ROOT / "Dockerfile.gateway").read_text(encoding="utf-8")
        self.assertIn("tui_sidecar_hook.py", dockerfile_gw)
        self.assertTrue(
            "docker.io" in dockerfile_gw or "docker-cli" in dockerfile_gw,
            "Dockerfile.gateway must install the Docker CLI so strix/interface/api.py _is_docker_available() works when docker.sock is mounted",
        )

        # Verify canonical Dockerfile twins stay byte-identical
        for a, b in (
            ("Dockerfile", "Dockerfile.console"),
            (".devcontainer/Dockerfile", ".devcontainer/Dockerfile.codespaces"),
            ("containers/Dockerfile", "containers/Dockerfile.sandbox"),
        ):
            self.assertEqual(
                (ROOT / a).read_text(encoding="utf-8"),
                (ROOT / b).read_text(encoding="utf-8"),
                f"{a} and {b} must remain synced",
            )

    def test_scope_validator_blocks_metadata_ip_and_unapproved_external_targets(self) -> None:
        res_meta = self.scope_mod.validate_web_target(
            "http://169.254.169.254/latest/meta-data/",
            engagement_id="default-local",
            operator_scope_confirmed=True,
        )
        self.assertFalse(res_meta.authorized)

        res_ext = self.scope_mod.validate_web_target(
            "https://example.com/",
            engagement_id="default-local",
            operator_scope_confirmed=True,
        )
        self.assertFalse(res_ext.authorized)

        res_local = self.scope_mod.validate_web_target(
            "http://127.0.0.1:3001/",
            engagement_id="default-local",
            operator_scope_confirmed=True,
        )
        self.assertTrue(res_local.authorized)

    def test_v28_scope_validator_enforces_validity_dates_archived_and_ports(self) -> None:
        # 1. Missing/malformed validity dates must fail closed
        self.scope_mod.register_engagement(
            {
                "id": "test-invalid-dates",
                "name": "Invalid Dates",
                "authorization_ref": "TEST-DATES-001",
                "authorized_hosts": ["127.0.0.1"],
                "excluded_hosts": [],
                "allowed_ports": [3001],
                "valid_from": "not-a-date",
                "valid_until": "",
                "owner_approval": True,
                "status": "approved",
            }
        )
        res_bad = self.scope_mod.validate_web_target(
            "http://127.0.0.1:3001/", engagement_id="test-invalid-dates"
        )
        self.assertFalse(res_bad.authorized)
        self.assertEqual(res_bad.authorization_status, "REJECTED_ENGAGEMENT_INVALID_DATES")

        # 2. Inverted validity window (valid_until <= valid_from) must fail closed
        self.scope_mod.register_engagement(
            {
                "id": "test-inverted-dates",
                "name": "Inverted Dates",
                "authorization_ref": "TEST-DATES-002",
                "authorized_hosts": ["127.0.0.1"],
                "excluded_hosts": [],
                "allowed_ports": [3001],
                "valid_from": "2099-06-01T00:00:00Z",
                "valid_until": "2020-01-01T00:00:00Z",
                "owner_approval": True,
                "status": "approved",
            }
        )
        res_inv = self.scope_mod.validate_web_target(
            "http://127.0.0.1:3001/", engagement_id="test-inverted-dates"
        )
        self.assertFalse(res_inv.authorized)
        self.assertEqual(res_inv.authorization_status, "REJECTED_ENGAGEMENT_INVALID_DATES")

        # 3. Archived engagement must be rejected
        self.scope_mod.register_engagement(
            {
                "id": "test-archived",
                "name": "Archived",
                "authorized_hosts": ["127.0.0.1"],
                "excluded_hosts": [],
                "allowed_ports": [3001],
                "owner_approval": True,
                "status": "archived",
            }
        )
        res_arch = self.scope_mod.validate_web_target(
            "http://127.0.0.1:3001/", engagement_id="test-archived"
        )
        self.assertFalse(res_arch.authorized)
        self.assertEqual(res_arch.authorization_status, "REJECTED_ENGAGEMENT_UNAPPROVED")

        # 4. Port outside allowed_ports must be rejected; permitted port allowed
        self.scope_mod.register_engagement(
            {
                "id": "test-port-policy",
                "name": "Port Policy",
                "authorization_ref": "TEST-PORT-REF-001",
                "authorized_hosts": ["127.0.0.1"],
                "excluded_hosts": [],
                "allowed_ports": [3001],
                "valid_from": "2020-01-01T00:00:00Z",
                "valid_until": "2099-01-01T00:00:00Z",
                "owner_approval": True,
                "status": "approved",
            }
        )
        res_port_blocked = self.scope_mod.validate_web_target(
            "http://127.0.0.1:8080/", engagement_id="test-port-policy"
        )
        self.assertFalse(res_port_blocked.authorized)
        self.assertEqual(res_port_blocked.authorization_status, "REJECTED_PORT_NOT_ALLOWED")

        res_port_ok = self.scope_mod.validate_web_target(
            "http://127.0.0.1:3001/", engagement_id="test-port-policy"
        )
        self.assertTrue(res_port_ok.authorized)

        for eid in (
            "test-invalid-dates",
            "test-inverted-dates",
            "test-archived",
            "test-port-policy",
        ):
            self.scope_mod.delete_engagement(eid)

    def test_v28_run_status_schema_includes_authoritative_agent_hierarchy_and_metrics(self) -> None:
        api_schema_src = (ROOT / "strix/interface/schemas.py").read_text(encoding="utf-8")
        for field_name in ("agents:", "agent_graph:", "agent_hierarchy:", "system_metrics:"):
            self.assertIn(field_name, api_schema_src)
        api_src = (ROOT / "strix/interface/api.py").read_text(encoding="utf-8")
        self.assertIn("def extract_authoritative_agent_hierarchy", api_src)
        self.assertIn("def collect_runtime_system_metrics", api_src)

    def test_v30_scope_validator_strict_parity_with_node(self) -> None:
        """AI-VAPT 3.0 (Defect 5): Python scope_validator enforces identical fail-closed validity rules as Node."""
        created_ids: list[str] = []
        try:
            # 1. Missing valid_from/valid_until must fail closed
            self.scope_mod.register_engagement(
                {
                    "id": "v30-missing-dates",
                    "name": "Missing Dates",
                    "authorization_ref": "REF-V30-1",
                    "authorized_hosts": ["127.0.0.1"],
                    "excluded_hosts": [],
                    "allowed_ports": [3001],
                    "owner_approval": True,
                    "status": "approved",
                }
            )
            created_ids.append("v30-missing-dates")
            res = self.scope_mod.validate_web_target(
                "http://127.0.0.1:3001/", engagement_id="v30-missing-dates"
            )
            self.assertFalse(res.authorized)
            self.assertEqual(res.authorization_status, "REJECTED_ENGAGEMENT_INVALID_DATES")

            # 2. Missing authorization_ref must fail closed
            self.scope_mod.register_engagement(
                {
                    "id": "v30-missing-ref",
                    "name": "Missing Ref",
                    "authorization_ref": "",
                    "authorized_hosts": ["127.0.0.1"],
                    "excluded_hosts": [],
                    "allowed_ports": [3001],
                    "valid_from": "2020-01-01T00:00:00Z",
                    "valid_until": "2099-01-01T00:00:00Z",
                    "owner_approval": True,
                    "status": "approved",
                }
            )
            created_ids.append("v30-missing-ref")
            res = self.scope_mod.validate_web_target(
                "http://127.0.0.1:3001/", engagement_id="v30-missing-ref"
            )
            self.assertFalse(res.authorized)
            self.assertEqual(res.authorization_status, "REJECTED_MISSING_AUTHORIZATION_REF")

            # 3. Non-'approved' status ('active') and owner_approval=False must fail closed
            self.scope_mod.register_engagement(
                {
                    "id": "v30-status-active",
                    "name": "Active Not Approved",
                    "authorization_ref": "REF-V30-3",
                    "authorized_hosts": ["127.0.0.1"],
                    "excluded_hosts": [],
                    "allowed_ports": [3001],
                    "valid_from": "2020-01-01T00:00:00Z",
                    "valid_until": "2099-01-01T00:00:00Z",
                    "owner_approval": True,
                    "status": "active",
                }
            )
            created_ids.append("v30-status-active")
            res = self.scope_mod.validate_web_target(
                "http://127.0.0.1:3001/", engagement_id="v30-status-active"
            )
            self.assertFalse(res.authorized)
            self.assertEqual(res.authorization_status, "REJECTED_ENGAGEMENT_UNAPPROVED")

            # 4. Explicit empty allowed_ports=[] must fail closed
            self.scope_mod.register_engagement(
                {
                    "id": "v30-empty-ports",
                    "name": "Empty Ports",
                    "authorization_ref": "REF-V30-4",
                    "authorized_hosts": ["127.0.0.1"],
                    "excluded_hosts": [],
                    "allowed_ports": [],
                    "valid_from": "2020-01-01T00:00:00Z",
                    "valid_until": "2099-01-01T00:00:00Z",
                    "owner_approval": True,
                    "status": "approved",
                }
            )
            created_ids.append("v30-empty-ports")
            res = self.scope_mod.validate_web_target(
                "http://127.0.0.1:3001/", engagement_id="v30-empty-ports"
            )
            self.assertFalse(res.authorized)
            self.assertEqual(res.authorization_status, "REJECTED_PORT_NOT_ALLOWED")

            # 5. Explicit unknown engagement_id MUST fail closed (no fallback to default-local)
            res = self.scope_mod.validate_web_target(
                "http://127.0.0.1:3001/", engagement_id="unknown-eng-xyz"
            )
            self.assertFalse(res.authorized)
            self.assertEqual(res.authorization_status, "REJECTED_UNKNOWN_ENGAGEMENT")

            # 6. Local target must still match engagement's authorized_hosts
            self.scope_mod.register_engagement(
                {
                    "id": "v30-ext-only",
                    "name": "External Only",
                    "authorization_ref": "REF-V30-6",
                    "authorized_hosts": ["staging.example.test"],
                    "excluded_hosts": ["prod.example.test"],
                    "allowed_ports": [80, 443, 3001],
                    "valid_from": "2020-01-01T00:00:00Z",
                    "valid_until": "2099-01-01T00:00:00Z",
                    "owner_approval": True,
                    "status": "approved",
                    "automation_policy": "prohibited",
                }
            )
            created_ids.append("v30-ext-only")
            res_local_mismatch = self.scope_mod.validate_web_target(
                "http://127.0.0.1:3001/", engagement_id="v30-ext-only"
            )
            self.assertFalse(res_local_mismatch.authorized)
            self.assertEqual(
                res_local_mismatch.authorization_status, "REJECTED_HOST_NOT_IN_ENGAGEMENT"
            )

            # 7. automation_policy="prohibited" fails closed for automated scans
            res_auto_blocked = self.scope_mod.validate_web_target(
                "https://staging.example.test/",
                engagement_id="v30-ext-only",
                is_automated_scan=True,
            )
            self.assertFalse(res_auto_blocked.authorized)
            self.assertEqual(
                res_auto_blocked.authorization_status, "REJECTED_AUTOMATION_PROHIBITED"
            )

            # 8. validate_additional_authorized_host rejects forbidden, excluded, and out-of-scope hosts
            eng_ext = self.scope_mod.get_engagement("v30-ext-only")
            ok_same, _ = self.scope_mod.validate_additional_authorized_host(
                "staging.example.test", eng_ext
            )
            self.assertTrue(ok_same)
            ok_excl, _ = self.scope_mod.validate_additional_authorized_host(
                "prod.example.test", eng_ext
            )
            self.assertFalse(ok_excl)
            ok_gov, _ = self.scope_mod.validate_additional_authorized_host(
                "portal.agency.gov", eng_ext
            )
            self.assertFalse(ok_gov)
            ok_meta, _ = self.scope_mod.validate_additional_authorized_host(
                "169.254.169.254", eng_ext
            )
            self.assertFalse(ok_meta)
            ok_oos, _ = self.scope_mod.validate_additional_authorized_host(
                "other.attacker.test", eng_ext
            )
            self.assertFalse(ok_oos)

            # 9. authorize_host_scope requires non-empty authorization_ref and rejects forbidden hosts
            with self.assertRaises(ValueError):
                self.scope_mod.authorize_host_scope(
                    "https://staging.example.test/", authorization_ref=""
                )
            with self.assertRaises(ValueError):
                self.scope_mod.authorize_host_scope(
                    "https://portal.agency.gov/", authorization_ref="REF-INVALID"
                )
        finally:
            for eid in created_ids:
                self.scope_mod.delete_engagement(eid)

    def test_v30_api_gateway_audit_defect_contracts_and_policy_reduction(self) -> None:
        """AI-VAPT 3.0 (Defects 2, 3, 4): AST & isolated behavioral checks on strix/interface/api.py."""
        import ast

        api_src = (ROOT / "strix/interface/api.py").read_text(encoding="utf-8")
        tree = ast.parse(api_src)

        funcs: dict[str, ast.AST] = {}
        for node in tree.body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                funcs[node.name] = node

        # Defect 2: create_run MUST NOT call authorize_host_scope (no post-rejection auto-authorization)
        create_run_node = funcs.get("create_run")
        self.assertIsNotNone(create_run_node)
        create_run_calls = {
            (n.func.id if isinstance(n.func, ast.Name) else n.func.attr)
            for n in ast.walk(create_run_node)
            if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))
        }
        self.assertNotIn(
            "authorize_host_scope",
            create_run_calls,
            "create_run must NEVER auto-authorize rejected targets via authorize_host_scope",
        )
        self.assertIn("validate_additional_authorized_host", create_run_calls)

        # Resume must re-validate target and additional hosts against current engagement
        resume_node = funcs.get("resume_run")
        self.assertIsNotNone(resume_node)
        resume_calls = {
            (n.func.id if isinstance(n.func, ast.Name) else n.func.attr)
            for n in ast.walk(resume_node)
            if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))
        }
        self.assertIn("validate_web_target", resume_calls)
        self.assertIn("validate_additional_authorized_host", resume_calls)

        # Defect 3: stop_run & delete_engagement_endpoint must verify process termination via _terminate_run_process
        self.assertIn("_terminate_run_process", funcs)
        stop_node = funcs.get("stop_run")
        self.assertIsNotNone(stop_node)
        stop_calls = {
            (n.func.id if isinstance(n.func, ast.Name) else n.func.attr)
            for n in ast.walk(stop_node)
            if isinstance(n, ast.Call) and isinstance(n.func, (ast.Name, ast.Attribute))
        }
        self.assertIn("_terminate_run_process", stop_calls)

        # Compile and functionally execute _detect_python_scope_reduction in isolation (pure stdlib)
        detect_fn_node = funcs.get("_detect_python_scope_reduction")
        self.assertIsNotNone(detect_fn_node)
        mod_ast = ast.Module(body=[detect_fn_node], type_ignores=[])
        ast.fix_missing_locations(mod_ast)
        ns: dict[str, object] = {"datetime": __import__("datetime").datetime}
        exec(compile(mod_ast, "<api_scope_reduction>", "exec"), ns)  # noqa: S102
        detect_reduction = ns["_detect_python_scope_reduction"]

        base_eng = {
            "status": "approved",
            "owner_approval": True,
            "authorized_hosts": ["app.test", "api.test"],
            "excluded_hosts": ["admin.test"],
            "allowed_ports": [80, 443, 8443],
            "valid_from": "2024-01-01T00:00:00Z",
            "valid_until": "2030-12-31T23:59:59Z",
            "automation_policy": "permitted_within_scope",
            "max_requests_per_second": 10,
            "engagement_mode": "controlled_local_lab",
            "permitted_domains": ["web_vapt", "api_security"],
            "test_restrictions": ["no_dos"],
            "require_human_disclosure_approval": False,
        }
        self.assertFalse(detect_reduction(base_eng, dict(base_eng)))
        for label, delta in (
            ("status paused", {"status": "paused"}),
            ("owner_approval revoked", {"owner_approval": False}),
            ("removed host", {"authorized_hosts": ["app.test"]}),
            ("added exclusion", {"excluded_hosts": ["admin.test", "auth.test"]}),
            ("removed port", {"allowed_ports": [80, 443]}),
            ("narrowed valid_from", {"valid_from": "2025-06-01T00:00:00Z"}),
            ("narrowed valid_until", {"valid_until": "2029-01-01T00:00:00Z"}),
            ("tightened automation_policy", {"automation_policy": "rate_limited_only"}),
            ("lowered RPS", {"max_requests_per_second": 2}),
            ("tightened engagement_mode", {"engagement_mode": "artifact_only"}),
            ("removed permitted_domain", {"permitted_domains": ["web_vapt"]}),
            ("added test_restriction", {"test_restrictions": ["no_dos", "no_bruteforce"]}),
            ("enabled disclosure approval", {"require_human_disclosure_approval": True}),
        ):
            updated = dict(base_eng)
            updated.update(delta)
            self.assertTrue(
                detect_reduction(base_eng, updated),
                f"_detect_python_scope_reduction must detect '{label}'",
            )

        # Compile and functionally test _terminate_run_process with stubborn vs exiting mock subprocess
        term_fn_node = funcs.get("_terminate_run_process")
        self.assertIsNotNone(term_fn_node)
        term_mod_ast = ast.Module(body=[term_fn_node], type_ignores=[])
        ast.fix_missing_locations(term_mod_ast)
        import subprocess as _subprocess

        class _StubbornProc:
            pid = 424242

            def poll(self):
                return None

            def terminate(self):
                pass

            def kill(self):
                pass

            def wait(self, timeout=None):
                raise _subprocess.TimeoutExpired(cmd="strix", timeout=timeout or 1)

        class _CleanProc:
            pid = 424243
            _exited = False

            def poll(self):
                return 0 if self._exited else None

            def terminate(self):
                self._exited = True

            def kill(self):
                self._exited = True

            def wait(self, timeout=None):
                self._exited = True
                return 0

        fake_procs = {"run-stubborn": _StubbornProc(), "run-clean": _CleanProc()}
        term_ns: dict[str, object] = {
            "_ACTIVE_PROCESSES": fake_procs,
            "_CURRENT_ACTIVE_RUN_ID": "run-clean",
            "subprocess": _subprocess,
        }
        exec(compile(term_mod_ast, "<api_term_proc>", "exec"), term_ns)  # noqa: S102
        terminate_fn = term_ns["_terminate_run_process"]

        ok_stubborn, msg_stubborn = terminate_fn("run-stubborn", timeout=0.05)
        self.assertFalse(ok_stubborn)
        self.assertIn("run-stubborn", fake_procs, "Stubborn live process must remain tracked")
        self.assertIn("424242", msg_stubborn)

        ok_clean, _ = terminate_fn("run-clean", timeout=0.05)
        self.assertTrue(ok_clean)
        self.assertNotIn("run-clean", fake_procs, "Terminated process must be popped from tracking")


if __name__ == "__main__":
    unittest.main()
