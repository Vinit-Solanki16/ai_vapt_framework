"""``finish_scan`` — root-agent termination + executive report persistence."""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from strix.core.agents import coordinator_from_context


logger = logging.getLogger(__name__)


def _do_finish(
    *,
    parent_id: str | None,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
    agent_graph: dict[str, Any],
) -> dict[str, Any]:
    if parent_id is not None:
        return {
            "success": False,
            "error": (
                "This tool can only be used by the root/main agent. "
                "If you are a subagent, use agent_finish instead"
            ),
        }

    errors: list[str] = []
    if not executive_summary.strip():
        errors.append("Executive summary cannot be empty")
    if not methodology.strip():
        errors.append("Methodology cannot be empty")
    if not technical_analysis.strip():
        errors.append("Technical analysis cannot be empty")
    if not recommendations.strip():
        errors.append("Recommendations cannot be empty")
    if errors:
        return {"success": False, "error": "Validation failed", "errors": errors}

    try:
        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        if report_state is None:
            logger.warning("No global report state; scan results not persisted")
            return {
                "success": True,
                "scan_completed": True,
                "message": "Scan completed (not persisted)",
                "warning": "Results could not be persisted - report state unavailable",
            }
        report_state.update_scan_final_fields(
            executive_summary=executive_summary.strip(),
            methodology=methodology.strip(),
            technical_analysis=technical_analysis.strip(),
            recommendations=recommendations.strip(),
        )
        vuln_count = len(report_state.vulnerability_reports)
        coverage_summary = _coverage_summary(agent_graph)
    except Exception as e:
        logger.exception("finish_scan persistence failed")
        return {
            "success": False,
            "scan_completed": False,
            "error": f"Failed to complete scan: {e!s}",
        }
    else:
        logger.info(
            "finish_scan: completed scan with %d vulnerability report(s)",
            vuln_count,
        )
        result: dict[str, Any] = {
            "success": True,
            "scan_completed": True,
            "message": "Scan completed successfully",
            "vulnerabilities_found": vuln_count,
        }
        result.update(coverage_summary)
        return result


def _coverage_summary(agent_graph: dict[str, Any]) -> dict[str, Any]:
    """Coverage counts, unresolved surfaces, and gaps the runtime can see.

    The gap list is derived from the agent graph rather than from the ledger,
    so it catches the failure the ledger cannot: a risk class an agent was
    equipped for and never accounted for. Surfacing it here — in the response
    to the call that ends the scan — is the last point at which the root agent
    can still dispatch work or record the class as unresolved instead of
    letting the report imply it was clean.
    """
    from strix.report.coverage import agents_from_graph, skill_coverage_gaps
    from strix.tools.coverage.tools import get_coverage_entries, outcome_counts

    entries = get_coverage_entries()
    if not entries:
        return {
            "coverage_recorded": 0,
            "coverage_warning": (
                "No coverage was recorded for this scan. The report cannot show which "
                "surfaces were reviewed and cleared — only what was found. Use "
                "record_coverage during testing so future scans can report negative space."
            ),
        }

    counts = outcome_counts()
    summary: dict[str, Any] = {
        "coverage_recorded": len(entries),
        "coverage_outcomes": counts,
    }
    unresolved = [e for e in entries if e.get("outcome") == "needs_follow_up"]
    if unresolved:
        summary["coverage_warning"] = (
            f"{len(unresolved)} surface(s) closed as 'needs_follow_up' and remain "
            "unresolved. These should be represented in the report as areas requiring "
            "further review rather than omitted."
        )
        summary["unresolved_surfaces"] = [
            {"surface": e.get("surface", ""), "risk_area": e.get("risk_area", "")}
            for e in unresolved
        ]

    gaps = skill_coverage_gaps(entries, agents_from_graph(agent_graph))
    if gaps:
        summary["coverage_gaps"] = [gap["detail"] for gap in gaps]
        summary["coverage_gap_warning"] = (
            f"{len(gaps)} risk class(es) assigned to agents have no coverage entry and "
            "will be published as unexamined. Record them (or a needs_follow_up row) "
            "before the report goes out."
        )
    return summary


def _evaluate_completion_gate(*, control_dir: Path | None = None) -> dict[str, Any]:
    """Inspect GAP-1 candidate queue and coverage records to prevent premature completion."""
    try:
        from strix.core import gap_bridge

        ctrl_dir = control_dir or gap_bridge.control_dir()
        if ctrl_dir is None or not gap_bridge.gap1_enabled():
            return {"permitted": True}

        # C09 Fix: Fail closed if queue file is present but corrupted or unparseable
        q_path = gap_bridge._queue_path(ctrl_dir)
        if q_path and q_path.is_file():
            q_text = q_path.read_text(encoding="utf-8").strip()
            if q_text:
                try:
                    q_data = json.loads(q_text)
                    if not isinstance(q_data, dict) or "candidates" not in q_data:
                        return {
                            "permitted": False,
                            "error": "Corrupt GAP-1 queue: invalid payload structure.",
                            "actionable_instructions": "Ensure GAP-1 queue contains a valid candidates dictionary.",
                        }
                except Exception as parse_err:
                    return {
                        "permitted": False,
                        "error": f"Corrupt GAP-1 queue file: {parse_err}",
                        "actionable_instructions": "Queue file contains invalid JSON. Repair before calling finish_scan.",
                    }

        candidates = gap_bridge.load_queue(directory=ctrl_dir)
        if not candidates:
            return {"permitted": True}

        run_state = gap_bridge.get_run_state(directory=ctrl_dir)
        completed_ids = set(run_state.completed)
        exhausted_ids = set(run_state.exhausted)

        from strix.tools.coverage.tools import get_coverage_entries

        coverage_rows = get_coverage_entries()

        from strix.report.state import get_global_report_state

        report_state = get_global_report_state()
        vulnerabilities = report_state.vulnerability_reports if report_state is not None else []

        remaining: list[dict[str, Any]] = []

        for cand in candidates:
            cand_id = str(cand.get("candidate_id") or "")
            if not cand_id:
                continue

            # Check 1: Explicitly marked completed or exhausted in GAP-2
            if cand_id in completed_ids or cand_id in exhausted_ids:
                continue

            endpoint = str(cand.get("endpoint") or cand.get("target") or "").strip().lower()
            title = str(cand.get("title") or "").strip().lower()

            # Check 2: Coverage ledger row matching candidate with conclusive outcome
            covered = False
            for cov in coverage_rows:
                cov_surface = str(cov.get("surface", "")).strip().lower()
                cov_risk = str(cov.get("risk_area", "")).strip().lower()
                cov_outcome = str(cov.get("outcome", "")).strip().lower()

                # If outcome is needs_follow_up, it is unresolved (open proof gap)
                if cov_outcome in ("reported", "no_issue_found", "ruled_out", "not_applicable"):
                    matched = gap_bridge.candidate_for(
                        cov_risk, cov_surface, "", directory=ctrl_dir
                    )
                    if matched and str(matched.get("candidate_id")) == cand_id:
                        covered = True
                        break

            if covered:
                continue

            # Check 3: Vulnerability filed matching this candidate
            reported = False
            for vuln in vulnerabilities:
                v_loc = str(vuln.get("location") or vuln.get("endpoint") or "").strip().lower()
                v_title = str(vuln.get("title") or "").strip().lower()
                matched = gap_bridge.candidate_for(v_title, v_loc, "", directory=ctrl_dir)
                if matched and str(matched.get("candidate_id")) == cand_id:
                    reported = True
                    break

            if reported:
                continue

            remaining.append(cand)

        if not remaining:
            return {
                "permitted": True,
                "investigated_count": len(candidates),
                "total_candidates": len(candidates),
            }

        sample_str = "\n".join(
            f"- [{c.get('candidate_id')}] {c.get('title', c.get('candidate_id'))} "
            f"(endpoint: {c.get('endpoint', '/')})"
            for c in remaining[:5]
        )
        if len(remaining) > 5:
            sample_str += f"\n...and {len(remaining) - 5} more candidate(s)."

        return {
            "permitted": False,
            "error": (
                f"Premature completion rejected: {len(remaining)} of {len(candidates)} "
                "prioritized candidate(s) in the GAP-1 queue remain uninvestigated."
            ),
            "actionable_instructions": (
                f"The investigation is incomplete. You must investigate or rule out all actionable "
                f"candidates from the GAP-1 queue before calling finish_scan.\n\n"
                f"Unaddressed candidates:\n{sample_str}\n\n"
                "Action items:\n"
                "1. Dispatch a subagent to probe each unaddressed endpoint.\n"
                "2. If an endpoint is safe or ruled out, record it via record_coverage(outcome='no_issue_found' or 'ruled_out').\n"
                "3. If a vulnerability is found, report it via create_vulnerability_report.\n"
                "4. If a candidate repeatedly fails verification, GAP-2 will automatically pivot and mark it exhausted."
            ),
            "remaining_candidates": [c.get("candidate_id") for c in remaining],
            "investigated_count": len(candidates) - len(remaining),
            "total_candidates": len(candidates),
        }
    except Exception as exc:
        logger.warning("Completion gate evaluation failure: %s", exc)
        return {
            "permitted": False,
            "error": f"Completion gate evaluation failed closed: {exc}",
            "actionable_instructions": "Ensure GAP-1 queue file is valid and accessible before calling finish_scan.",
        }


@function_tool(timeout=60)
async def finish_scan(
    ctx: RunContextWrapper,
    executive_summary: str,
    methodology: str,
    technical_analysis: str,
    recommendations: str,
) -> str:
    """Finalize the scan and persist the executive penetration test report.

    Root-agent terminal action — call ONCE when all assessment work is finished.

    Pre-flight checklist:
    1. Call ``view_agent_graph``: resolve all ``running``/``waiting`` subagents via ``wait_for_agents``, ``send_message_to_agent``, or ``stop_agent`` first.
    2. Review filed findings via ``list_reports`` / ``get_report`` (``create_vulnerability_report`` and ``create_dependency_report``) so every claim matches persisted findings.
    3. Ensure no duplicate findings exist.
    4. **Attack-chaining gate:** test or explicitly rule out plausible end-to-end chains across confirmed findings and file any validated chain.
    5. **Coverage reconciliation.** Call ``list_coverage`` and ensure every assessed surface is recorded; dispatch or mark genuinely blocked items as ``needs_follow_up``.

    Output rules: formal third-person markdown section bodies (no leading ``# Executive Summary`` heading; no ``/workspace``, agent names, proxy/report IDs, or internal tooling references).

    Args:
        executive_summary: Non-technical risk posture, business impact, and key themes.
        methodology: Standards followed, engagement type, scope, and test categories.
        technical_analysis: Consolidated findings overview, severity model, and systemic root causes.
        recommendations: Immediate, short-term, and medium-term remediation priorities plus retest steps.
    """
    inner = ctx.context if isinstance(ctx.context, dict) else {}
    coordinator = coordinator_from_context(inner)
    me = inner.get("agent_id")
    parent_id = inner.get("parent_id")
    if coordinator is not None and parent_id is None and me is not None:
        active_agents = await coordinator.active_agents_except(me)
        if active_agents and coordinator.reserve_stopped:
            active_agents = []
    else:
        active_agents = []

    if active_agents:
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": (
                    "Cannot finish scan while child agents are still active. "
                    "Wait for completion, send them finish instructions, or stop them first"
                ),
                "active_agents": active_agents,
            },
            ensure_ascii=False,
            default=str,
        )

    gate = _evaluate_completion_gate()
    if not gate.get("permitted", True):
        return json.dumps(
            {
                "success": False,
                "scan_completed": False,
                "error": gate.get("error", "Premature completion rejected."),
                "actionable_instructions": gate.get("actionable_instructions", ""),
                "remaining_candidates": gate.get("remaining_candidates", []),
                "investigated_count": gate.get("investigated_count", 0),
                "total_candidates": gate.get("total_candidates", 0),
            },
            ensure_ascii=False,
            default=str,
        )

    result = await asyncio.to_thread(
        _do_finish,
        parent_id=parent_id,
        executive_summary=executive_summary,
        methodology=methodology,
        technical_analysis=technical_analysis,
        recommendations=recommendations,
        agent_graph=await coordinator.snapshot() if coordinator is not None else {},
    )
    if (
        result.get("success")
        and result.get("scan_completed")
        and coordinator is not None
        and isinstance(me, str)
    ):
        await coordinator.set_status(me, "completed")
    return json.dumps(result, ensure_ascii=False, default=str)
