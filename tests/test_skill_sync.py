# -*- coding: utf-8 -*-
"""
Unit tests for per-article LLM audit rule synthesis, learned_skill_rules SQLite persistence,
balanced monthly history sampling (1-60 months), and live project skill synchronization (Tuần 08).
"""
import json
from pathlib import Path

from src.core.skill_sync import (
    sample_articles_balanced_by_month,
    sync_skill_package_to_project,
    synthesize_article_audit_rule,
)


class _StubLocalLLM:
    model = "qwen2.5:3b"

    def chat_json(self, system_prompt: str, user_prompt: str, temperature: float = 0.0, num_predict: int = 512):
        return {
            "attack_type": "Path Traversal & Arbitrary HTML File Deletion",
            "exploit_mechanism": "Unsanitized filename parameter passed directly into fs.unlinkSync without resolving against base directory.",
            "affected_components": "Express route handlers (db.js), Node.js <= 20.11.0",
            "code_audit_rules": [
                {
                    "rule_name": "Block unsanitized fs.unlinkSync path traversal",
                    "target_language": "JavaScript",
                    "dangerous_pattern": "fs.unlinkSync(path.join(baseDir, req.params.file)) without path.resolve prefix check",
                    "remediation": "Resolve canonical path with path.resolve and enforce resolved.startsWith(baseDir + path.sep).",
                }
            ],
            "remediation_steps": [
                "Validate filename against strict allowlist regex before file operations.",
                "Verify resolved canonical path stays inside the intended storage root.",
            ],
            "target_languages": ["JavaScript", "Node.js"],
        }


def test_synthesize_article_audit_rule_uses_llm_and_avoids_static_boilerplate():
    analysis = {
        "title": "Express Path Traversal Arbitrary File Deletion Advisory (CVE-2026-2041)",
        "cves": ["CVE-2026-2041"],
        "ips": ["91.240.118.172"],
        "domains": ["c2-node-dropper.top"],
        "urls": [],
        "sha256": [],
        "md5": [],
        "mitre_techniques": [{"technique_id": "T1190", "technique_name": "Exploit Public-Facing Application"}],
    }
    raw_content = "Attackers exploited CVE-2026-2041 in Express route handler via ../ path traversal deleting HTML files."
    rule = synthesize_article_audit_rule(
        analysis_result=analysis,
        raw_content=raw_content,
        project_languages=["JavaScript", "Node.js"],
        llm_client=_StubLocalLLM(),
    )

    assert rule["synthesis_mode"] == "local_llm_synthesized"
    assert "Path Traversal" in rule["attack_type"]
    assert "CVE-2026-2041" in rule["cves"]
    assert len(rule["code_audit_rules"]) == 1
    assert "fs.unlinkSync" in rule["code_audit_rules"][0]["dangerous_pattern"]


def test_sync_skill_package_to_project_writes_full_agentic_structure(tmp_path: Path):
    target_project = tmp_path / "demo_target_app"
    target_project.mkdir()
    (target_project / "package.json").write_text('{"name":"demo","dependencies":{"express":"4.18.2"}}', encoding="utf-8")

    skill_obj = {
        "skill_name": "cti_defense_cve_2026_2041",
        "description": "Detect CVE-2026-2041 Express traversal and C2 IP 91.240.118.172",
        "execution_status": "SANDBOX_VERIFIED",
        "ast_safe": True,
        "code_compiled_successfully": True,
        "execution_code": "def execute_cti_defense_skill(telemetry, dry_run=True):\n    return {'matched': False}\n",
        "iocs_embedded": {"ips": ["91.240.118.172"], "domains": ["c2-node-dropper.top"], "cves": ["CVE-2026-2041"]},
    }
    trust_audit = {
        "overall_trust_score": 94.5,
        "trust_grade": "HIGH_CONFIDENCE",
        "criteria": [{"id": "S_Authority", "score": 94.0}],
    }
    xai_audit = {
        "overall_trust_score": 94.5,
        "grounding_rate": 100.0,
        "evidence_entries": [{"ioc_type": "CVE", "ioc_value": "CVE-2026-2041", "grounded_in_source": True}],
    }
    learned_rule = {
        "rule_id": "RULE-TEST01",
        "attack_type": "Path Traversal & Arbitrary HTML File Deletion",
        "exploit_mechanism": "Unsanitized filename passed to fs.unlinkSync.",
        "affected_components": "Express 4.18.2",
        "cves": ["CVE-2026-2041"],
        "code_audit_rules": [
            {
                "rule_name": "Canonical Path Boundary Check",
                "target_language": "JavaScript",
                "dangerous_pattern": "fs.unlinkSync(userInput)",
                "remediation": "Check path.resolve startsWith rootDir.",
            }
        ],
        "remediation_steps": ["Enforce canonical path prefix verification."],
        "target_languages": ["JavaScript"],
    }
    stack_match = {"alert_level": "RED", "match_tier": "EXACT_VERSION", "summary": "Khớp Express 4.18.2"}

    sync_res = sync_skill_package_to_project(
        target_path=target_project,
        skill_obj=skill_obj,
        trust_audit=trust_audit,
        xai_audit=xai_audit,
        learned_rule=learned_rule,
        stack_match=stack_match,
    )

    assert sync_res["synced"] is True
    pkg_dir = Path(sync_res["skill_dir"])
    assert (pkg_dir / "SKILL.md").exists()
    assert (pkg_dir / "manifest.json").exists()
    assert (pkg_dir / "scripts" / "verify_threat.py").exists()
    assert (pkg_dir / "references" / "trust_score_breakdown.json").exists()
    assert (pkg_dir / "references" / "xai_audit_trail.json").exists()
    assert (pkg_dir / "references" / "c2_ip_indicators.txt").exists()

    skill_md = (pkg_dir / "SKILL.md").read_text(encoding="utf-8")
    assert "Canonical Path Boundary Check" in skill_md
    assert "94.5" in skill_md
    assert "CVE-2026-2041" in skill_md

    manifest = json.loads((pkg_dir / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["trust_score"] == 94.5
    assert manifest["alert_level"] == "RED"
    assert (pkg_dir / "references" / "c2_ip_indicators.txt").read_text(encoding="utf-8").strip() == "91.240.118.172"


def test_balanced_monthly_sampling_across_window():
    articles = []
    # 12 bài ở tháng 2026-12, 3 bài ở 2026-11, 3 bài ở 2026-10, 3 bài ở 2026-09, 2 bài ngoài cửa sổ (2024-01)
    for i in range(12):
        articles.append({"id": i + 1, "published_date": f"2026-12-{10 + (i % 10):02d}T10:00:00Z", "title": f"Dec {i}"})
    for m_idx, ym in enumerate(["2026-11", "2026-10", "2026-09"]):
        for j in range(3):
            articles.append({"id": 100 + m_idx * 10 + j, "published_date": f"{ym}-15T10:00:00Z", "title": f"{ym} #{j}"})
    articles.append({"id": 999, "published_date": "2024-01-05T10:00:00Z", "title": "Very Old 2024"})

    sampled = sample_articles_balanced_by_month(
        articles=articles,
        history_months=6,
        limit=8,
        reference_iso="2026-12-08T00:00:00Z",
    )

    assert len(sampled) == 8
    months_present = {a["published_date"][:7] for a in sampled}
    # Cân bằng theo tháng nên phải phủ cả 4 tháng trong cửa sổ 6 tháng, không bị dồn hết vào 2026-12
    assert months_present == {"2026-12", "2026-11", "2026-10", "2026-09"}
    assert all(a["id"] != 999 for a in sampled)
