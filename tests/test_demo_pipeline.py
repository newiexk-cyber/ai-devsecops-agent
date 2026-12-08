# -*- coding: utf-8 -*-
"""
KIỂM THỬ TÍCH HỢP API PIPELINE CTI-SENTINEL + AGENT SKILLS + BENCHMARK
Đảm bảo các route SAST và Network Sentinel cũ đã được loại bỏ hoàn toàn.
"""
import sys
if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

from fastapi.testclient import TestClient
from src.automation.server import app

client = TestClient(app)


def test_sast_and_hardcoded_network_routes_removed():
    res_sast = client.post("/api/sast/scan", json={"code": "print(1)", "language": "python"})
    assert res_sast.status_code == 404

    res_net = client.get("/api/network-intel/feeds")
    assert res_net.status_code == 404


def test_full_cti_agent_skill_pipeline():
    res_status = client.get("/api/status")
    assert res_status.status_code == 200
    assert "ollama_health" in res_status.json()

    res_llm = client.get("/api/llm/status")
    assert res_llm.status_code == 200
    assert "configured_model" in res_llm.json()

    # Phân tích bài viết tùy chỉnh ở chế độ regex_only để test nhanh deterministic trong CI
    res_analyze = client.post(
        "/api/analyze",
        json={
            "custom_title": "Unit Test Lumma Stealer Advisory",
            "custom_text": (
                "Analysts tracked Lumma Stealer connecting to 91.240.118.172 "
                "and cdn-verify-human.site with payload SHA256 "
                "d8e8fca2dc64a589e472659021e90ef830026f83d9e4871b5853b0068579cf44 "
                "exploiting CVE-2024-3400."
            ),
            "mode": "regex_only",
        },
    )
    assert res_analyze.status_code == 200, res_analyze.text
    payload = res_analyze.json()
    report = payload["report"]
    skill = payload["agent_skill"]

    assert report["analysis_mode"] == "regex_only"
    assert "91.240.118.172" in report["iocs_summary"]["ips"]
    assert skill["execution_status"] == "SANDBOX_VERIFIED"
    assert skill["ast_safe"] is True

    # Kiểm chứng endpoint Sandbox Verify
    res_verify = client.post("/api/skills/verify", json=skill)
    assert res_verify.status_code == 200
    assert res_verify.json()["verification"]["sandbox_verified"] is True

    # Kiểm tra tải file Python Skill
    report_id = report["report_id"]
    res_dl = client.get(f"/api/download/{report_id}/skill")
    assert res_dl.status_code == 200
    assert "def execute_cti_defense_skill" in res_dl.text

    # Kiểm tra trang chủ Dashboard load HTTP 200
    res_web = client.get("/")
    assert res_web.status_code == 200
    assert "CTI-SENTINEL" in res_web.text


def test_action_enforcer_and_rollback_api():
    # 1. Plan actions
    res_plan = client.post(
        "/api/actions/plan",
        json={
            "report_id": "test-rep-act-01",
            "iocs": {
                "ip": ["198.51.100.99"],
                "domain": ["bot-control.net"],
                "hash": ["b" * 64],
                "cve": ["CVE-2024-3400"],
            },
        },
    )
    assert res_plan.status_code == 200
    actions = res_plan.json()["actions"]
    assert len(actions) >= 3

    # 2. Execute actions in sandbox
    res_exec = client.post(
        "/api/actions/execute",
        json={"report_id": "test-rep-act-01", "mode": "sandbox"},
    )
    assert res_exec.status_code == 200
    exec_data = res_exec.json()
    assert exec_data["executed_count"] >= 3
    for act in exec_data["actions"]:
        assert act["status"] == "SANDBOX_ENFORCED"
        assert act["audit_id"].startswith("AUD-")

    # 3. Rollback first action
    first_act_id = exec_data["actions"][0]["action_id"]
    res_rb = client.post(f"/api/actions/{first_act_id}/rollback")
    assert res_rb.status_code == 200
    assert res_rb.json()["action"]["status"] == "ROLLED_BACK"

    # 4. List actions
    res_list = client.get("/api/actions?report_id=test-rep-act-01")
    assert res_list.status_code == 200
    assert len(res_list.json()["actions"]) >= 3


def test_quick_run_demo_endpoint():
    res_demo = client.post("/api/demo/quick-run", json={"mode": "regex_only"})
    assert res_demo.status_code == 200
    data = res_demo.json()
    assert data["status"] == "success"
    assert "Cisco Talos" in data["demo_title"]
    assert len(data["executed_actions"]) >= 3
    assert data["sandbox_verification"]["sandbox_verified"] is True
    assert "Hoàn thành chu trình Demo" in data["summary"]


def test_week8_project_scan_trust_4_criteria_and_live_sync(tmp_path):
    # 1. Tạo dự án mẫu Node.js/Express để quét phiên bản & đăng ký bảo vệ
    (tmp_path / "package.json").write_text(
        '{"name":"demo-shop","engines":{"node":">=20.11.0"},"dependencies":{"express":"4.18.2","jsonwebtoken":"8.5.1"}}',
        encoding="utf-8",
    )
    (tmp_path / "server.js").write_text("const express = require('express');", encoding="utf-8")

    res_scan = client.post("/api/projects/scan-and-register", json={"target_path": str(tmp_path)})
    assert res_scan.status_code == 200, res_scan.text
    proj = res_scan.json()["project"]
    project_id = proj["project_id"]
    assert proj["runtime_versions"]["jsonwebtoken"] == "8.5.1"

    try:
        # 2. Phân tích bản tin khớp chính xác phiên bản (RED) & tự động đồng bộ kỹ năng sống
        res_an = client.post(
            "/api/analyze",
            json={
                "custom_title": "Critical jsonwebtoken Auth Bypass prior to 9.0.0 (CVE-2026-1042)",
                "custom_text": (
                    "Security researchers disclosed CVE-2026-1042 affecting jsonwebtoken <= 8.5.1 on Node.js. "
                    "Exploitation observed from C2 91.240.118.172 using domain auth-bypass-c2.top."
                ),
                "source_name": "Cisco Talos",
                "mode": "regex_only",
                "project_id": project_id,
                "auto_sync_projects": True,
            },
        )
        assert res_an.status_code == 200, res_an.text
        body = res_an.json()

        # Kiểm tra 4 tiêu chí Trust Score & xAI Audit
        assert len(body["trust_score_breakdown"]["criteria"]) == 4
        assert body["trust_score_breakdown"]["overall_trust_score"] > 70.0
        assert body["xai_audit_trail"]["grounding_rate"] == 100.0

        # Kiểm tra cảnh báo 2 mức -> RED vì jsonwebtoken 8.5.1 <= 8.5.1
        assert body["stack_match"]["alert_level"] == "RED"
        assert body["stack_match"]["match_tier"] == "EXACT_VERSION"

        # Kiểm tra bảng learned_skill_rules và tải tệp kiểm toán
        report_id = body["report"]["report_id"]
        res_rules = client.get("/api/learned-rules")
        assert res_rules.status_code == 200
        assert any(r["report_id"] == report_id for r in res_rules.json()["rules"])

        res_ta = client.get(f"/api/download/{report_id}/trust_audit")
        assert res_ta.status_code == 200
        assert "S_Authority" in res_ta.text

        res_xa = client.get(f"/api/download/{report_id}/xai_audit")
        assert res_xa.status_code == 200
        assert "grounding_rate" in res_xa.text

        # Kiểm tra đồng bộ trực tiếp sang dự án mục tiêu
        assert len(body["live_sync_results"]) == 1
        assert body["live_sync_results"][0]["synced"] is True
        skill_dir = tmp_path / "defense_skills"
        assert skill_dir.exists()
        synced_md = list(skill_dir.rglob("SKILL.md"))
        assert len(synced_md) == 1
        assert "CVE-2026-1042" in synced_md[0].read_text(encoding="utf-8")

        # Kiểm tra endpoint feeds với cửa sổ 1-60 tháng cân bằng & gắn nhãn stack_match
        res_feeds = client.get(f"/api/feeds?limit=10&history_months=24&balanced_monthly=true&project_id={project_id}")
        assert res_feeds.status_code == 200
        assert res_feeds.json()["history_months"] == 24
    finally:
        client.delete(f"/api/projects/{project_id}")


