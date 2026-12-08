# -*- coding: utf-8 -*-
"""
Unit tests for 3-layer project classifier, runtime version extractor, and 2-tier (YELLOW/RED) alert engine (Tuần 08).
"""
import json
from pathlib import Path

from src.core.project_scanner import (
    classify_project_3_layers,
    evaluate_article_stack_match,
    extract_project_runtime_versions,
)


def test_extract_runtime_versions_and_skip_skill_dirs(tmp_path: Path):
    # Tạo dự án mẫu Node.js + Python có thư mục defense_skills giả bên trong (phải bị bỏ qua)
    (tmp_path / "package.json").write_text(
        json.dumps(
            {
                "name": "sample-web-app",
                "engines": {"node": ">=20.11.0"},
                "dependencies": {
                    "express": "^4.18.2",
                    "jsonwebtoken": "8.5.1",
                },
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "requirements.txt").write_text(
        "fastapi==0.115.0\nuvicorn>=0.30.0\npyyaml==6.0.1\n",
        encoding="utf-8",
    )
    (tmp_path / "runtime.txt").write_text("python-3.12.4\n", encoding="utf-8")
    (tmp_path / "app.py").write_text("from fastapi import FastAPI\napp = FastAPI()\n", encoding="utf-8")

    # Thư mục defense_skills chứa tệp PHP mẫu -> tuyệt đối không được quét nhầm thành dự án PHP!
    skills_dir = tmp_path / "defense_skills" / "old-skill"
    skills_dir.mkdir(parents=True)
    (skills_dir / "composer.json").write_text('{"require": {"php": "^8.1", "laravel/framework": "10.0"}}', encoding="utf-8")
    (skills_dir / "sample.php").write_text("<?php echo 'demo'; ?>", encoding="utf-8")

    versions = extract_project_runtime_versions(tmp_path)
    assert versions.get("Node.js") == "20.11.0"
    assert versions.get("Express") == "4.18.2"
    assert versions.get("jsonwebtoken") == "8.5.1"
    assert versions.get("Python") == "3.12.4"
    assert versions.get("FastAPI") == "0.115.0"
    assert "PHP" not in versions
    assert "Laravel" not in versions

    classification = classify_project_3_layers(tmp_path)
    assert classification["is_empty_project"] is False
    assert "WEB" in classification["subsystems"]
    assert "Python" in classification["layers"]["layer1_runtimes"]
    assert "Node.js" in classification["layers"]["layer1_runtimes"]
    assert "PHP" not in classification["layers"]["layer1_runtimes"]


def test_classify_empty_directory_safely(tmp_path: Path):
    classification = classify_project_3_layers(tmp_path)
    assert classification["is_empty_project"] is True
    assert classification["subsystems"] == []


def test_evaluate_article_stack_match_red_yellow_none():
    project_techs = ["Node.js", "Express", "jsonwebtoken", "Python", "FastAPI"]
    runtime_versions = {
        "Node.js": "20.11.0",
        "Express": "4.18.2",
        "jsonwebtoken": "8.5.1",
        "Python": "3.12.4",
        "FastAPI": "0.115.0",
    }

    # Case 1: RED (EXACT_VERSION) - khớp phiên bản bị ảnh hưởng (<= 8.5.1 hoặc < 9.0.0)
    res_red = evaluate_article_stack_match(
        title="Critical Auth Bypass in jsonwebtoken prior to 9.0.0",
        content="Applications running jsonwebtoken <= 8.5.1 on Node.js are vulnerable to key confusion (CVE-2026-1042).",
        project_techs=project_techs,
        runtime_versions=runtime_versions,
    )
    assert res_red["alert_level"] == "RED"
    assert res_red["match_tier"] == "EXACT_VERSION"
    assert any(m["component"].lower() == "jsonwebtoken" for m in res_red["exact_version_matches"])

    # Case 2: YELLOW (STACK_ONLY) - nhắc tới Express/Node.js nhưng không khớp dải phiên bản
    res_yellow = evaluate_article_stack_match(
        title="New Supply Chain Campaign Targeting Node.js and Express Developers",
        content="Threat actors published malicious npm packages targeting Express middleware pipelines.",
        project_techs=project_techs,
        runtime_versions=runtime_versions,
    )
    assert res_yellow["alert_level"] == "YELLOW"
    assert res_yellow["match_tier"] == "STACK_ONLY"
    assert len(res_yellow["stack_only_matches"]) >= 1

    # Case 3: NONE - hoàn toàn không liên quan công nghệ dự án
    res_none = evaluate_article_stack_match(
        title="Fortinet FortiOS Firmware Buffer Overflow",
        content="Remote attackers exploit FortiOS SSL-VPN appliances via crafted HTTP requests.",
        project_techs=project_techs,
        runtime_versions=runtime_versions,
    )
    assert res_none["alert_level"] == "NONE"
    assert res_none["match_tier"] == "NONE"
