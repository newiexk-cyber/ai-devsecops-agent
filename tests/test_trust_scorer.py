# -*- coding: utf-8 -*-
"""
Unit tests for 4-criteria xAI Trust Score breakdown and audit trail generation (Tuần 08).
"""
from src.core.trust_scorer import calculate_trust_score_4_criteria


def test_trust_score_4_criteria_high_confidence_cisa_grounded():
    raw_text = (
        "CISA added CVE-2024-3400 to KEV. Threat actors connected to 144.172.79.92 "
        "and registered telemetry.paloaltonetworks-cdn.com with payload hash "
        "2a5d96b864d26f63f5873752e25d48721c81fa73e6d2bc656b6c00d463fae4bc."
    )
    iocs_summary = {
        "ips": ["144.172.79.92"],
        "domains": ["telemetry.paloaltonetworks-cdn.com"],
        "urls": [],
        "sha256": ["2a5d96b864d26f63f5873752e25d48721c81fa73e6d2bc656b6c00d463fae4bc"],
        "md5": [],
        "cves": ["CVE-2024-3400"],
    }
    enriched_iocs = [
        {"ioc_type": "IP", "ioc_value": "144.172.79.92", "is_verified": True, "is_malicious": True, "reputation_score": 88, "enrichment_source": "AbuseIPDB"},
        {"ioc_type": "CVE", "ioc_value": "CVE-2024-3400", "is_verified": True, "is_malicious": True, "reputation_score": 98, "enrichment_source": "CISA KEV"},
    ]
    xai_report = {
        "evidence_citations": [
            {"ioc_type": "IP", "ioc_value": "144.172.79.92", "sentence": "Threat actors connected to 144.172.79.92"},
            {"ioc_type": "DOMAIN", "ioc_value": "telemetry.paloaltonetworks-cdn.com", "sentence": "registered telemetry.paloaltonetworks-cdn.com"},
            {"ioc_type": "SHA256", "ioc_value": "2a5d96b864d26f63f5873752e25d48721c81fa73e6d2bc656b6c00d463fae4bc", "sentence": "payload hash 2a5d96b864d26f63f5873752e25d48721c81fa73e6d2bc656b6c00d463fae4bc"},
            {"ioc_type": "CVE", "ioc_value": "CVE-2024-3400", "sentence": "CISA added CVE-2024-3400 to KEV."},
        ]
    }
    skill_verification = {
        "syntax_valid": True,
        "ast_safe": True,
        "sandbox_verified": True,
        "positive_probes_total": 4,
        "positive_probes_passed": 4,
        "negative_probe_passed": True,
    }

    res = calculate_trust_score_4_criteria(
        title="PAN-OS CVE-2024-3400 Active Exploitation",
        raw_content=raw_text,
        source_name="CISA KEV",
        iocs_summary=iocs_summary,
        enriched_iocs=enriched_iocs,
        xai_report=xai_report,
        skill_verification=skill_verification,
    )

    breakdown = res["trust_score_breakdown"]
    audit_trail = res["xai_audit_trail"]

    assert breakdown["overall_trust_score"] >= 90.0
    assert len(breakdown["criteria"]) == 4
    criteria_keys = {c["id"] for c in breakdown["criteria"]}
    assert criteria_keys == {"S_Authority", "S_Consensus", "S_Evidence", "S_FPRisk"}
    assert breakdown["fp_risk_penalty"] == 0.0
    assert audit_trail["grounding_rate"] == 100.0
    assert len(audit_trail["evidence_entries"]) == 4


def test_trust_score_penalizes_public_dns_and_unverified_hallucination():
    raw_text = "Short note mentioning normal network check."
    iocs_summary = {
        "ips": ["8.8.8.8"],
        "domains": ["google.com"],
        "urls": [],
        "sha256": [],
        "md5": [],
        "cves": [],
    }
    res = calculate_trust_score_4_criteria(
        title="Unverified Note",
        raw_content=raw_text,
        source_name="Unknown Blog",
        iocs_summary=iocs_summary,
        enriched_iocs=[],
        xai_report={"evidence_citations": []},
        skill_verification={"syntax_valid": True, "ast_safe": True, "sandbox_verified": False, "negative_probe_passed": False},
    )

    breakdown = res["trust_score_breakdown"]
    assert breakdown["fp_risk_penalty"] > 0.0
    assert breakdown["overall_trust_score"] < 65.0
    assert res["xai_audit_trail"]["grounding_rate"] == 0.0
