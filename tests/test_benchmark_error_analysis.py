# -*- coding: utf-8 -*-
"""
Unit & API tests cho module Phân tích Sai số (Error Analysis — Tuần 09-10)
và endpoint kiểm tra sẵn sàng bảo vệ đồ án (/api/benchmark/error-analysis, /api/defense-readiness).
"""
from pathlib import Path

from fastapi.testclient import TestClient

from src.automation.server import app
from src.security.benchmark.corpus_manager import save_corpus
from src.security.benchmark.error_analysis import (
    analyze_benchmark_errors,
    classify_false_negative,
    classify_false_positive,
    render_error_analysis_markdown,
)
from src.security.benchmark.evaluator import evaluate_cti_benchmark


def test_classify_false_positive_categories():
    assert classify_false_positive("IP", "192.168.1.10") == "private_or_documentation_ip"
    assert classify_false_positive("IP", "198.51.100.42") == "private_or_documentation_ip"
    assert classify_false_positive("DOMAIN", "github.com") == "vendor_or_reference_domain"
    assert classify_false_positive("DOMAIN", "vendor-ref.org") == "vendor_or_reference_domain"
    assert classify_false_positive("DOMAIN", "docs.agency.gov") == "vendor_or_reference_domain"
    assert classify_false_positive("DOMAIN", "random-benign-site.xyz") == "benign_or_ambiguous_domain"
    assert classify_false_positive("CVE", "CVE-2021-44228") == "reference_cve_noise"
    assert classify_false_positive("SHA256", "a" * 64) == "hash_or_artifact_noise"


def test_classify_false_negative_detects_defanged_and_truncation():
    defanged_text = "Beacon reached evil[.]c2-host[.]top during stage 2."
    assert (
        classify_false_negative("DOMAIN", "evil.c2-host.top", raw_content=defanged_text)
        == "defanged_or_obfuscated_ioc"
    )

    long_text = ("A" * 6500) + " Trailing indicator 45.77.12.34 observed at end."
    assert (
        classify_false_negative("IP", "45.77.12.34", raw_content=long_text)
        == "context_truncation_or_missing"
    )

    normal_text = "Payload hash d41d8cd98f00b204e9800998ecf8427e dropped on host."
    assert (
        classify_false_negative("MD5", "d41d8cd98f00b204e9800998ecf8427e", raw_content=normal_text)
        == "missed_hash_or_cve"
    )

    net_text = "C2 IP 91.240.118.172 observed in beacon traffic."
    assert (
        classify_false_negative("IP", "91.240.118.172", raw_content=net_text)
        == "missed_network_ioc"
    )


def test_analyze_benchmark_errors_computes_deltas_and_markdown(tmp_path: Path):
    corpus_path = tmp_path / "corpus.json"
    corpus_data = {
        "dataset_name": "Error Analysis Unit Corpus",
        "articles": [
            {
                "article_id": "EA-01",
                "title": "Sample Ransomware Report",
                "source": "The Hacker News",
                "url": "https://example.org/ea-01",
                "published_date": "2026-11-01",
                "raw_content": (
                    "Threat actor exploited CVE-2024-3400 using C2 91.240.118.172 "
                    "and beacon host dark-c2.top. "
                    "Reference link on vendor-ref.org and benign footnote partner-blog.io. "
                    "Hidden stage domain obfuscated as silent (dot) dropper (dot) net."
                ),
                "ground_truth": {
                    "ips": ["91.240.118.172"],
                    "domains": ["dark-c2.top", "silent.dropper.net"],
                    "urls": [],
                    "md5": [],
                    "sha256": [],
                    "cves": ["CVE-2024-3400"],
                    "threat_actors": [],
                    "malware_families": [],
                },
                "annotation_meta": {
                    "status": "human_verified",
                    "annotated_by": "khang",
                    "reviewed_at": "2026-12-01T10:00:00Z",
                    "notes": "Verified",
                },
            }
        ],
    }
    save_corpus(corpus_data, path=corpus_path)

    class FilteringMockLLM:
        model = "qwen2.5:3b"

        def chat_json(self, system_prompt, user_prompt, temperature=0.1):
            return {
                "kept_iocs": [
                    {"type": "IP", "value": "91.240.118.172", "reason": "C2 server"},
                    {"type": "DOMAIN", "value": "dark-c2.top", "reason": "C2 domain"},
                    {"type": "CVE", "value": "CVE-2024-3400", "reason": "Exploited vuln"},
                ],
                "dropped_iocs": [
                    {"type": "DOMAIN", "value": "vendor-ref.org", "reason": "Vendor reference"},
                    {"type": "DOMAIN", "value": "partner-blog.io", "reason": "Benign footnote"},
                ],
                "threat_actors": [],
                "malware_families": [],
                "executive_summary": "Summary",
                "reasoning_chain": ["Filtered benign references"],
                "evidence_quotes": ["C2 91.240.118.172"],
            }

    md_path = tmp_path / "bench.md"
    json_path = tmp_path / "bench.json"
    results = evaluate_cti_benchmark(
        corpus_path=corpus_path,
        modes=("regex_only", "hybrid"),
        llm_client=FilteringMockLLM(),
        report_md_path=md_path,
        report_json_path=json_path,
    )

    assert "error_analysis" in results
    ea = results["error_analysis"]
    assert ea["modes"]["regex_only"]["total_fp"] == 2
    assert ea["modes"]["regex_only"]["fp_by_category"]["vendor_or_reference_domain"] == 1
    assert ea["modes"]["regex_only"]["fp_by_category"]["benign_or_ambiguous_domain"] == 1
    assert ea["modes"]["hybrid"]["total_fp"] == 0
    assert ea["modes"]["hybrid"]["total_fn"] == 1
    assert ea["modes"]["hybrid"]["fn_by_category"]["defanged_or_obfuscated_ioc"] == 1
    assert ea["mode_comparison"]["fp_reduced"] == 2
    assert ea["mode_comparison"]["fp_reduction_rate_pct"] == 100.0
    assert ea["mode_comparison"]["precision_delta"] > 0

    md_text = md_path.read_text(encoding="utf-8")
    assert "Phân tích sai số" in md_text
    assert render_error_analysis_markdown(ea).startswith("## 3.")


def test_benchmark_error_analysis_and_defense_readiness_endpoints():
    client = TestClient(app)

    res_ready = client.get("/api/defense-readiness")
    assert res_ready.status_code == 200
    ready = res_ready.json()
    assert ready["status"] == "success"
    assert "corpus" in ready
    assert "database" in ready
    assert "capabilities" in ready
    assert ready["capabilities"]["fail_closed_verification"] is True

    res_ea = client.get("/api/benchmark/error-analysis")
    assert res_ea.status_code == 200
    body = res_ea.json()
    assert body["status"] in {"success", "not_run"}
