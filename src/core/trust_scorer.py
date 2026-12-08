# -*- coding: utf-8 -*-
"""
4-CRITERIA REALISTIC TRUST SCORING & xAI AUDIT TRAIL ENGINE (KHANG & PHÚC)
Chấm điểm tin cậy giải trình theo 4 tiêu chí thực tế (0 - 100 điểm):
  Trust Score = 0.35 * S_Authority + 0.35 * S_Consensus + 0.30 * S_Evidence - S_FPRisk
Xuất kèm 2 tệp kiểm toán giải trình độc lập cho từng bộ kỹ năng:
  - trust_score_breakdown.json
  - xai_audit_trail.json
"""
import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

PUBLIC_SAFE_IPS = {
    "8.8.8.8",
    "8.8.4.4",
    "1.1.1.1",
    "1.0.0.1",
    "9.9.9.9",
    "127.0.0.1",
    "0.0.0.0",
}

PUBLIC_SAFE_DOMAINS = {
    "google.com",
    "github.com",
    "microsoft.com",
    "cloudflare.com",
    "mozilla.org",
    "w3.org",
    "ietf.org",
    "example.com",
    "localhost",
}

STRICT_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


def _is_whitelisted_ip(ip_val: str) -> bool:
    cleaned = ip_val.strip()
    if cleaned in PUBLIC_SAFE_IPS:
        return True
    try:
        ip_obj = ipaddress.ip_address(cleaned)
        return ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_multicast
    except ValueError:
        return False


def _is_whitelisted_domain(dom_val: str) -> bool:
    d = dom_val.strip().lower().rstrip(".")
    return any(d == safe or d.endswith("." + safe) for safe in PUBLIC_SAFE_DOMAINS)


def _score_source_authority(source_name: str) -> Dict[str, Any]:
    src = (source_name or "").lower()
    if any(k in src for k in ("cisa", "cert", "nvd", "nist", "us-cert", "gov")):
        return {
            "score": 100.0,
            "tier": "Tier-1 Government / CISA KEV",
            "reason": f"Nguồn chính thức cấp chính phủ/CISA ({source_name}).",
        }
    if any(
        k in src
        for k in (
            "talos",
            "unit 42",
            "unit42",
            "kaspersky",
            "securelist",
            "check point",
            "checkpoint",
            "dfir",
            "malwarebytes",
            "mandiant",
            "crowdstrike",
            "sentinelone",
        )
    ):
        return {
            "score": 94.0,
            "tier": "Tier-1 Threat Research Vendor",
            "reason": f"Nguồn phân tích chuyên sâu từ hãng bảo mật uy tín ({source_name}).",
        }
    if any(k in src for k in ("hacker news", "hackernews", "bleeping", "securityweek", "krebs", "darkreading")):
        return {
            "score": 88.0,
            "tier": "Tier-2 Security Intelligence Media",
            "reason": f"Nguồn tin tức an ninh mạng quốc tế có kiểm chứng ({source_name}).",
        }
    return {
        "score": 76.0,
        "tier": "General / Custom CTI Input",
        "reason": f"Nguồn OSINT tổng hợp hoặc văn bản nhập tay ({source_name or 'Custom'}).",
    }


def _flatten_iocs(iocs_summary: Dict[str, List[str]]) -> List[Dict[str, str]]:
    mapping = [
        ("IP", "ips"),
        ("DOMAIN", "domains"),
        ("URL", "urls"),
        ("SHA256", "sha256"),
        ("MD5", "md5"),
        ("CVE", "cves"),
    ]
    out: List[Dict[str, str]] = []
    seen = set()
    for ioc_type, key in mapping:
        for val in iocs_summary.get(key) or []:
            v = str(val).strip()
            if v and (ioc_type, v.lower()) not in seen:
                seen.add((ioc_type, v.lower()))
                out.append({"ioc_type": ioc_type, "ioc_value": v})
    return out


def calculate_trust_score_4_criteria(
    title: str,
    raw_content: str,
    source_name: str,
    iocs_summary: Dict[str, List[str]],
    enriched_iocs: Optional[List[Dict[str, Any]]] = None,
    xai_report: Optional[Dict[str, Any]] = None,
    skill_verification: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Tính điểm tin cậy giải trình thực tế theo 4 tiêu chí định lượng:
      1. S_Authority (35%): Độ uy tín nguồn tình báo
      2. S_Consensus (35%): Đồng thuận & xác thực đa nguồn + đa dạng chỉ báo
      3. S_Evidence (30%): Tỷ lệ trích dẫn nguyên văn xAI + Kiểm chứng AST/Sandbox
      4. S_FPRisk (Penalty): Điểm phạt rủi ro báo nhầm (whitelist/hallucination/sandbox fail)
    """
    flat_iocs = _flatten_iocs(iocs_summary or {})
    total_iocs = len(flat_iocs)
    raw_lower = (raw_content or "").lower()
    enriched_list = enriched_iocs or []
    xai_data = xai_report or {}
    ver_data = skill_verification or {}

    # 1. Tiêu chí 1: S_Authority (35%)
    auth_info = _score_source_authority(source_name)
    s_authority = auth_info["score"]

    # 2. Tiêu chí 2: S_Consensus (35%)
    verified_enriched = sum(1 for item in enriched_list if item.get("is_verified"))
    malicious_enriched = sum(1 for item in enriched_list if item.get("is_verified") and item.get("is_malicious"))
    valid_cves = sum(1 for it in flat_iocs if it["ioc_type"] == "CVE" and STRICT_CVE_PATTERN.match(it["ioc_value"]))
    distinct_types = len({it["ioc_type"] for it in flat_iocs})

    if total_iocs == 0:
        s_consensus = 0.0
        consensus_reason = "Không trích xuất được chỉ báo IOC hành động nào để đối chiếu."
    else:
        corroborated_count = min(total_iocs, verified_enriched + valid_cves)
        corroboration_ratio = corroborated_count / total_iocs
        diversity_bonus = min(1.0, distinct_types / 3.0)
        malicious_bonus = 10.0 if malicious_enriched > 0 else 0.0
        s_consensus = round(min(100.0, 45.0 + 35.0 * corroboration_ratio + 15.0 * diversity_bonus + malicious_bonus), 1)
        consensus_reason = (
            f"{verified_enriched} IOC xác thực đa nguồn ({malicious_enriched} xác nhận độc hại), "
            f"{valid_cves} mã CVE chuẩn, bao phủ {distinct_types} loại chỉ báo."
        )

    # 3. Tiêu chí 3: S_Evidence (30%) — Grounding nguyên văn + AST & Sandbox Verify
    citations = xai_data.get("evidence_citations") or []
    citation_map: Dict[str, str] = {}
    for cit in citations:
        if isinstance(cit, dict):
            val = str(cit.get("ioc_value") or cit.get("value") or "").strip().lower()
            sent = str(cit.get("sentence") or cit.get("quote") or cit.get("evidence") or "").strip()
            if val and sent:
                citation_map[val] = sent

    evidence_entries: List[Dict[str, Any]] = []
    grounded_count = 0
    for item in flat_iocs:
        val_low = item["ioc_value"].lower()
        defanged_match = val_low in raw_lower or val_low.replace(".", "[.]") in raw_lower
        quote = citation_map.get(val_low, "")
        in_text = bool(defanged_match)
        if in_text:
            grounded_count += 1
        evidence_entries.append(
            {
                "ioc_type": item["ioc_type"],
                "ioc_value": item["ioc_value"],
                "grounded_in_source": in_text,
                "verbatim_evidence": quote or ("Khớp trực tiếp trong văn bản nguồn" if in_text else "Không tìm thấy trong văn bản gốc"),
            }
        )

    grounding_rate = round((grounded_count / total_iocs) * 100.0, 2) if total_iocs > 0 else 0.0
    ast_ok = bool(ver_data.get("ast_safe")) and bool(ver_data.get("syntax_valid"))
    sandbox_ok = bool(ver_data.get("sandbox_verified")) and bool(ver_data.get("negative_probe_passed"))
    verification_score = 100.0 if (ast_ok and sandbox_ok) else (65.0 if ast_ok else 20.0)

    if total_iocs == 0:
        s_evidence = 0.0
    else:
        s_evidence = round(0.65 * grounding_rate + 0.35 * verification_score, 1)

    evidence_reason = (
        f"Grounding nguyên văn đạt {grounding_rate:.1f}% ({grounded_count}/{total_iocs} IOC); "
        f"AST Safe={ast_ok}, Sandbox Verified={sandbox_ok}."
    )

    # 4. Tiêu chí 4: S_FPRisk (Hệ số phạt rủi ro báo nhầm / ảo giác)
    fp_penalty = 0.0
    fp_findings: List[str] = []

    whitelisted_hits = []
    for item in flat_iocs:
        if item["ioc_type"] == "IP" and _is_whitelisted_ip(item["ioc_value"]):
            whitelisted_hits.append(item["ioc_value"])
        elif item["ioc_type"] == "DOMAIN" and _is_whitelisted_domain(item["ioc_value"]):
            whitelisted_hits.append(item["ioc_value"])

    if whitelisted_hits:
        penalty = min(25.0, 12.5 * len(whitelisted_hits))
        fp_penalty += penalty
        fp_findings.append(f"Phát hiện {len(whitelisted_hits)} chỉ báo thuộc danh sách trắng hạ tầng công cộng ({', '.join(whitelisted_hits)}): -{penalty:.1f}đ.")

    ungrounded = total_iocs - grounded_count
    if ungrounded > 0:
        penalty = min(25.0, 10.0 * ungrounded)
        fp_penalty += penalty
        fp_findings.append(f"Có {ungrounded} chỉ báo không tìm thấy dẫn chứng nguyên văn trong văn bản gốc (nguy cơ ảo giác): -{penalty:.1f}đ.")

    if ver_data and ver_data.get("negative_probe_passed") is False:
        fp_penalty += 15.0
        fp_findings.append("Kỹ năng phòng thủ không vượt qua bài kiểm tra mẫu âm tính sạch (nguy cơ báo động giả): -15.0đ.")

    if not fp_findings:
        fp_findings.append("Không ghi nhận rủi ro chạm danh sách trắng, ảo giác hoặc báo nhầm mẫu sạch (0đ phạt).")

    fp_penalty = round(min(45.0, fp_penalty), 1)

    raw_total = 0.35 * s_authority + 0.35 * s_consensus + 0.30 * s_evidence - fp_penalty
    overall_score = round(max(0.0, min(100.0, raw_total)), 1)

    if overall_score >= 85.0:
        trust_grade = "HIGH_CONFIDENCE"
    elif overall_score >= 65.0:
        trust_grade = "MEDIUM_CONFIDENCE"
    else:
        trust_grade = "LOW_CONFIDENCE_REVIEW_REQUIRED"

    generated_at = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

    trust_score_breakdown = {
        "schema_version": "2.0",
        "generated_at": generated_at,
        "report_title": title,
        "source_name": source_name,
        "formula": "Trust_Score = 0.35 * S_Authority + 0.35 * S_Consensus + 0.30 * S_Evidence - S_FPRisk",
        "overall_trust_score": overall_score,
        "trust_grade": trust_grade,
        "fp_risk_penalty": fp_penalty,
        "criteria": [
            {
                "id": "S_Authority",
                "name": "Uy tín nguồn tình báo (Source Authority)",
                "weight": 0.35,
                "score": s_authority,
                "weighted_contribution": round(0.35 * s_authority, 2),
                "tier": auth_info["tier"],
                "explanation": auth_info["reason"],
            },
            {
                "id": "S_Consensus",
                "name": "Đồng thuận & Xác thực đa nguồn (Multi-Source Consensus)",
                "weight": 0.35,
                "score": s_consensus,
                "weighted_contribution": round(0.35 * s_consensus, 2),
                "explanation": consensus_reason,
            },
            {
                "id": "S_Evidence",
                "name": "Bằng chứng nguyên văn xAI & Sandbox (Evidence Quality)",
                "weight": 0.30,
                "score": s_evidence,
                "weighted_contribution": round(0.30 * s_evidence, 2),
                "explanation": evidence_reason,
            },
            {
                "id": "S_FPRisk",
                "name": "Điểm trừ rủi ro báo nhầm & ảo giác (False-Positive Risk Penalty)",
                "weight": -1.0,
                "score": fp_penalty,
                "weighted_contribution": round(-fp_penalty, 2),
                "explanation": " ".join(fp_findings),
            },
        ],
    }

    xai_audit_trail = {
        "schema_version": "2.0",
        "generated_at": generated_at,
        "report_title": title,
        "overall_trust_score": overall_score,
        "total_iocs_audited": total_iocs,
        "grounded_iocs_count": grounded_count,
        "grounding_rate": grounding_rate,
        "hallucination_count": ungrounded,
        "evidence_entries": evidence_entries,
        "counterfactual_checks": [
            {
                "scenario": "Nếu toàn bộ bằng chứng xAI nguyên văn bị gỡ bỏ (Grounding = 0%)",
                "projected_trust_score": round(max(0.0, overall_score - round(0.30 * 0.65 * grounding_rate, 1)), 1),
            },
            {
                "scenario": "Nếu kỹ năng không qua kiểm chứng mẫu sạch (Negative Probe Fail)",
                "projected_trust_score": round(max(0.0, overall_score - 15.0), 1),
            },
        ],
    }

    return {
        "overall_trust_score": overall_score,
        "trust_grade": trust_grade,
        "trust_score_breakdown": trust_score_breakdown,
        "xai_audit_trail": xai_audit_trail,
    }
