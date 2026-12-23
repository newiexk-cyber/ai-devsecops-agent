# -*- coding: utf-8 -*-
"""
ERROR ANALYSIS MODULE - PHÂN TÍCH SAI SỐ THỰC NGHIỆM (TUẦN 09–10)
Phân loại nguyên nhân gốc của False Positive (FP) và False Negative (FN)
trên tập đối chuẩn 50 bài CTI, so sánh mức cải thiện giữa Regex Baseline
và Hybrid Local LLM Agent, đồng thời xuất báo cáo Markdown/JSON.
"""
import ipaddress
from collections import Counter
from typing import Any, Dict, List, Optional

VENDOR_REFERENCE_DOMAINS = {
    "github.com",
    "githubusercontent.com",
    "microsoft.com",
    "learn.microsoft.com",
    "google.com",
    "nist.gov",
    "nvd.nist.gov",
    "cisa.gov",
    "cve.org",
    "mitre.org",
    "attack.mitre.org",
    "virustotal.com",
    "abuseipdb.com",
    "shodan.io",
    "talosintelligence.com",
    "paloaltonetworks.com",
    "unit42.paloaltonetworks.com",
    "bleepingcomputer.com",
    "thehackernews.com",
    "securelist.com",
    "malwarebytes.com",
    "example.com",
    "example.org",
    "example.net",
    "vendor-ref.org",
    "localhost",
}

DOCUMENTATION_NETWORKS = (
    ipaddress.ip_network("192.0.2.0/24"),      # TEST-NET-1 (RFC 5737)
    ipaddress.ip_network("198.51.100.0/24"),   # TEST-NET-2 (RFC 5737)
    ipaddress.ip_network("203.0.113.0/24"),    # TEST-NET-3 (RFC 5737)
    ipaddress.ip_network("100.64.0.0/10"),     # CGNAT (RFC 6598)
)

DEFAULT_LLM_CONTEXT_WINDOW_CHARS = 6000


def _is_private_or_doc_ip(value: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(value.strip())
    except ValueError:
        return False
    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
    ):
        return True
    if ip_obj.version == 4:
        return any(ip_obj in net for net in DOCUMENTATION_NETWORKS)
    return False


def _is_vendor_or_reference_domain(value: str) -> bool:
    host = value.strip().lower().rstrip(".")
    if not host:
        return False
    if host in VENDOR_REFERENCE_DOMAINS:
        return True
    for ref in VENDOR_REFERENCE_DOMAINS:
        if host.endswith("." + ref):
            return True
    if host.endswith(".gov") or host.endswith(".edu") or host.endswith(".mil"):
        return True
    return False


def classify_false_positive(ioc_type: str, value: str) -> str:
    """Phân loại nguyên nhân gốc của một False Positive."""
    norm_type = (ioc_type or "").strip().upper()
    norm_val = (value or "").strip()

    if norm_type == "IP":
        if _is_private_or_doc_ip(norm_val):
            return "private_or_documentation_ip"
        return "context_noise_ip"

    if norm_type == "DOMAIN":
        if _is_vendor_or_reference_domain(norm_val):
            return "vendor_or_reference_domain"
        return "benign_or_ambiguous_domain"

    if norm_type == "CVE":
        return "reference_cve_noise"

    if norm_type in {"MD5", "SHA256"}:
        return "hash_or_artifact_noise"

    return "other_fp"


def classify_false_negative(
    ioc_type: str,
    value: str,
    raw_content: str = "",
    context_window_chars: int = DEFAULT_LLM_CONTEXT_WINDOW_CHARS,
) -> str:
    """Phân loại nguyên nhân gốc của một False Negative dựa trên văn bản gốc."""
    norm_type = (ioc_type or "").strip().upper()
    norm_val = (value or "").strip()
    lower_text = (raw_content or "").lower()
    lower_val = norm_val.lower()

    if raw_content and lower_val:
        pos = lower_text.find(lower_val)
        if pos == -1:
            # Không xuất hiện nguyên văn -> thường do bài viết defang ([.], hxxp, khoảng trắng)
            return "defanged_or_obfuscated_ioc"
        if pos >= context_window_chars:
            return "context_truncation_or_missing"

    if norm_type in {"MD5", "SHA256", "CVE"}:
        return "missed_hash_or_cve"
    if norm_type in {"IP", "DOMAIN"}:
        return "missed_network_ioc"
    return "other_fn"


def analyze_benchmark_errors(
    results: Dict[str, Any],
    corpus_articles: Optional[List[Dict[str, Any]]] = None,
    top_n: int = 5,
) -> Dict[str, Any]:
    """
    Phân tích toàn diện sai số FP/FN từ đầu ra của `evaluate_cti_benchmark`.
    """
    content_by_id: Dict[str, str] = {}
    if corpus_articles:
        for art in corpus_articles:
            aid = art.get("article_id")
            if aid:
                content_by_id[str(aid)] = art.get("raw_content", "") or ""

    modes_data = results.get("modes", {})
    mode_reports: Dict[str, Any] = {}

    for mode_name, mdata in modes_data.items():
        fp_by_type: Counter = Counter()
        fn_by_type: Counter = Counter()
        fp_by_category: Counter = Counter()
        fn_by_category: Counter = Counter()
        article_error_rows: List[Dict[str, Any]] = []

        for detail in mdata.get("article_details", []):
            aid = str(detail.get("article_id") or "")
            raw_content = content_by_id.get(aid, "")
            fps = detail.get("false_positives", []) or []
            fns = detail.get("false_negatives", []) or []

            for item in fps:
                itype = str(item.get("type") or "OTHER").upper()
                ival = str(item.get("value") or "")
                fp_by_type[itype] += 1
                fp_by_category[classify_false_positive(itype, ival)] += 1

            for item in fns:
                itype = str(item.get("type") or "OTHER").upper()
                ival = str(item.get("value") or "")
                fn_by_type[itype] += 1
                fn_by_category[classify_false_negative(itype, ival, raw_content=raw_content)] += 1

            total_err = len(fps) + len(fns)
            if total_err > 0:
                article_error_rows.append(
                    {
                        "article_id": aid,
                        "title": detail.get("title", ""),
                        "fp_count": len(fps),
                        "fn_count": len(fns),
                        "total_errors": total_err,
                    }
                )

        article_error_rows.sort(
            key=lambda row: (-row["total_errors"], -row["fp_count"], row["article_id"])
        )

        mode_reports[mode_name] = {
            "total_fp": sum(fp_by_type.values()),
            "total_fn": sum(fn_by_type.values()),
            "fp_by_type": dict(sorted(fp_by_type.items())),
            "fn_by_type": dict(sorted(fn_by_type.items())),
            "fp_by_category": dict(sorted(fp_by_category.items())),
            "fn_by_category": dict(sorted(fn_by_category.items())),
            "top_error_articles": article_error_rows[: max(1, int(top_n))],
        }

    comparison: Dict[str, Any] = {}
    if "regex_only" in modes_data and "hybrid" in modes_data:
        reg_ov = modes_data["regex_only"].get("overall", {})
        hyb_ov = modes_data["hybrid"].get("overall", {})
        reg_fp = int(reg_ov.get("fp", 0))
        hyb_fp = int(hyb_ov.get("fp", 0))
        fp_reduced = reg_fp - hyb_fp
        fp_reduction_rate = round((fp_reduced / reg_fp) * 100.0, 2) if reg_fp > 0 else 0.0
        comparison = {
            "precision_delta": round(
                float(hyb_ov.get("precision", 0.0)) - float(reg_ov.get("precision", 0.0)), 2
            ),
            "recall_delta": round(
                float(hyb_ov.get("recall", 0.0)) - float(reg_ov.get("recall", 0.0)), 2
            ),
            "f1_delta": round(
                float(hyb_ov.get("f1", 0.0)) - float(reg_ov.get("f1", 0.0)), 2
            ),
            "fp_reduced": fp_reduced,
            "fp_reduction_rate_pct": fp_reduction_rate,
            "fn_delta": int(hyb_ov.get("fn", 0)) - int(reg_ov.get("fn", 0)),
        }

    return {
        "modes": mode_reports,
        "mode_comparison": comparison,
    }


def render_error_analysis_markdown(analysis: Dict[str, Any]) -> str:
    """Kết xuất mục 3 Phân tích sai số dưới dạng Markdown cho báo cáo thực nghiệm."""
    lines = ["## 3. Phân tích sai số (Error Analysis — FP / FN)", ""]

    comp = analysis.get("mode_comparison") or {}
    if comp:
        lines.extend(
            [
                "### So sánh giảm nhiễu (`regex_only` -> `hybrid`)",
                "| Chỉ số chênh lệch | Giá trị |",
                "| :--- | :---: |",
                f"| Chênh lệch Precision | {comp.get('precision_delta', 0.0):+.2f}% |",
                f"| Chênh lệch Recall | {comp.get('recall_delta', 0.0):+.2f}% |",
                f"| Chênh lệch F1-Score | {comp.get('f1_delta', 0.0):+.2f}% |",
                f"| Số FP giảm được | {comp.get('fp_reduced', 0)} ({comp.get('fp_reduction_rate_pct', 0.0)}%) |",
                f"| Chênh lệch FN | {comp.get('fn_delta', 0):+d} |",
                "",
            ]
        )

    for mode_name, rep in (analysis.get("modes") or {}).items():
        lines.append(f"### Phân rã nguyên nhân sai số — `{mode_name}`")
        lines.append(
            f"- Tổng FP: **{rep.get('total_fp', 0)}** | Tổng FN: **{rep.get('total_fn', 0)}**"
        )
        fp_cats = rep.get("fp_by_category") or {}
        if fp_cats:
            lines.append("- **Nhóm nguyên nhân FP:** " + ", ".join(f"`{k}`: {v}" for k, v in fp_cats.items()))
        fn_cats = rep.get("fn_by_category") or {}
        if fn_cats:
            lines.append("- **Nhóm nguyên nhân FN:** " + ", ".join(f"`{k}`: {v}" for k, v in fn_cats.items()))
        lines.append("")

    return "\n".join(lines).strip() + "\n"
