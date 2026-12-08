# -*- coding: utf-8 -*-
"""
PER-ARTICLE LLM AUDIT RULE SYNTHESIZER, BALANCED MONTHLY HISTORY SAMPLER
& LIVE AGENTIC SKILL SYNC ENGINE (PHÚC, KHANG, LÂM - TUẦN 08)

- Tổng hợp luật kiểm toán mã nguồn & hướng dẫn vá lỗi riêng theo từng bài báo từ Local LLM,
  gỡ bỏ hoàn toàn khuôn mã mẫu tĩnh lệch công nghệ.
- Đóng gói và đồng bộ trực tiếp Bộ Kỹ Năng Tác Tử chuẩn (`SKILL.md`, `manifest.json`,
  `scripts/verify_threat.py`, `references/trust_score_breakdown.json`,
  `references/xai_audit_trail.json`, `references/c2_ip_indicators.txt`) vào dự án đang bảo vệ.
- Hỗ trợ lấy mẫu bài báo cân bằng theo từng tháng trong cửa sổ tùy chọn 1–60 tháng.
"""
import json
import re
import uuid
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

from src.core.local_llm_client import OllamaClient, check_ollama_health


def _parse_iso_or_rfc_date(raw_date: Optional[str]) -> Optional[datetime]:
    if not raw_date:
        return None
    s = str(raw_date).strip()
    if not s:
        return None
    # ISO 8601
    try:
        dt = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
    # RFC 2822 (RSS pubDate)
    try:
        dt = parsedate_to_datetime(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        pass
    # YYYY-MM-DD fallback
    m = re.search(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), tzinfo=timezone.utc)
        except Exception:
            return None
    return None


def sample_articles_balanced_by_month(
    articles: List[Dict[str, Any]],
    history_months: int = 12,
    limit: int = 30,
    reference_iso: Optional[str] = None,
) -> List[Dict[str, Any]]:
    """
    Lọc bài báo trong cửa sổ `history_months` (từ 1 đến 60 tháng) và lấy mẫu
    cân bằng vòng tròn theo từng tháng (`YYYY-MM`) để tránh dồn 100% vào tháng mới nhất.
    """
    clamped_months = max(1, min(60, int(history_months or 12)))
    ref_dt = _parse_iso_or_rfc_date(reference_iso) if reference_iso else datetime.now(timezone.utc)
    if ref_dt is None:
        ref_dt = datetime.now(timezone.utc)

    cutoff_dt = ref_dt - timedelta(days=clamped_months * 30 + 2)

    buckets: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    undated: List[Dict[str, Any]] = []

    for art in articles or []:
        dt = _parse_iso_or_rfc_date(art.get("published_date") or art.get("created_at"))
        if dt is None:
            undated.append(art)
            continue
        if dt < cutoff_dt:
            continue
        ym = dt.strftime("%Y-%m")
        buckets[ym].append(art)

    if not buckets:
        return undated[:limit]

    # Sắp xếp tháng mới nhất trước và lấy vòng tròn từng bài ở mỗi tháng
    sorted_months = sorted(buckets.keys(), reverse=True)
    selected: List[Dict[str, Any]] = []
    round_idx = 0
    while len(selected) < limit:
        added_this_round = False
        for ym in sorted_months:
            month_list = buckets[ym]
            if round_idx < len(month_list):
                selected.append(month_list[round_idx])
                added_this_round = True
                if len(selected) >= limit:
                    break
        if not added_this_round:
            break
        round_idx += 1

    if len(selected) < limit and undated:
        selected.extend(undated[: max(0, limit - len(selected))])

    return selected


def _build_deterministic_article_rule(
    analysis_result: Dict[str, Any],
    raw_content: str,
    project_languages: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """
    Tổng hợp luật kiểm toán dựa trực tiếp vào bằng chứng của bài báo khi Ollama offline.
    Không chèn đoạn mã minh họa tĩnh lệch công nghệ dự án.
    """
    title = str(analysis_result.get("title") or "CTI Threat Advisory").strip()
    cves = sorted({c.upper() for c in (analysis_result.get("cves") or [])})
    ips = list(analysis_result.get("ips") or [])
    domains = list(analysis_result.get("domains") or [])
    hashes = list(analysis_result.get("sha256") or []) + list(analysis_result.get("md5") or [])
    mitre = analysis_result.get("mitre_techniques") or []
    mitre_names = [f"{m.get('technique_id')}: {m.get('technique_name')}" for m in mitre if m.get("technique_id")]

    hay = f"{title}\n{raw_content or ''}".lower()
    target_langs = list(project_languages or [])

    rules: List[Dict[str, str]] = []
    remediation_steps: List[str] = []

    if any(k in hay for k in ("path traversal", "directory traversal", "../", "arbitrary file delet", "arbitrary file read")):
        rules.append(
            {
                "rule_name": f"Kiểm toán chống leo thư mục (Path Traversal) theo {cves[0] if cves else 'bài báo'}",
                "target_language": target_langs[0] if target_langs else "Project-Scoped",
                "dangerous_pattern": "Đầu vào người dùng nối trực tiếp vào hàm đọc/xóa tệp mà không chuẩn hóa đường dẫn gốc.",
                "remediation": "Chuẩn hóa đường dẫn thực (realpath/resolve) và kiểm tra nghiêm ngặt tiền tố nằm trong thư mục cho phép.",
            }
        )
        remediation_steps.append("Áp dụng kiểm tra biên đường dẫn chuẩn hóa trước mọi thao tác đọc, ghi hoặc xóa tệp.")

    if any(k in hay for k in ("command injection", "os command", "shell=true", "remote code execution", "rce")):
        rules.append(
            {
                "rule_name": f"Kiểm toán chống chèn lệnh hệ điều hành theo {cves[0] if cves else 'bài báo'}",
                "target_language": target_langs[0] if target_langs else "Project-Scoped",
                "dangerous_pattern": "Truyền chuỗi tham số chưa kiểm duyệt vào trình thông dịch shell (shell=True / exec / system).",
                "remediation": "Loại bỏ shell=True, truyền tham số dạng mảng tĩnh và kiểm tra danh sách trắng cho mọi đối số.",
            }
        )
        remediation_steps.append("Thay thế lời gọi shell trực tiếp bằng API truyền danh sách tham số an toàn không qua shell.")

    if any(k in hay for k in ("jwt", "jsonwebtoken", "token", "secret", "hardcoded", "credential", "auth bypass")):
        rules.append(
            {
                "rule_name": f"Kiểm toán xác thực & bảo vệ khóa bí mật theo {cves[0] if cves else 'bài báo'}",
                "target_language": target_langs[0] if target_langs else "Project-Scoped",
                "dangerous_pattern": "Lưu khóa/token dạng văn bản rõ hoặc chấp nhận thuật toán ký yếu/không xác định.",
                "remediation": "Nạp khóa bí mật từ biến môi trường, cố định thuật toán xác thực mạnh và nâng cấp thư viện auth.",
            }
        )
        remediation_steps.append("Rà soát loại bỏ khóa bí mật dạng văn bản rõ và siết chặt thuật toán kiểm tra token.")

    if cves:
        remediation_steps.append(f"Đối chiếu và nâng cấp phiên bản vá cho các mã lỗ hổng: {', '.join(cves)}.")
    if ips or domains or hashes:
        rules.append(
            {
                "rule_name": "Đối chiếu chỉ báo mạng & mã băm IOC từ bản tin",
                "target_language": "Runtime / Telemetry",
                "dangerous_pattern": (
                    f"Kết nối hoặc tệp tin khớp IOC bài báo "
                    f"(IP={len(ips)}, Domain={len(domains)}, Hash={len(hashes)})."
                ),
                "remediation": "Chạy scripts/verify_threat.py trên nhật ký và cách ly ngay các thực thể khớp Fail-Closed.",
            }
        )
        remediation_steps.append("Kích hoạt kiểm tra nhật ký & tường lửa chặn các IP/Domain C2 đã xác thực trong references/c2_ip_indicators.txt.")

    if not rules:
        rules.append(
            {
                "rule_name": f"Kiểm toán theo ngữ cảnh bản tin: {title[:70]}",
                "target_language": target_langs[0] if target_langs else "General",
                "dangerous_pattern": f"Hành vi tương ứng kỹ thuật {', '.join(mitre_names[:3]) or 'được mô tả trong bản tin'}.",
                "remediation": "Kiểm tra các điểm tiếp nhận dữ liệu đầu vào liên quan và áp dụng kiểm duyệt Fail-Closed.",
            }
        )

    return {
        "rule_id": f"RULE-{uuid.uuid4().hex[:8].upper()}",
        "title": title,
        "attack_type": title[:140],
        "exploit_mechanism": (
            analysis_result.get("executive_summary")
            or f"Cơ chế tấn công rút trích trực tiếp từ bản tin '{title}' ({', '.join(cves) or 'CTI Campaign'})."
        ),
        "affected_components": ", ".join(cves) if cves else "Thành phần đề cập trong bản tin CTI",
        "cves": cves,
        "code_audit_rules": rules,
        "remediation_steps": remediation_steps or ["Rà soát mã nguồn và nhật ký hệ thống theo chỉ dẫn trong SKILL.md."],
        "target_languages": target_langs or ["Multi-Stack"],
        "synthesis_mode": "deterministic_article_grounded",
        "llm_model": None,
    }


def synthesize_article_audit_rule(
    analysis_result: Dict[str, Any],
    raw_content: str,
    project_languages: Optional[List[str]] = None,
    llm_client: Optional[Any] = None,
    use_local_llm: bool = True,
) -> Dict[str, Any]:
    """
    Yêu cầu mô hình AI cục bộ tự tổng hợp luật kiểm toán mã nguồn & hướng dẫn vá lỗi
    riêng cho từng bài báo (loại bỏ khuôn mã mẫu tĩnh). Tự fallback minh bạch nếu Ollama offline.
    """
    fallback_rule = _build_deterministic_article_rule(analysis_result, raw_content, project_languages)
    if not use_local_llm and llm_client is None:
        return fallback_rule

    client = llm_client
    if client is None:
        health = check_ollama_health()
        if not health.get("online"):
            return fallback_rule
        client = OllamaClient()

    title = str(analysis_result.get("title") or "CTI Advisory")
    cves = analysis_result.get("cves") or []
    langs_str = ", ".join(project_languages) if project_languages else "project technologies mentioned in article"
    excerpt = (raw_content or "")[:2000]

    sys_prompt = (
        "You are a senior DevSecOps CTI rule synthesizer. Output STRICT JSON only with keys: "
        "attack_type (string), exploit_mechanism (string), affected_components (string), "
        "code_audit_rules (list of objects with rule_name, target_language, dangerous_pattern, remediation), "
        "remediation_steps (list of strings), target_languages (list of strings). "
        "Rules MUST be specific to this exact article and target stack; never emit unrelated boilerplate."
    )
    user_prompt = (
        f"Title: {title}\n"
        f"CVEs: {', '.join(cves) if cves else 'None'}\n"
        f"Target project languages: {langs_str}\n"
        f"Article excerpt:\n{excerpt}\n"
        "Return compact valid JSON."
    )

    try:
        parsed = client.chat_json(sys_prompt, user_prompt, temperature=0.0, num_predict=512)
        if isinstance(parsed, dict) and (parsed.get("code_audit_rules") or parsed.get("exploit_mechanism")):
            clean_rules = []
            for r in parsed.get("code_audit_rules") or []:
                if isinstance(r, dict) and r.get("rule_name"):
                    clean_rules.append(
                        {
                            "rule_name": str(r.get("rule_name", ""))[:180],
                            "target_language": str(r.get("target_language") or (project_languages[0] if project_languages else "General"))[:60],
                            "dangerous_pattern": str(r.get("dangerous_pattern", ""))[:300],
                            "remediation": str(r.get("remediation", ""))[:350],
                        }
                    )
            return {
                "rule_id": fallback_rule["rule_id"],
                "title": title,
                "attack_type": str(parsed.get("attack_type") or fallback_rule["attack_type"])[:220],
                "exploit_mechanism": str(parsed.get("exploit_mechanism") or fallback_rule["exploit_mechanism"])[:500],
                "affected_components": str(parsed.get("affected_components") or fallback_rule["affected_components"])[:250],
                "cves": fallback_rule["cves"],
                "code_audit_rules": clean_rules or fallback_rule["code_audit_rules"],
                "remediation_steps": [str(s)[:280] for s in (parsed.get("remediation_steps") or fallback_rule["remediation_steps"])][:8],
                "target_languages": [str(l)[:40] for l in (parsed.get("target_languages") or fallback_rule["target_languages"])][:8],
                "synthesis_mode": "local_llm_synthesized",
                "llm_model": getattr(client, "model", "ollama"),
            }
    except Exception:
        pass

    return fallback_rule


def _make_safe_slug(text: str) -> str:
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", (text or "cti-skill").lower()).strip("-")
    return (slug[:48].strip("-") or "cti-defense-skill")


def _render_living_skill_markdown(
    skill_obj: Dict[str, Any],
    trust_audit: Dict[str, Any],
    learned_rule: Dict[str, Any],
    stack_match: Optional[Dict[str, Any]] = None,
) -> str:
    """
    Sinh tệp SKILL.md chuẩn Agentic Skill chứa luật kiểm toán riêng cho bài báo,
    bảng điểm tin cậy 4 tiêu chí và hướng dẫn vá lỗi lọc đúng công nghệ dự án (không boilerplate tĩnh).
    """
    skill_name = skill_obj.get("skill_name", "cti_defense_skill")
    cves = learned_rule.get("cves") or skill_obj.get("iocs_embedded", {}).get("cves", [])
    trust_score = trust_audit.get("overall_trust_score", 0.0)
    trust_grade = trust_audit.get("trust_grade", "REVIEW_REQUIRED")
    alert_level = (stack_match or {}).get("alert_level", "INFO")
    alert_summary = (stack_match or {}).get("summary", "Đồng bộ kỹ năng phòng thủ chủ động.")

    rules_md_lines: List[str] = []
    for idx, rule in enumerate(learned_rule.get("code_audit_rules") or [], start=1):
        rules_md_lines.append(
            f"### Luật {idx}: {rule.get('rule_name', 'Audit Rule')}\n"
            f"- **Ngôn ngữ / Phạm vi:** `{rule.get('target_language', 'General')}`\n"
            f"- **Mẫu nguy hiểm cần rà soát:** {rule.get('dangerous_pattern', '')}\n"
            f"- **Hướng dẫn khắc phục:** {rule.get('remediation', '')}\n"
        )

    steps_md = "\n".join(f"{i}. {s}" for i, s in enumerate(learned_rule.get("remediation_steps") or [], start=1))

    criteria_lines = []
    for c in trust_audit.get("criteria") or []:
        criteria_lines.append(
            f"| {c.get('id')} | {c.get('name')} | {c.get('score')} | {c.get('explanation')} |"
        )
    criteria_table = "\n".join(criteria_lines) if criteria_lines else "| N/A | Chưa tính | 0 | -- |"

    return (
        f"---\n"
        f"name: {skill_name}\n"
        f"description: {json.dumps(skill_obj.get('description', ''), ensure_ascii=False)}\n"
        f"trust_score: {trust_score}\n"
        f"alert_level: {alert_level}\n"
        f"synthesis_mode: {learned_rule.get('synthesis_mode', 'deterministic_article_grounded')}\n"
        f"---\n\n"
        f"# Kỹ Năng Phòng Thủ Tác Tử: {learned_rule.get('attack_type', skill_name)}\n\n"
        f"- **Mức cảnh báo đối chiếu dự án:** `{alert_level}` — {alert_summary}\n"
        f"- **Điểm tin cậy giải trình (4 tiêu chí xAI):** **{trust_score} / 100** (`{trust_grade}`)\n"
        f"- **Thành phần ảnh hưởng:** {learned_rule.get('affected_components', 'N/A')}\n"
        f"- **CVE liên quan:** {', '.join(cves) if cves else 'Không có CVE công bố'}\n\n"
        f"## 1. Cơ chế khai thác rút trích từ bài báo\n"
        f"{learned_rule.get('exploit_mechanism', '')}\n\n"
        f"## 2. Luật kiểm toán mã nguồn riêng cho bài báo\n"
        f"{chr(10).join(rules_md_lines)}\n"
        f"## 3. Quy trình vá lỗi & đối chiếu (SOP)\n"
        f"{steps_md}\n\n"
        f"## 4. Bảng kiểm toán điểm tin cậy 4 tiêu chí xAI\n"
        f"| Tiêu chí | Mô tả | Điểm | Giải trình thực tế |\n"
        f"| :--- | :--- | :---: | :--- |\n"
        f"{criteria_table}\n\n"
        f"## 5. Công cụ thực thi & Tài liệu tham chiếu\n"
        f"- Chạy kiểm tra telemetry & IOC Fail-Closed: `python scripts/verify_threat.py`\n"
        f"- Chi tiết điểm tin cậy: `references/trust_score_breakdown.json`\n"
        f"- Vết trích dẫn nguyên văn xAI: `references/xai_audit_trail.json`\n"
        f"- Danh sách IP C2 đã lọc: `references/c2_ip_indicators.txt`\n"
    )


def sync_skill_package_to_project(
    target_path: Any,
    skill_obj: Dict[str, Any],
    trust_audit: Dict[str, Any],
    xai_audit: Dict[str, Any],
    learned_rule: Dict[str, Any],
    stack_match: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """
    Đồng bộ trực tiếp gói kỹ năng sống (SKILL.md, manifest.json, scripts/verify_threat.py,
    references/trust_score_breakdown.json, references/xai_audit_trail.json, references/c2_ip_indicators.txt)
    vào thư mục `<target_path>/defense_skills/<skill_slug>/`.
    """
    proj_root = Path(target_path).resolve()
    if not proj_root.exists() or not proj_root.is_dir():
        return {"synced": False, "error": f"Thư mục dự án không tồn tại: {proj_root}"}

    skill_slug = _make_safe_slug(skill_obj.get("skill_name") or learned_rule.get("rule_id") or "cti-skill")
    defense_root = (proj_root / "defense_skills").resolve()
    pkg_dir = (defense_root / skill_slug).resolve()

    # Bảo vệ chống Path Traversal nghiêm ngặt
    if not str(pkg_dir).startswith(str(defense_root)):
        return {"synced": False, "error": "Đường dẫn gói kỹ năng không hợp lệ (path traversal bị chặn)."}

    scripts_dir = pkg_dir / "scripts"
    refs_dir = pkg_dir / "references"
    scripts_dir.mkdir(parents=True, exist_ok=True)
    refs_dir.mkdir(parents=True, exist_ok=True)

    skill_md_content = _render_living_skill_markdown(
        skill_obj=skill_obj,
        trust_audit=trust_audit,
        learned_rule=learned_rule,
        stack_match=stack_match,
    )
    (pkg_dir / "SKILL.md").write_text(skill_md_content, encoding="utf-8")

    manifest_data = {
        "schema_version": "2.0",
        "skill_name": skill_obj.get("skill_name"),
        "skill_slug": skill_slug,
        "rule_id": learned_rule.get("rule_id"),
        "description": skill_obj.get("description"),
        "execution_status": skill_obj.get("execution_status", "SANDBOX_VERIFIED"),
        "ast_safe": bool(skill_obj.get("ast_safe", False)),
        "trust_score": trust_audit.get("overall_trust_score", 0.0),
        "trust_grade": trust_audit.get("trust_grade", "REVIEW_REQUIRED"),
        "alert_level": (stack_match or {}).get("alert_level", "NONE"),
        "match_tier": (stack_match or {}).get("match_tier", "NONE"),
        "target_languages": learned_rule.get("target_languages", []),
        "cves": learned_rule.get("cves", []),
        "synced_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }
    (pkg_dir / "manifest.json").write_text(json.dumps(manifest_data, ensure_ascii=False, indent=2), encoding="utf-8")

    exec_code = skill_obj.get("execution_code") or "# No executable skill code generated\n"
    (scripts_dir / "verify_threat.py").write_text(exec_code, encoding="utf-8")

    (refs_dir / "trust_score_breakdown.json").write_text(
        json.dumps(trust_audit, ensure_ascii=False, indent=2), encoding="utf-8"
    )
    (refs_dir / "xai_audit_trail.json").write_text(
        json.dumps(xai_audit, ensure_ascii=False, indent=2), encoding="utf-8"
    )

    ips = (skill_obj.get("iocs_embedded") or {}).get("ips") or []
    (refs_dir / "c2_ip_indicators.txt").write_text("\n".join(ips) + ("\n" if ips else ""), encoding="utf-8")

    return {
        "synced": True,
        "project_path": str(proj_root),
        "skill_dir": str(pkg_dir),
        "files_written": [
            "SKILL.md",
            "manifest.json",
            "scripts/verify_threat.py",
            "references/trust_score_breakdown.json",
            "references/xai_audit_trail.json",
            "references/c2_ip_indicators.txt",
        ],
        "trust_score": manifest_data["trust_score"],
        "alert_level": manifest_data["alert_level"],
    }
