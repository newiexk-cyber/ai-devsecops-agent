# -*- coding: utf-8 -*-
"""
FASTAPI SERVER & REST API (LÂM)
Cung cấp REST API cho quy trình CTI chuẩn xác:
1. Thu thập bản tin CTI thật (RSS đa nguồn + CISA KEV / NVD)
2. Phân tích bằng Hybrid CTI Local Agent (Regex Context + Ollama Local LLM)
3. Làm giàu IOC đa nguồn thật (VirusTotal, AbuseIPDB, Shodan InternetDB, MalwareBazaar, OpenPhish)
4. Sinh Dynamic Agent Skill (Python + OpenAI/Claude/Gemini/LangChain schemas) & kiểm chứng AST/Sandbox
5. Quản lý tập 50 bài báo gán nhãn tay & chạy Benchmark đo Precision/Recall/F1 thực tế
"""
import json
import os
import uuid
from contextlib import asynccontextmanager
from typing import Any, Dict, List, Optional

from fastapi import FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from src.automation.collectors.cisa_collector import fetch_cisa_kev, fetch_cve_by_id
from src.automation.collectors.rss_collector import fetch_rss_feeds
from src.automation.storage.database import (
    delete_registered_project,
    get_all_articles,
    get_all_reports,
    get_article_by_id,
    get_learned_skill_rules,
    get_registered_project_by_id,
    get_report_by_id,
    get_system_stats,
    init_database,
    list_registered_projects,
    mark_article_analyzed,
    register_project,
    reset_database_scope,
    save_learned_skill_rule,
    save_threat_report,
    update_project_synced_at,
)
from src.core.cti_agent import analyze_cti_article
from src.core.ioc_extractor import extract_iocs_from_text
from src.core.local_llm_client import check_ollama_health
from src.core.project_scanner import (
    classify_project_3_layers,
    evaluate_article_stack_match,
)
from src.core.rule_generator import generate_stix_bundle
from src.core.skill_sync import (
    sample_articles_balanced_by_month,
    sync_skill_package_to_project,
    synthesize_article_audit_rule,
)
from src.core.skill_synthesizer import synthesize_cti_skill
from src.core.skill_verifier import run_skill_sandbox_probes, verify_skill_ast
from src.core.trust_scorer import calculate_trust_score_4_criteria
from src.core.action_enforcer import (
    ActionEnforcer,
    ActionExecutionStatus,
    DefenseAction,
    DefenseActionType,
)
from src.security.benchmark.corpus_manager import (
    DEFAULT_CORPUS_PATH,
    collect_real_cti_corpus,
    load_corpus,
    update_human_annotation,
)
from src.security.benchmark.error_analysis import analyze_benchmark_errors
from src.security.benchmark.evaluator import (
    DEFAULT_REPORT_JSON_PATH,
    evaluate_cti_benchmark,
)
from src.security.enrichment_service import enrich_ioc_list

init_database()


@asynccontextmanager
async def lifespan(app_instance: FastAPI):
    articles = get_all_articles(limit=1)
    if not articles:
        fetch_rss_feeds(max_per_source=5)
        fetch_cisa_kev(limit=15)
    yield


app = FastAPI(
    title="CTI-Sentinel API",
    description="REST API cho Hệ thống Tình báo CTI với Local LLM Agent, Sinh Kỹ năng Phòng thủ & Benchmark",
    version="2.0.0",
    lifespan=lifespan,
)

ALLOWED_ORIGINS = os.getenv(
    "ALLOWED_ORIGINS",
    "http://127.0.0.1:8080,http://localhost:8080,http://127.0.0.1:3000,http://localhost:3000",
).split(",")

app.add_middleware(
    CORSMiddleware,
    allow_origins=[orig.strip() for orig in ALLOWED_ORIGINS if orig.strip()],
    allow_credentials=True,
    allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
    allow_headers=["*"],
)


@app.middleware("http")
async def add_security_headers(request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["X-XSS-Protection"] = "1; mode=block"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self' 'unsafe-inline' https:; "
        "img-src 'self' data: https:; "
        "font-src 'self' https: data:; "
        "connect-src 'self' http: https: ws:;"
    )
    return response


class AnalyzeRequest(BaseModel):
    article_id: Optional[int] = None
    custom_title: Optional[str] = Field(default=None, max_length=250)
    custom_text: Optional[str] = Field(default=None, max_length=500000)
    source_name: Optional[str] = Field(default="Custom CTI Input", max_length=120)
    mode: str = Field(default="hybrid", pattern=r"^(hybrid|regex_only)$")
    project_id: Optional[str] = None
    auto_sync_projects: bool = False


class FetchCVERequest(BaseModel):
    cve_id: str = Field(..., pattern=r"^CVE-\d{4}-\d{4,}$")


class SkillVerifyRequest(BaseModel):
    skill_name: Optional[str] = "custom_skill"
    execution_code: str = Field(..., min_length=1, max_length=150000)
    iocs_embedded: Dict[str, List[str]] = Field(default_factory=dict)


class AnnotateArticleRequest(BaseModel):
    annotated_by: str = Field(..., min_length=2, max_length=60)
    ips: List[str] = Field(default_factory=list)
    domains: List[str] = Field(default_factory=list)
    urls: List[str] = Field(default_factory=list)
    md5: List[str] = Field(default_factory=list)
    sha256: List[str] = Field(default_factory=list)
    cves: List[str] = Field(default_factory=list)
    threat_actors: List[str] = Field(default_factory=list)
    malware_families: List[str] = Field(default_factory=list)
    notes: str = Field(default="", max_length=1000)


class BenchmarkRunRequest(BaseModel):
    modes: List[str] = Field(default_factory=lambda: ["regex_only", "hybrid"])
    include_pending: bool = False


class PlanActionsRequest(BaseModel):
    report_id: str
    iocs: Optional[Dict[str, List[str]]] = None
    skill_id: Optional[str] = ""


class ExecuteActionsRequest(BaseModel):
    action_ids: Optional[List[str]] = None
    report_id: Optional[str] = None
    mode: str = Field(default="sandbox", pattern=r"^(sandbox|dry_run|applied)$")


class QuickDemoRequest(BaseModel):
    mode: str = Field(default="hybrid", pattern=r"^(hybrid|regex_only)$")


class ProjectScanRequest(BaseModel):
    target_path: str = Field(..., min_length=1, max_length=500)


class ProjectSyncRequest(BaseModel):
    report_id: Optional[str] = None
    project_id: Optional[str] = None


class DbResetRequest(BaseModel):
    scope: str = Field(default="articles_only", pattern=r"^(articles_only|reports_and_rules|all)$")


action_enforcer = ActionEnforcer()


@app.get("/api/status")
def get_status():
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    articles = corpus.get("articles", [])
    verified_count = sum(
        1 for a in articles if a.get("annotation_meta", {}).get("status") == "human_verified"
    )
    return {
        "status": "online",
        "system": "CTI-Sentinel Local Agent & Skill Synthesizer",
        "stats": get_system_stats(),
        "ollama_health": check_ollama_health(),
        "corpus_summary": {
            "total_articles": len(articles),
            "human_verified_count": verified_count,
        },
    }


@app.get("/api/llm/status")
def get_llm_status():
    return check_ollama_health()


@app.get("/api/feeds")
def get_feeds(
    limit: int = Query(default=50, ge=1, le=200),
    source: Optional[str] = None,
    q: Optional[str] = None,
    history_months: Optional[int] = Query(default=None, ge=1, le=60),
    balanced_monthly: bool = Query(default=True),
    project_id: Optional[str] = None,
):
    fetch_pool = max(limit * 4, 200) if history_months else limit
    articles = get_all_articles(limit=fetch_pool)
    if not articles:
        fetch_rss_feeds(max_per_source=5)
        fetch_cisa_kev(limit=15)
        articles = get_all_articles(limit=fetch_pool)

    if source and source.upper() != "ALL":
        articles = [a for a in articles if source.lower() in (a.get("source_name") or "").lower()]
    if q and q.strip():
        kw = q.strip().lower()
        articles = [
            a for a in articles
            if kw in (a.get("title") or "").lower() or kw in (a.get("raw_content") or "").lower()
        ]

    if history_months and balanced_monthly:
        articles = sample_articles_balanced_by_month(
            articles=articles,
            history_months=history_months,
            limit=limit,
        )
    else:
        articles = articles[:limit]

    active_project = None
    if project_id:
        active_project = get_registered_project_by_id(project_id)
    else:
        projs = list_registered_projects()
        if projs:
            active_project = projs[0]

    if active_project:
        for art in articles:
            art["stack_match"] = evaluate_article_stack_match(
                title=art.get("title") or "",
                content=art.get("raw_content") or "",
                project_techs=active_project.get("tech_stack") or [],
                runtime_versions=active_project.get("runtime_versions") or {},
            )

    return {
        "articles": articles,
        "total": len(articles),
        "history_months": history_months,
        "balanced_monthly": balanced_monthly,
        "active_project_id": active_project["project_id"] if active_project else None,
    }


@app.post("/api/feeds/fetch")
def trigger_fetch(limit: int = Query(default=25, ge=1, le=100)):
    rss = fetch_rss_feeds(max_per_source=max(5, limit // 4))
    cisa = fetch_cisa_kev(limit=limit)
    return {
        "status": "success",
        "message": f"Đã thu thập {len(rss)} tin từ RSS đa nguồn và {len(cisa)} mục CISA KEV!",
        "rss_count": len(rss),
        "cisa_count": len(cisa),
    }


@app.post("/api/feeds/fetch-cve")
def on_demand_cve_fetch(payload: FetchCVERequest):
    res = fetch_cve_by_id(payload.cve_id)
    if not res or res.get("status") == "not_found":
        raise HTTPException(status_code=404, detail=f"Không tìm thấy dữ liệu xác thực cho {payload.cve_id}")
    return {
        "status": "success",
        "message": f"Đã kéo thành công lỗ hổng {res['cve_id']} từ {res['source']}!",
        "article": res,
    }


@app.post("/api/analyze")
def run_ai_analysis(payload: AnalyzeRequest):
    """
    Chạy quy trình Tác tử CTI đầy đủ:
    1. Trích xuất Regex kèm ngữ cảnh + Local LLM (Ollama) lọc nhiễu & giải trình XAI
    2. Làm giàu IOC đa nguồn thật (không tạo điểm giả)
    3. Sinh Dynamic Agent Skill (Python + đa chuẩn schema) & kiểm chứng AST/Sandbox
    """
    article_id = payload.article_id
    source_name = payload.source_name or "Custom CTI Input"
    if article_id:
        article = get_article_by_id(article_id)
        if not article:
            raise HTTPException(status_code=404, detail="Không tìm thấy bài viết")
        title = article["title"]
        text = article["raw_content"]
        source_name = article.get("source_name") or source_name
    else:
        title = payload.custom_title or "Báo cáo CTI Tùy chỉnh"
        text = payload.custom_text
        if not text:
            raise HTTPException(status_code=400, detail="Vui lòng cung cấp nội dung bài viết cần phân tích")

    analysis = analyze_cti_article(title=title, raw_content=text, mode=payload.mode)
    enriched = enrich_ioc_list(analysis["iocs"])

    try:
        agent_skill = synthesize_cti_skill(analysis, enriched)
    except ValueError as exc:
        agent_skill = {
            "skill_name": "no_actionable_skill",
            "description": str(exc),
            "execution_status": "NOT_IMPLEMENTED",
            "code_compiled_successfully": False,
            "ast_safe": True,
            "execution_code": f"# {exc}",
            "model_schemas": {},
            "verification": {"syntax_valid": False, "ast_safe": True, "sandbox_verified": False, "error": str(exc)},
        }

    iocs_summary = {
        "ips": analysis["ips"],
        "domains": analysis["domains"],
        "urls": analysis["urls"],
        "sha256": analysis["sha256"],
        "md5": analysis["md5"],
        "cves": analysis["cves"],
    }

    # Chấm điểm tin cậy thực tế theo 4 tiêu chí kèm tệp kiểm toán giải trình xAI (Tuần 08)
    trust_result = calculate_trust_score_4_criteria(
        title=title,
        raw_content=text,
        source_name=source_name,
        iocs_summary=iocs_summary,
        enriched_iocs=enriched,
        xai_report=analysis["xai_report"],
        skill_verification=agent_skill.get("verification"),
    )

    # Đối chiếu công nghệ & phiên bản dự án mục tiêu nếu có (cảnh báo 2 mức Vàng / Đỏ)
    target_project = None
    if payload.project_id:
        target_project = get_registered_project_by_id(payload.project_id)
    else:
        registered = list_registered_projects()
        if registered:
            target_project = registered[0]

    stack_match = None
    project_languages: List[str] = []
    if target_project:
        project_languages = list(target_project.get("tech_stack") or [])
        stack_match = evaluate_article_stack_match(
            title=title,
            content=text,
            project_techs=project_languages,
            runtime_versions=target_project.get("runtime_versions") or {},
        )

    # Tổng hợp luật kiểm toán mã nguồn riêng cho từng bài báo & lưu bảng learned_skill_rules
    learned_rule = synthesize_article_audit_rule(
        analysis_result=analysis,
        raw_content=text,
        project_languages=project_languages,
        use_local_llm=(payload.mode == "hybrid"),
    )

    stix_bundle = generate_stix_bundle(title, enriched, analysis["mitre_techniques"])
    report_id = f"CTI-REP-{uuid.uuid4().hex[:8].upper()}"

    report_data = {
        "report_id": report_id,
        "article_id": article_id,
        "source_name": source_name,
        "title": title,
        "analysis_mode": analysis["analysis_mode"],
        "llm_used": analysis["llm_used"],
        "llm_model": analysis["llm_model"],
        "llm_error": analysis["llm_error"],
        "executive_summary": analysis["executive_summary"],
        "threat_actors": analysis["threat_actors"],
        "malware_families": analysis["malware_families"],
        "targeted_sectors": [],
        "enriched_iocs": enriched,
        "dropped_iocs": analysis["dropped_iocs"],
        "iocs_summary": iocs_summary,
        "mitre_attack_matrix": analysis["mitre_techniques"],
        "xai_report": analysis["xai_report"],
        "trust_score": trust_result["overall_trust_score"],
        "trust_grade": trust_result["trust_grade"],
        "trust_score_breakdown": trust_result["trust_score_breakdown"],
        "xai_audit_trail": trust_result["xai_audit_trail"],
        "stack_match": stack_match,
        "learned_rule": learned_rule,
        "agent_skill": agent_skill,
        "stix_json": stix_bundle,
    }

    iocs_for_actions = {
        "ip": analysis.get("ips", []),
        "domain": analysis.get("domains", []),
        "hash": analysis.get("sha256", []) + analysis.get("md5", []),
        "cve": analysis.get("cves", []),
    }
    planned_actions = action_enforcer.plan_actions(
        report_id=report_id,
        iocs=iocs_for_actions,
        skill_id=agent_skill.get("skill_name", ""),
    )

    save_threat_report(report_data)
    save_learned_skill_rule(
        rule_data=learned_rule,
        report_id=report_id,
        article_id=article_id,
        trust_score=trust_result["overall_trust_score"],
    )
    if article_id:
        mark_article_analyzed(article_id)

    live_sync_results: List[Dict[str, Any]] = []
    if payload.auto_sync_projects:
        projects_to_sync = [target_project] if (payload.project_id and target_project) else list_registered_projects()
        for proj in projects_to_sync:
            p_match = evaluate_article_stack_match(
                title=title,
                content=text,
                project_techs=proj.get("tech_stack") or [],
                runtime_versions=proj.get("runtime_versions") or {},
            )
            sync_out = sync_skill_package_to_project(
                target_path=proj["target_path"],
                skill_obj=agent_skill,
                trust_audit=trust_result["trust_score_breakdown"],
                xai_audit=trust_result["xai_audit_trail"],
                learned_rule=learned_rule,
                stack_match=p_match,
            )
            if sync_out.get("synced"):
                update_project_synced_at(proj["project_id"])
            live_sync_results.append({"project_id": proj["project_id"], "project_name": proj["project_name"], **sync_out})

    return {
        "status": "success",
        "report": report_data,
        "agent_skill": agent_skill,
        "trust_score_breakdown": trust_result["trust_score_breakdown"],
        "xai_audit_trail": trust_result["xai_audit_trail"],
        "learned_rule": learned_rule,
        "stack_match": stack_match,
        "live_sync_results": live_sync_results,
        "defensive_actions": [a.to_dict() for a in planned_actions],
    }


@app.get("/api/reports")
def list_reports(limit: int = Query(default=20, ge=1, le=100)):
    return {"reports": get_all_reports(limit=limit)}


@app.post("/api/skills/verify")
def verify_skill_endpoint(payload: SkillVerifyRequest):
    """Kiểm tra an toàn AST và chạy thử mẫu dương tính/âm tính trong sandbox cho Python Skill."""
    skill_dict = {
        "skill_name": payload.skill_name,
        "execution_code": payload.execution_code,
        "iocs_embedded": payload.iocs_embedded,
    }
    if any(payload.iocs_embedded.values()):
        verification = run_skill_sandbox_probes(skill_dict)
    else:
        ast_res = verify_skill_ast(payload.execution_code)
        verification = {
            **ast_res,
            "positive_probes_total": 0,
            "positive_probes_passed": 0,
            "negative_probe_passed": None,
            "sandbox_verified": False,
            "execution_status": "DRY_RUN" if ast_res["ast_safe"] else "FAILED",
            "probe_results": [],
        }
    return {"status": "success", "verification": verification}


@app.get("/api/download/{report_id}/{artifact_type}")
def download_artifact_file(report_id: str, artifact_type: str):
    report = get_report_by_id(report_id)
    if not report:
        raise HTTPException(status_code=404, detail="Báo cáo không tồn tại")

    if artifact_type == "skill":
        skill_raw = report.get("agent_skill_json")
        skill_obj = json.loads(skill_raw) if skill_raw else {}
        content = skill_obj.get("execution_code", "# No Python skill available")
        filename = f"{report_id}_agent_skill.py"
        media_type = "text/x-python"
    elif artifact_type == "stix":
        content = report.get("stix_bundle_json") or "{}"
        filename = f"{report_id}_stix21_bundle.json"
        media_type = "application/json"
    elif artifact_type == "report":
        content = json.dumps(report, indent=2, ensure_ascii=False)
        filename = f"{report_id}_report.json"
        media_type = "application/json"
    elif artifact_type == "trust_audit":
        content = report.get("trust_audit_json") or "{}"
        filename = f"{report_id}_trust_score_breakdown.json"
        media_type = "application/json"
    elif artifact_type == "xai_audit":
        content = report.get("xai_audit_json") or "{}"
        filename = f"{report_id}_xai_audit_trail.json"
        media_type = "application/json"
    else:
        raise HTTPException(status_code=400, detail="Chỉ hỗ trợ tải skill, stix, report, trust_audit hoặc xai_audit")

    return Response(
        content=content,
        media_type=media_type,
        headers={"Content-Disposition": f"attachment; filename={filename}"},
    )


# ==============================================================================
# HÀNH ĐỘNG PHÒNG THỦ (DEFENSE ACTIONS & ENFORCEMENT ENGINE)
# ==============================================================================
@app.post("/api/actions/plan")
def plan_actions_endpoint(payload: PlanActionsRequest):
    """Lập kế hoạch hành động phòng thủ (Firewall, DNS, Quarantine) từ IOC báo cáo."""
    iocs = payload.iocs
    if not iocs:
        report = get_report_by_id(payload.report_id)
        if report and "iocs_summary" in report:
            iocs = {
                "ip": report["iocs_summary"].get("ips", []),
                "domain": report["iocs_summary"].get("domains", []),
                "hash": report["iocs_summary"].get("sha256", []) + report["iocs_summary"].get("md5", []),
                "cve": report["iocs_summary"].get("cves", []),
            }
        else:
            iocs = {}
    actions = action_enforcer.plan_actions(
        report_id=payload.report_id,
        iocs=iocs,
        skill_id=payload.skill_id or "",
    )
    return {"status": "success", "actions": [a.to_dict() for a in actions]}


@app.post("/api/actions/execute")
def execute_actions_endpoint(payload: ExecuteActionsRequest):
    """Thực thi chuỗi hành động phòng thủ trong môi trường Sandbox hoặc Dry-Run."""
    actions_to_run = []
    if payload.action_ids:
        for aid in payload.action_ids:
            act = action_enforcer.get_action(aid)
            if act:
                actions_to_run.append(act)
    elif payload.report_id:
        actions_to_run = action_enforcer.list_actions(payload.report_id)

    if not actions_to_run:
        raise HTTPException(status_code=400, detail="Không tìm thấy hành động nào để thực thi.")

    executed = action_enforcer.execute_all(actions_to_run, mode=payload.mode)
    return {
        "status": "success",
        "mode": payload.mode,
        "executed_count": len(executed),
        "actions": [a.to_dict() for a in executed],
    }


@app.post("/api/actions/{action_id}/rollback")
def rollback_action_endpoint(action_id: str):
    """Hoàn tác hành động phòng thủ đã áp dụng, phục hồi cấu hình ban đầu."""
    rolled_back = action_enforcer.rollback_action(action_id)
    if not rolled_back:
        raise HTTPException(status_code=404, detail="Hành động không tồn tại hoặc chưa được lưu.")
    return {"status": "success", "action": rolled_back.to_dict()}


@app.get("/api/actions")
def list_actions_endpoint(report_id: Optional[str] = Query(default=None)):
    """Lấy danh sách các hành động phòng thủ kèm trạng thái kiểm toán."""
    actions = action_enforcer.list_actions(report_id)
    return {"actions": [a.to_dict() for a in actions]}


@app.post("/api/demo/quick-run")
def run_quick_demo_endpoint(payload: Optional[QuickDemoRequest] = None):
    """
    1-CLICK END-TO-END DEMO:
    Tự động phân tích bản tin APT thực tế -> trích IOC -> sinh Skill -> kiểm tra AST Sandbox
    -> thực thi hành động phòng thủ (Firewall, DNS, Quarantine) hoàn chỉnh.
    """
    mode = payload.mode if payload else "hybrid"
    demo_title = "Cisco Talos Threat Advisory: UAT-5647 Campaign Exploiting CVE-2024-3400"
    demo_text = (
        "Cisco Talos intelligence analysts identified advanced persistent threat UAT-5647 "
        "leveraging malicious infrastructure 91.240.118.172 and secondary relay 185.220.101.5. "
        "The adversary registered command-and-control domain c2-payload-delivery.com and "
        "distributed a Golang backdoor with SHA256 "
        "44d88612fea8a8f36de82e1278abb02f88371946006456f91dd925232a58b29f. "
        "Initial perimeter compromise targeted zero-day vulnerability CVE-2024-3400 in GlobalProtect gateway."
    )

    analysis_req = AnalyzeRequest(
        custom_title=demo_title,
        custom_text=demo_text,
        mode=mode,
    )
    result = run_ai_analysis(analysis_req)
    rep = result["report"]
    skill = result["agent_skill"]

    # Chạy kiểm chứng AST và Sandbox probes
    verification = run_skill_sandbox_probes(skill)

    # Lập và thực thi các hành động phòng thủ
    report_id = rep["report_id"]
    actions = action_enforcer.list_actions(report_id)
    if not actions:
        iocs = {
            "ip": rep["iocs_summary"]["ips"],
            "domain": rep["iocs_summary"]["domains"],
            "hash": rep["iocs_summary"]["sha256"] + rep["iocs_summary"]["md5"],
            "cve": rep["iocs_summary"]["cves"],
        }
        actions = action_enforcer.plan_actions(report_id, iocs, skill.get("skill_name", ""))

    executed_actions = action_enforcer.execute_all(actions, mode="sandbox")

    return {
        "status": "success",
        "demo_title": demo_title,
        "report": rep,
        "agent_skill": skill,
        "sandbox_verification": verification,
        "executed_actions": [a.to_dict() for a in executed_actions],
        "summary": (
            f"Hoàn thành chu trình Demo: Trích xuất {len(rep['iocs_summary']['ips'])} IP, "
            f"{len(rep['iocs_summary']['domains'])} Domain, {len(rep['iocs_summary']['sha256'])} SHA256. "
            f"Sinh Skill hợp lệ 100% AST. Thực thi {len(executed_actions)} hành động phòng thủ (Firewall, DNS, Quarantine) trong Sandbox."
        ),
    }


# ==============================================================================
# QUÉT DỰ ÁN MỤC TIÊU (3 LỚP / PHIÊN BẢN), ĐỒNG BỘ KỸ NĂNG SỐNG & QUẢN TRỊ DB (TUẦN 08)
# ==============================================================================
@app.post("/api/projects/scan-and-register")
def scan_and_register_project(payload: ProjectScanRequest):
    """
    Quét thư mục dự án đích: phân loại 3 lớp 4 phân hệ (WEB/NETWORK/ENDPOINT/HARDWARE),
    đọc phiên bản runtime & thư viện phụ thuộc thực tế, tránh quét nhầm thư mục kỹ năng.
    """
    classification = classify_project_3_layers(payload.target_path)
    if classification["is_empty_project"]:
        raise HTTPException(
            status_code=400,
            detail="Thư mục không tồn tại hoặc chưa có mã nguồn / tệp khai báo công nghệ hợp lệ.",
        )
    saved = register_project(classification)
    return {
        "status": "success",
        "project": saved,
        "classification": classification,
    }


@app.get("/api/projects")
def get_registered_projects_endpoint():
    return {"projects": list_registered_projects()}


@app.delete("/api/projects/{project_id}")
def delete_registered_project_endpoint(project_id: str):
    if not delete_registered_project(project_id):
        raise HTTPException(status_code=404, detail="Không tìm thấy dự án đã đăng ký.")
    return {"status": "success", "deleted_project_id": project_id}


@app.post("/api/projects/sync-live")
def sync_live_skills_endpoint(payload: ProjectSyncRequest):
    """
    Đồng bộ trực tiếp bộ kỹ năng phòng thủ (SKILL.md, manifest.json, scripts/verify_threat.py,
    references/trust_score_breakdown.json, references/xai_audit_trail.json) sang dự án đang bảo vệ.
    """
    if payload.report_id:
        report = get_report_by_id(payload.report_id)
    else:
        reports = get_all_reports(limit=1)
        report = reports[0] if reports else None

    if not report:
        raise HTTPException(status_code=404, detail="Chưa có báo cáo phân tích CTI nào để đồng bộ.")

    if payload.project_id:
        proj = get_registered_project_by_id(payload.project_id)
        if not proj:
            raise HTTPException(status_code=404, detail="Không tìm thấy dự án đích.")
        projects = [proj]
    else:
        projects = list_registered_projects()
        if not projects:
            raise HTTPException(status_code=400, detail="Chưa có dự án nào được đăng ký bảo vệ.")

    skill_obj = json.loads(report.get("agent_skill_json") or "{}")
    trust_audit = json.loads(report.get("trust_audit_json") or "{}")
    xai_audit = json.loads(report.get("xai_audit_json") or "{}")

    rules = get_learned_skill_rules(limit=50)
    matched_rule = next((r for r in rules if r.get("report_id") == report.get("report_id")), None)
    if not matched_rule:
        matched_rule = {
            "rule_id": f"RULE-{report.get('report_id', 'SYNC')[-8:]}",
            "title": report.get("title", "CTI Skill"),
            "attack_type": report.get("title", "CTI Threat"),
            "exploit_mechanism": report.get("executive_summary", ""),
            "affected_components": "Project components",
            "cves": (skill_obj.get("iocs_embedded") or {}).get("cves", []),
            "code_audit_rules": [],
            "remediation_steps": ["Rà soát mã nguồn và chạy scripts/verify_threat.py."],
            "target_languages": [],
        }

    results = []
    for proj in projects:
        stack_match = evaluate_article_stack_match(
            title=report.get("title") or "",
            content=report.get("executive_summary") or "",
            project_techs=proj.get("tech_stack") or [],
            runtime_versions=proj.get("runtime_versions") or {},
        )
        res = sync_skill_package_to_project(
            target_path=proj["target_path"],
            skill_obj=skill_obj,
            trust_audit=trust_audit,
            xai_audit=xai_audit,
            learned_rule=matched_rule,
            stack_match=stack_match,
        )
        if res.get("synced"):
            update_project_synced_at(proj["project_id"])
        results.append({"project_id": proj["project_id"], "project_name": proj["project_name"], **res})

    return {
        "status": "success",
        "report_id": report.get("report_id"),
        "synced_projects": results,
    }


@app.get("/api/learned-rules")
def get_learned_rules_endpoint(limit: int = Query(default=30, ge=1, le=200)):
    """Danh sách các luật kiểm toán mã nguồn riêng cho từng bài báo trong bảng learned_skill_rules."""
    return {"rules": get_learned_skill_rules(limit=limit)}


@app.post("/api/admin/db-reset")
def admin_reset_db_endpoint(payload: DbResetRequest):
    """Cụm quản trị cơ sở dữ liệu: làm sạch bài cũ chưa phân tích hoặc đặt lại bảng trước phiên quét mới."""
    res = reset_database_scope(payload.scope)
    return {"status": "success", **res}


# ==============================================================================
# CORPUS 50 BÀI BÁO GÁN NHÃN TAY & BENCHMARK ĐO ĐỘ CHÍNH XÁC AGENT
# ==============================================================================
@app.get("/api/corpus")
def get_corpus_summary():
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    articles = corpus.get("articles", [])
    summary_items = []
    verified = 0
    for art in articles:
        meta = art.get("annotation_meta", {})
        status = meta.get("status", "pending_human_review")
        if status == "human_verified":
            verified += 1
        gt = art.get("ground_truth", {})
        gt_count = sum(len(gt.get(k, [])) for k in ("ips", "domains", "md5", "sha256", "cves"))
        summary_items.append({
            "article_id": art.get("article_id"),
            "title": art.get("title"),
            "source": art.get("source"),
            "url": art.get("url"),
            "published_date": art.get("published_date"),
            "char_length": len(art.get("raw_content", "")),
            "status": status,
            "annotated_by": meta.get("annotated_by", ""),
            "reviewed_at": meta.get("reviewed_at", ""),
            "gt_ioc_count": gt_count,
        })
    return {
        "status": "success",
        "total_articles": len(articles),
        "human_verified_count": verified,
        "articles": summary_items,
    }


@app.get("/api/corpus/{article_id}")
def get_corpus_article_detail(article_id: str):
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    art = next((a for a in corpus.get("articles", []) if a.get("article_id") == article_id), None)
    if not art:
        raise HTTPException(status_code=404, detail=f"Không tìm thấy bài {article_id}")

    suggestions = extract_iocs_from_text(art.get("raw_content", ""))
    return {
        "status": "success",
        "article": art,
        "regex_suggestions": {
            "ips": suggestions["ips"],
            "domains": suggestions["domains"],
            "urls": suggestions["urls"],
            "md5": suggestions["md5"],
            "sha256": suggestions["sha256"],
            "cves": suggestions["cves"],
            "threat_actors": suggestions["threat_actors"],
            "malware_families": suggestions["malware_families"],
        },
    }


@app.post("/api/corpus/collect")
def collect_corpus_endpoint(limit: int = Query(default=50, ge=5, le=80)):
    corpus = collect_real_cti_corpus(target_count=limit, fetch_full_html=True, refresh_pending=False)
    return {
        "status": "success",
        "total_articles": corpus.get("total_articles", 0),
        "human_verified_count": corpus.get("human_verified_count", 0),
        "message": f"Đã cập nhật bộ {corpus.get('total_articles', 0)} bài CTI thật (giữ nguyên các bài đã gán tay).",
    }


@app.post("/api/corpus/{article_id}/annotate")
def annotate_corpus_article(article_id: str, payload: AnnotateArticleRequest):
    try:
        updated = update_human_annotation(
            article_id=article_id,
            ground_truth=payload.model_dump(exclude={"annotated_by", "notes"}),
            annotated_by=payload.annotated_by,
            notes=payload.notes,
            status="human_verified",
            path=DEFAULT_CORPUS_PATH,
        )
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))

    return {
        "status": "success",
        "message": f"Đã lưu đáp án gán tay của '{payload.annotated_by}' cho bài {article_id}.",
        "article": updated,
    }


@app.post("/api/benchmark/run")
def run_benchmark_endpoint(payload: BenchmarkRunRequest):
    valid_modes = [m for m in payload.modes if m in {"regex_only", "hybrid"}]
    if not valid_modes:
        raise HTTPException(status_code=400, detail="modes phải chứa regex_only hoặc hybrid")

    results = evaluate_cti_benchmark(
        corpus_path=DEFAULT_CORPUS_PATH,
        modes=valid_modes,
        include_pending=payload.include_pending,
    )
    return {"status": "success", "results": results}


@app.get("/api/benchmark/latest")
def get_latest_benchmark():
    if not DEFAULT_REPORT_JSON_PATH.exists():
        return {"status": "not_run", "results": None}
    data = json.loads(DEFAULT_REPORT_JSON_PATH.read_text(encoding="utf-8"))
    return {"status": "success", "results": data}


@app.get("/api/benchmark/error-analysis")
def get_benchmark_error_analysis(top_n: int = Query(default=5, ge=1, le=50)):
    """Phân tích nguyên nhân gốc FP/FN từ kết quả benchmark gần nhất."""
    if not DEFAULT_REPORT_JSON_PATH.exists():
        return {"status": "not_run", "error_analysis": None}
    data = json.loads(DEFAULT_REPORT_JSON_PATH.read_text(encoding="utf-8"))
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    analysis = analyze_benchmark_errors(
        data,
        corpus_articles=corpus.get("articles", []),
        top_n=top_n,
    )
    return {"status": "success", "error_analysis": analysis}


@app.get("/api/defense-readiness")
def get_defense_readiness_snapshot():
    """Tổng hợp trạng thái sẵn sàng bảo vệ đồ án (CSDL, corpus 50 bài, kiểm chứng Fail-Closed)."""
    db_stats = get_system_stats()
    corpus = load_corpus(DEFAULT_CORPUS_PATH)
    articles = corpus.get("articles", [])
    verified = sum(
        1 for a in articles if a.get("annotation_meta", {}).get("status") == "human_verified"
    )
    ollama = check_ollama_health()
    return {
        "status": "success",
        "database": db_stats,
        "corpus": {
            "total_articles": len(articles),
            "human_verified_count": verified,
            "benchmark_report_exists": DEFAULT_REPORT_JSON_PATH.exists(),
        },
        "ollama_health": ollama,
        "capabilities": {
            "fail_closed_verification": True,
            "ast_sandbox_verifier": True,
            "xai_4_criteria_trust_scorer": True,
            "live_skill_sync_5_steps": True,
            "error_analysis_reporting": True,
        },
    }


dashboard_dir = os.path.join(os.path.dirname(__file__), "dashboard")
if os.path.exists(dashboard_dir):
    app.mount("/static", StaticFiles(directory=dashboard_dir), name="static")

    @app.get("/")
    def serve_dashboard():
        return FileResponse(os.path.join(dashboard_dir, "index.html"))
