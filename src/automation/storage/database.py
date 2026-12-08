# -*- coding: utf-8 -*-
"""
DATABASE PERSISTENCE & CACHING LAYER
Quản lý cơ sở dữ liệu SQLite: Lưu trữ bài viết thô, bộ đệm danh tiếng IOC và báo cáo tình báo đã phân tích.
"""
import sqlite3
import json
import hashlib
import os
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional

DB_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(__file__)))), "data")
DB_PATH = os.path.join(DB_DIR, "cti_sentinel.db")

def get_db_connection() -> sqlite3.Connection:
    os.makedirs(DB_DIR, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=5.0)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA foreign_keys=ON;")
    conn.execute("PRAGMA busy_timeout=5000;")
    return conn

def init_database():
    """Khởi tạo các bảng cơ sở dữ liệu nếu chưa tồn tại kèm migration an toàn"""
    conn = get_db_connection()
    cursor = conn.cursor()
    
    # 1. Bảng lưu trữ bài viết thô (Lâm)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS raw_threat_articles (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        source_id TEXT UNIQUE,
        source_name TEXT NOT NULL,
        source_url TEXT NOT NULL,
        url_hash TEXT UNIQUE NOT NULL,
        title TEXT NOT NULL,
        raw_content TEXT NOT NULL,
        published_date TEXT,
        is_analyzed INTEGER DEFAULT 0,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)
    
    # 2. Bảng bộ đệm danh tiếng IOC (Khang - Caching VirusTotal / AbuseIPDB)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS ioc_reputation_cache (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        ioc_type TEXT NOT NULL,
        ioc_value TEXT NOT NULL,
        is_malicious INTEGER NOT NULL,
        reputation_score INTEGER NOT NULL,
        enrichment_source TEXT NOT NULL,
        is_verified INTEGER DEFAULT 0,
        is_demo INTEGER DEFAULT 0,
        details_json TEXT,
        updated_at TEXT DEFAULT CURRENT_TIMESTAMP,
        UNIQUE(ioc_type, ioc_value)
    );
    """)

    # Migration kiểm tra các cột mới nếu đã tạo bảng trước đó
    try:
        cursor.execute("ALTER TABLE ioc_reputation_cache ADD COLUMN is_verified INTEGER DEFAULT 0")
    except Exception:
        pass
    try:
        cursor.execute("ALTER TABLE ioc_reputation_cache ADD COLUMN is_demo INTEGER DEFAULT 0")
    except Exception:
        pass
    
    # 3. Bảng lưu báo cáo tình báo và kỹ năng phòng thủ đã sinh (Phúc)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS threat_reports (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        report_id TEXT UNIQUE NOT NULL,
        article_id INTEGER,
        title TEXT NOT NULL,
        executive_summary TEXT,
        threat_actors TEXT,
        targeted_sectors TEXT,
        extracted_iocs_json TEXT,
        mitre_matrix_json TEXT,
        sigma_rule TEXT,
        yara_rule TEXT,
        firewall_blocklist TEXT,
        stix_bundle_json TEXT,
        agent_skill_json TEXT,
        analysis_mode TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP,
        FOREIGN KEY (article_id) REFERENCES raw_threat_articles(id)
    );
    """)

    for migration_sql in (
        "ALTER TABLE threat_reports ADD COLUMN agent_skill_json TEXT",
        "ALTER TABLE threat_reports ADD COLUMN analysis_mode TEXT",
        "ALTER TABLE threat_reports ADD COLUMN trust_score REAL DEFAULT 0",
        "ALTER TABLE threat_reports ADD COLUMN trust_audit_json TEXT",
        "ALTER TABLE threat_reports ADD COLUMN xai_audit_json TEXT",
    ):
        try:
            cursor.execute(migration_sql)
        except Exception:
            pass

    # 4. Bảng lưu trữ luật kiểm toán riêng theo từng bài báo từ Local LLM (Khang & Phúc - Tuần 08)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS learned_skill_rules (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        rule_id TEXT UNIQUE NOT NULL,
        report_id TEXT,
        article_id INTEGER,
        title TEXT NOT NULL,
        attack_type TEXT,
        affected_components TEXT,
        cves_json TEXT,
        code_audit_rules_json TEXT,
        remediation_steps_json TEXT,
        target_languages_json TEXT,
        trust_score REAL DEFAULT 0,
        synthesis_mode TEXT,
        llm_model TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)

    # 5. Bảng lưu các dự án đang được bảo vệ để đồng bộ kỹ năng sống (Phúc & Lâm - Tuần 08)
    cursor.execute("""
    CREATE TABLE IF NOT EXISTS registered_projects (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        project_id TEXT UNIQUE NOT NULL,
        project_name TEXT NOT NULL,
        target_path TEXT UNIQUE NOT NULL,
        subsystems_json TEXT,
        tech_stack_json TEXT,
        runtime_versions_json TEXT,
        last_synced_at TEXT,
        created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    """)

    conn.commit()
    conn.close()

def save_raw_article(source_name: str, source_url: str, title: str, raw_content: str, published_date: Optional[str] = None) -> Optional[int]:
    """Lưu bài viết thô với cơ chế khử trùng lặp qua MD5 của URL"""
    url_hash = hashlib.md5(source_url.strip().encode("utf-8")).hexdigest()
    source_id = f"{source_name.lower()}-{url_hash[:8]}"
    
    conn = get_db_connection()
    cursor = conn.cursor()
    try:
        cursor.execute("""
        INSERT INTO raw_threat_articles (source_id, source_name, source_url, url_hash, title, raw_content, published_date)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """, (source_id, source_name, source_url, url_hash, title, raw_content, published_date or datetime.utcnow().isoformat()))
        conn.commit()
        article_id = cursor.lastrowid
        return article_id
    except sqlite3.IntegrityError:
        # Bài viết đã tồn tại (khử trùng lặp thành công)
        cursor.execute("SELECT id FROM raw_threat_articles WHERE url_hash = ?", (url_hash,))
        row = cursor.fetchone()
        return row["id"] if row else None
    finally:
        conn.close()

def get_all_articles(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    SELECT id, source_id, source_name, source_url, title, raw_content, published_date, is_analyzed, created_at
    FROM raw_threat_articles
    ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    articles = [dict(row) for row in rows]
    conn.close()
    return articles

def get_article_by_id(article_id: int) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM raw_threat_articles WHERE id = ?", (article_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def mark_article_analyzed(article_id: int):
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("UPDATE raw_threat_articles SET is_analyzed = 1 WHERE id = ?", (article_id,))
    conn.commit()
    conn.close()

def save_threat_report(report_data: Dict[str, Any]) -> int:
    conn = get_db_connection()
    cursor = conn.cursor()
    trust_breakdown = report_data.get("trust_score_breakdown") or {}
    xai_audit = report_data.get("xai_audit_trail") or {}
    trust_score = float(report_data.get("trust_score") or trust_breakdown.get("overall_trust_score") or 0.0)
    cursor.execute("""
    INSERT INTO threat_reports (
        report_id, article_id, title, executive_summary, threat_actors, targeted_sectors,
        extracted_iocs_json, mitre_matrix_json, sigma_rule, yara_rule, firewall_blocklist,
        stix_bundle_json, agent_skill_json, analysis_mode, trust_score, trust_audit_json, xai_audit_json
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        report_data.get("report_id"),
        report_data.get("article_id"),
        report_data.get("title"),
        report_data.get("executive_summary"),
        json.dumps(report_data.get("threat_actors", []), ensure_ascii=False),
        json.dumps(report_data.get("targeted_sectors", []), ensure_ascii=False),
        json.dumps(report_data.get("enriched_iocs", []), ensure_ascii=False),
        json.dumps(report_data.get("mitre_attack_matrix", []), ensure_ascii=False),
        report_data.get("defensive_rules", {}).get("sigma_rule", ""),
        report_data.get("defensive_rules", {}).get("yara_rule", ""),
        json.dumps(report_data.get("defensive_rules", {}).get("firewall_blocklist", []), ensure_ascii=False),
        json.dumps(report_data.get("stix_json", {}), ensure_ascii=False),
        json.dumps(report_data.get("agent_skill", {}), ensure_ascii=False),
        report_data.get("analysis_mode", "hybrid_local_llm"),
        trust_score,
        json.dumps(trust_breakdown, ensure_ascii=False),
        json.dumps(xai_audit, ensure_ascii=False),
    ))
    conn.commit()
    report_pk = cursor.lastrowid
    conn.close()
    return report_pk


def save_learned_skill_rule(rule_data: Dict[str, Any], report_id: Optional[str] = None, article_id: Optional[int] = None, trust_score: float = 0.0) -> int:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT OR REPLACE INTO learned_skill_rules (
        rule_id, report_id, article_id, title, attack_type, affected_components,
        cves_json, code_audit_rules_json, remediation_steps_json, target_languages_json,
        trust_score, synthesis_mode, llm_model
    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        rule_data.get("rule_id"),
        report_id,
        article_id,
        rule_data.get("title") or "CTI Rule",
        rule_data.get("attack_type") or "",
        rule_data.get("affected_components") or "",
        json.dumps(rule_data.get("cves", []), ensure_ascii=False),
        json.dumps(rule_data.get("code_audit_rules", []), ensure_ascii=False),
        json.dumps(rule_data.get("remediation_steps", []), ensure_ascii=False),
        json.dumps(rule_data.get("target_languages", []), ensure_ascii=False),
        float(trust_score or 0.0),
        rule_data.get("synthesis_mode") or "deterministic_article_grounded",
        rule_data.get("llm_model") or "",
    ))
    conn.commit()
    pk = cursor.lastrowid
    conn.close()
    return pk


def get_learned_skill_rules(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM learned_skill_rules ORDER BY id DESC LIMIT ?", (limit,))
    rows = []
    for row in cursor.fetchall():
        d = dict(row)
        for key in ("cves_json", "code_audit_rules_json", "remediation_steps_json", "target_languages_json"):
            try:
                d[key.replace("_json", "")] = json.loads(d.get(key) or "[]")
            except Exception:
                d[key.replace("_json", "")] = []
        rows.append(d)
    conn.close()
    return rows


def register_project(classification: Dict[str, Any]) -> Dict[str, Any]:
    target_path = str(classification.get("target_path", "")).strip()
    project_name = str(classification.get("project_name") or "TargetProject").strip()
    project_id = "PRJ-" + hashlib.md5(target_path.lower().encode("utf-8")).hexdigest()[:8].upper()
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("""
    INSERT INTO registered_projects (
        project_id, project_name, target_path, subsystems_json, tech_stack_json, runtime_versions_json
    ) VALUES (?, ?, ?, ?, ?, ?)
    ON CONFLICT(target_path) DO UPDATE SET
        project_name=excluded.project_name,
        subsystems_json=excluded.subsystems_json,
        tech_stack_json=excluded.tech_stack_json,
        runtime_versions_json=excluded.runtime_versions_json
    """, (
        project_id,
        project_name,
        target_path,
        json.dumps(classification.get("subsystems", []), ensure_ascii=False),
        json.dumps(classification.get("tech_stack", []), ensure_ascii=False),
        json.dumps(classification.get("runtime_versions", {}), ensure_ascii=False),
    ))
    conn.commit()
    cursor.execute("SELECT * FROM registered_projects WHERE target_path = ?", (target_path,))
    row = cursor.fetchone()
    conn.close()
    return _hydrate_project_row(dict(row))


def _hydrate_project_row(d: Dict[str, Any]) -> Dict[str, Any]:
    try:
        d["subsystems"] = json.loads(d.get("subsystems_json") or "[]")
    except Exception:
        d["subsystems"] = []
    try:
        d["tech_stack"] = json.loads(d.get("tech_stack_json") or "[]")
    except Exception:
        d["tech_stack"] = []
    try:
        d["runtime_versions"] = json.loads(d.get("runtime_versions_json") or "{}")
    except Exception:
        d["runtime_versions"] = {}
    return d


def list_registered_projects() -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM registered_projects ORDER BY id DESC")
    rows = [_hydrate_project_row(dict(r)) for r in cursor.fetchall()]
    conn.close()
    return rows


def get_registered_project_by_id(project_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM registered_projects WHERE project_id = ?", (project_id,))
    row = cursor.fetchone()
    conn.close()
    return _hydrate_project_row(dict(row)) if row else None


def update_project_synced_at(project_id: str) -> None:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute(
        "UPDATE registered_projects SET last_synced_at = ? WHERE project_id = ?",
        (datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), project_id),
    )
    conn.commit()
    conn.close()


def delete_registered_project(project_id: str) -> bool:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM registered_projects WHERE project_id = ?", (project_id,))
    deleted = cursor.rowcount > 0
    conn.commit()
    conn.close()
    return deleted


def reset_database_scope(scope: str = "articles_only") -> Dict[str, Any]:
    """Quản trị CSDL an toàn: xóa bài cũ chưa phân tích hoặc đặt lại bảng bài/báo cáo trước phiên quét mới."""
    conn = get_db_connection()
    cursor = conn.cursor()
    cleared: Dict[str, int] = {}
    if scope == "all":
        for tbl in ("learned_skill_rules", "threat_reports", "raw_threat_articles", "ioc_reputation_cache"):
            cursor.execute(f"DELETE FROM {tbl}")
            cleared[tbl] = cursor.rowcount
    elif scope == "reports_and_rules":
        for tbl in ("learned_skill_rules", "threat_reports"):
            cursor.execute(f"DELETE FROM {tbl}")
            cleared[tbl] = cursor.rowcount
        cursor.execute("UPDATE raw_threat_articles SET is_analyzed = 0")
    else:
        cursor.execute("DELETE FROM raw_threat_articles WHERE is_analyzed = 0")
        cleared["raw_threat_articles_unanalyzed"] = cursor.rowcount
    conn.commit()
    conn.close()
    return {"scope": scope, "cleared": cleared}

def get_all_reports(limit: int = 50) -> List[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM threat_reports ORDER BY id DESC LIMIT ?", (limit,))
    rows = cursor.fetchall()
    reports = [dict(row) for row in rows]
    conn.close()
    return reports

def get_report_by_id(report_id: str) -> Optional[Dict[str, Any]]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM threat_reports WHERE report_id = ?", (report_id,))
    row = cursor.fetchone()
    conn.close()
    return dict(row) if row else None

def get_system_stats() -> Dict[str, Any]:
    conn = get_db_connection()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) as count FROM raw_threat_articles")
    total_articles = cursor.fetchone()["count"]
    
    cursor.execute("SELECT COUNT(*) as count FROM raw_threat_articles WHERE is_analyzed = 1")
    analyzed_articles = cursor.fetchone()["count"]
    
    cursor.execute("SELECT COUNT(*) as count FROM threat_reports")
    total_reports = cursor.fetchone()["count"]
    
    cursor.execute("SELECT COUNT(*) as count FROM ioc_reputation_cache")
    cached_iocs = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM learned_skill_rules")
    learned_rules = cursor.fetchone()["count"]

    cursor.execute("SELECT COUNT(*) as count FROM registered_projects")
    registered_projects = cursor.fetchone()["count"]
    conn.close()
    
    return {
        "total_articles": total_articles,
        "analyzed_articles": analyzed_articles,
        "total_reports": total_reports,
        "cached_iocs": cached_iocs,
        "learned_rules": learned_rules,
        "registered_projects": registered_projects,
        "active_sources": ["Cisco Talos", "Palo Alto Unit 42", "Securelist", "Malwarebytes Labs", "The Hacker News", "CISA KEV"]
    }
