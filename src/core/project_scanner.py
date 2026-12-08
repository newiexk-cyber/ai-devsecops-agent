# -*- coding: utf-8 -*-
"""
3-LAYER PROJECT CLASSIFIER, RUNTIME VERSION EXTRACTOR & 2-TIER ALERT ENGINE (KHANG & PHÚC)
- Quét dự án mục tiêu an toàn (bỏ qua hoàn toàn thư mục defense_skills/.claude/.gemini/.cursor để tránh tự quét nhầm).
- Phân loại 3 lớp (Layer 1: Runtime/Ngôn ngữ, Layer 2: Framework/Dependencies, Layer 3: Infrastructure)
  phủ 4 phân hệ: WEB, NETWORK, ENDPOINT, HARDWARE.
- Trích xuất phiên bản môi trường & thư viện phụ thuộc thực tế từ package.json, requirements.txt,
  pyproject.toml, runtime.txt, pyvenv.cfg, composer.json, go.mod, *.csproj, Dockerfile.
- Đối chiếu bài báo CTI với công nghệ + phiên bản dự án để phân cấp cảnh báo 2 mức:
  + RED (EXACT_VERSION): Khớp công nghệ VÀ phiên bản dự án rơi vào dải bị ảnh hưởng.
  + YELLOW (STACK_ONLY): Khớp công nghệ/ngôn ngữ nhưng chưa xác nhận trùng phiên bản cụ thể.
  + NONE: Không liên quan.
"""
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

IGNORED_DIRS = {
    ".git",
    ".svn",
    ".hg",
    ".claude",
    ".gemini",
    ".cursor",
    ".agent",
    ".agents",
    ".codex",
    ".continue",
    ".devin",
    ".vscode",
    ".idea",
    "defense_skills",
    "skills",
    "node_modules",
    "vendor",
    "venv",
    ".venv",
    "__pycache__",
    ".pytest_cache",
    "dist",
    "build",
    "target",
    "bin",
    "obj",
    "ollama_models",
}

CANONICAL_TECH_CATALOG: List[Tuple[str, List[str]]] = [
    ("Python", ["python", "cpython", "py3"]),
    ("Node.js", ["node.js", "nodejs", "node"]),
    ("Express", ["express", "expressjs", "express.js"]),
    ("FastAPI", ["fastapi"]),
    ("Django", ["django"]),
    ("Flask", ["flask"]),
    ("React", ["react", "reactjs"]),
    ("Next.js", ["next.js", "nextjs"]),
    ("Vite", ["vite"]),
    ("jsonwebtoken", ["jsonwebtoken"]),
    ("Axios", ["axios"]),
    ("Lodash", ["lodash"]),
    ("Uvicorn", ["uvicorn"]),
    ("PyYAML", ["pyyaml"]),
    ("Requests", ["requests"]),
    ("PHP", ["php"]),
    ("Laravel", ["laravel"]),
    ("Go", ["golang", "go runtime"]),
    ("Java", ["java", "jdk", "spring", "spring boot"]),
    (".NET", [".net", "dotnet", "asp.net", "blazor"]),
    ("Docker", ["docker", "dockerfile"]),
    ("Nginx", ["nginx"]),
    ("SQLite", ["sqlite", "sqlite3"]),
    ("PostgreSQL", ["postgresql", "postgres"]),
    ("MySQL", ["mysql"]),
    ("Redis", ["redis"]),
    ("OpenSSL", ["openssl"]),
    ("Linux Kernel", ["linux kernel", "iptables", "nftables"]),
]

SOURCE_EXT_MAP = {
    ".py": ("Python", "WEB"),
    ".js": ("Node.js", "WEB"),
    ".mjs": ("Node.js", "WEB"),
    ".ts": ("TypeScript", "WEB"),
    ".tsx": ("React", "WEB"),
    ".jsx": ("React", "WEB"),
    ".php": ("PHP", "WEB"),
    ".cs": (".NET", "WEB"),
    ".razor": (".NET", "WEB"),
    ".java": ("Java", "WEB"),
    ".go": ("Go", "NETWORK"),
    ".c": ("C/C++", "HARDWARE"),
    ".cpp": ("C/C++", "HARDWARE"),
    ".ino": ("Arduino/Firmware", "HARDWARE"),
    ".ps1": ("PowerShell", "ENDPOINT"),
    ".sh": ("Shell", "ENDPOINT"),
    ".bat": ("Windows Batch", "ENDPOINT"),
}


def _clean_version_str(raw: str) -> Optional[str]:
    if not raw:
        return None
    m = re.search(r"(\d+\.\d+(?:\.\d+)?)", str(raw))
    return m.group(1) if m else None


def _parse_ver_tuple(ver_str: str) -> Tuple[int, ...]:
    nums = [int(x) for x in re.findall(r"\d+", ver_str)[:3]]
    while len(nums) < 3:
        nums.append(0)
    return tuple(nums)


def _normalize_dep_name(name: str) -> str:
    low = name.strip().lower()
    canonical_map = {
        "express": "Express",
        "fastapi": "FastAPI",
        "django": "Django",
        "flask": "Flask",
        "react": "React",
        "next": "Next.js",
        "vite": "Vite",
        "jsonwebtoken": "jsonwebtoken",
        "axios": "Axios",
        "lodash": "Lodash",
        "uvicorn": "Uvicorn",
        "pyyaml": "PyYAML",
        "requests": "Requests",
        "httpx": "httpx",
        "laravel/framework": "Laravel",
        "symfony/symfony": "Symfony",
    }
    return canonical_map.get(low, name.strip())


def extract_project_runtime_versions(target_path: Any) -> Dict[str, str]:
    """Đọc phiên bản runtime & thư viện phụ thuộc thực tế của dự án đích (bỏ qua thư mục skill/vendor)."""
    root_path = Path(target_path).resolve()
    versions: Dict[str, str] = {}
    if not root_path.exists() or not root_path.is_dir():
        return versions

    # Kiểm tra pyvenv.cfg tại gốc dự án nếu có
    for venv_name in (".venv", "venv"):
        pyvenv = root_path / venv_name / "pyvenv.cfg"
        if pyvenv.exists():
            try:
                cfg = pyvenv.read_text(encoding="utf-8", errors="ignore")
                m = re.search(r"(?im)^\s*version(?:_info)?\s*=\s*(\d+\.\d+(?:\.\d+)?)", cfg)
                if m:
                    versions["Python"] = m.group(1)
                    break
            except Exception:
                pass

    for cur_root, dirs, files in os.walk(root_path):
        dirs[:] = [d for d in dirs if d.lower() not in IGNORED_DIRS and not d.startswith(".")]
        for fname in files:
            fl = fname.lower()
            fpath = Path(cur_root) / fname

            if fl in ("runtime.txt", ".python-version"):
                try:
                    ver = _clean_version_str(fpath.read_text(encoding="utf-8", errors="ignore"))
                    if ver:
                        versions["Python"] = ver
                except Exception:
                    pass

            elif fl == ".nvmrc":
                try:
                    ver = _clean_version_str(fpath.read_text(encoding="utf-8", errors="ignore"))
                    if ver:
                        versions["Node.js"] = ver
                except Exception:
                    pass

            elif fl == "package.json":
                try:
                    pkg = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                    if isinstance(pkg, dict):
                        engines = pkg.get("engines") or {}
                        if isinstance(engines, dict) and engines.get("node"):
                            nv = _clean_version_str(engines["node"])
                            if nv:
                                versions["Node.js"] = nv
                        for dep_key in ("dependencies", "devDependencies"):
                            deps = pkg.get(dep_key) or {}
                            if isinstance(deps, dict):
                                for dname, dver in deps.items():
                                    cv = _clean_version_str(dver)
                                    if cv:
                                        versions[_normalize_dep_name(dname)] = cv
                except Exception:
                    pass

            elif fl == "requirements.txt":
                try:
                    for line in fpath.read_text(encoding="utf-8", errors="ignore").splitlines():
                        line = line.split("#", 1)[0].strip()
                        if not line or line.startswith("-"):
                            continue
                        m = re.match(r"^([A-Za-z0-9_.\-]+)\s*(?:==|>=|<=|~=|>|<)\s*([0-9][0-9A-Za-z.\-]*)", line)
                        if m:
                            cv = _clean_version_str(m.group(2))
                            if cv:
                                versions[_normalize_dep_name(m.group(1))] = cv
                except Exception:
                    pass

            elif fl == "pyproject.toml":
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    m_py = re.search(r'requires-python\s*=\s*["\']([^"\']+)["\']', txt)
                    if m_py:
                        cv = _clean_version_str(m_py.group(1))
                        if cv and "Python" not in versions:
                            versions["Python"] = cv
                except Exception:
                    pass

            elif fl == "composer.json":
                try:
                    comp = json.loads(fpath.read_text(encoding="utf-8", errors="ignore"))
                    req = comp.get("require") or {}
                    if isinstance(req, dict):
                        for dname, dver in req.items():
                            cv = _clean_version_str(dver)
                            if cv:
                                if dname.lower() == "php":
                                    versions["PHP"] = cv
                                else:
                                    versions[_normalize_dep_name(dname)] = cv
                except Exception:
                    pass

            elif fl == "go.mod":
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    m_go = re.search(r"(?m)^go\s+(\d+\.\d+(?:\.\d+)?)", txt)
                    if m_go:
                        versions["Go"] = m_go.group(1)
                except Exception:
                    pass

            elif fl.endswith(".csproj"):
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    m_net = re.search(r"<TargetFramework>net(\d+\.\d+)</TargetFramework>", txt, re.IGNORECASE)
                    if m_net:
                        versions[".NET"] = m_net.group(1)
                except Exception:
                    pass

            elif fl == "dockerfile":
                try:
                    txt = fpath.read_text(encoding="utf-8", errors="ignore")
                    for m_from in re.finditer(r"(?im)^FROM\s+(python|node|php|golang|nginx|postgres|redis):(\d+\.\d+(?:\.\d+)?)", txt):
                        img = m_from.group(1).lower()
                        ver = m_from.group(2)
                        label_map = {
                            "python": "Python",
                            "node": "Node.js",
                            "php": "PHP",
                            "golang": "Go",
                            "nginx": "Nginx",
                            "postgres": "PostgreSQL",
                            "redis": "Redis",
                        }
                        lbl = label_map.get(img, img)
                        if lbl not in versions:
                            versions[lbl] = ver
                    versions.setdefault("Docker", "detected")
                except Exception:
                    pass

    return versions


def classify_project_3_layers(target_path: Any) -> Dict[str, Any]:
    """
    Phân loại dự án mục tiêu 3 lớp phủ 4 phân hệ (WEB, NETWORK, ENDPOINT, HARDWARE).
    Tránh nhận diện nhầm thư mục rỗng hoặc thư mục kỹ năng có sẵn.
    """
    root_path = Path(target_path).resolve()
    if not root_path.exists() or not root_path.is_dir():
        return {
            "project_name": root_path.name,
            "target_path": str(root_path),
            "is_empty_project": True,
            "file_count_scanned": 0,
            "subsystems": [],
            "tech_stack": [],
            "runtime_versions": {},
            "layers": {
                "layer1_runtimes": [],
                "layer2_frameworks_deps": [],
                "layer3_infrastructure": [],
            },
        }

    runtime_versions = extract_project_runtime_versions(root_path)
    layer1_runtimes: Set[str] = set()
    layer2_deps: Set[str] = set()
    layer3_infra: Set[str] = set()
    subsystems: Set[str] = set()
    scanned_files = 0

    runtime_keys = {"Python", "Node.js", "PHP", "Go", "Java", ".NET", "TypeScript", "C/C++", "PowerShell", "Shell"}
    infra_keys = {"Docker", "Nginx", "SQLite", "PostgreSQL", "MySQL", "Redis"}

    for k in runtime_versions:
        if k in runtime_keys:
            layer1_runtimes.add(k)
        elif k in infra_keys:
            layer3_infra.add(k)
        else:
            layer2_deps.add(k)

    for cur_root, dirs, files in os.walk(root_path):
        dirs[:] = [d for d in dirs if d.lower() not in IGNORED_DIRS and not d.startswith(".")]
        for fname in files:
            fl = fname.lower()
            ext = Path(fname).suffix.lower()
            if ext in SOURCE_EXT_MAP:
                scanned_files += 1
                lang, subsys = SOURCE_EXT_MAP[ext]
                layer1_runtimes.add(lang)
                subsystems.add(subsys)
            elif fl in ("package.json", "requirements.txt", "pyproject.toml", "composer.json", "go.mod"):
                scanned_files += 1
                subsystems.add("WEB")
            elif fl in ("dockerfile", "docker-compose.yml", "docker-compose.yaml", "nginx.conf"):
                scanned_files += 1
                layer3_infra.add("Docker" if "docker" in fl else "Nginx")
                subsystems.add("NETWORK")
            elif fl.endswith((".db", ".sqlite", ".sqlite3")):
                layer3_infra.add("SQLite")

    if any(k in layer2_deps for k in ("Express", "FastAPI", "Django", "Flask", "React", "Next.js", "Laravel", "Vite")):
        subsystems.add("WEB")
    if any(k in layer3_infra for k in ("Nginx", "Docker", "OpenSSL")):
        subsystems.add("NETWORK")

    is_empty = scanned_files == 0 and not runtime_versions
    all_techs = sorted(layer1_runtimes | layer2_deps | layer3_infra)

    return {
        "project_name": root_path.name,
        "target_path": str(root_path),
        "is_empty_project": is_empty,
        "file_count_scanned": scanned_files,
        "subsystems": sorted(subsystems),
        "tech_stack": all_techs,
        "runtime_versions": runtime_versions,
        "layers": {
            "layer1_runtimes": sorted(layer1_runtimes),
            "layer2_frameworks_deps": sorted(layer2_deps),
            "layer3_infrastructure": sorted(layer3_infra),
        },
    }


def _check_version_constraint(project_ver: str, window_text: str) -> Optional[str]:
    """
    Kiểm tra xem phiên bản thực tế của dự án (project_ver) có rơi vào dải phiên bản
    bị ảnh hưởng xuất hiện gần tên công nghệ trong bản tin CTI hay không.
    """
    if not project_ver or project_ver == "detected":
        return None
    proj_tuple = _parse_ver_tuple(project_ver)

    # 1. Dạng nhỏ hơn hoặc bằng: <= X.Y.Z, through X.Y.Z, up to X.Y.Z
    for m in re.finditer(r"(?:<=|through|up\s+to|and\s+earlier|or\s+earlier)\s*v?(\d+\.\d+(?:\.\d+)?)", window_text, re.IGNORECASE):
        bound = m.group(1)
        if proj_tuple <= _parse_ver_tuple(bound):
            return f"<= {bound} (dự án dùng {project_ver})"

    # 2. Dạng nhỏ hơn: < X.Y.Z, before X.Y.Z, prior to X.Y.Z, fixed in X.Y.Z
    for m in re.finditer(r"(?:<|before|prior\s+to|fixed\s+in|patched\s+in)\s*v?(\d+\.\d+(?:\.\d+)?)", window_text, re.IGNORECASE):
        bound = m.group(1)
        if proj_tuple < _parse_ver_tuple(bound):
            return f"< {bound} (dự án dùng {project_ver})"

    # 3. Dạng khớp trực tiếp phiên bản major.minor(.patch)
    for m in re.finditer(r"\bv?(\d+\.\d+(?:\.\d+)?)\b", window_text):
        cand = m.group(1)
        cand_tuple = _parse_ver_tuple(cand)
        if cand == project_ver or (len(cand.split(".")) == 2 and cand_tuple[:2] == proj_tuple[:2]):
            return f"khớp phiên bản {cand} (dự án dùng {project_ver})"

    return None


def evaluate_article_stack_match(
    title: str,
    content: str,
    project_techs: List[str],
    runtime_versions: Dict[str, str],
) -> Dict[str, Any]:
    """
    Đánh giá mức độ ảnh hưởng của bản tin CTI đối với dự án mục tiêu (Cảnh báo 2 mức):
    - RED (EXACT_VERSION): Bài báo nhắc công nghệ dự án dùng VÀ khớp phiên bản / dải phiên bản thực tế.
    - YELLOW (STACK_ONLY): Bài báo nhắc công nghệ/thư viện dự án dùng nhưng không khớp dải phiên bản cụ thể.
    - NONE: Không liên quan đến công nghệ dự án.
    """
    hay = f"{title or ''}\n{content or ''}"
    hay_low = hay.lower()

    rt_versions: Dict[str, str] = {}
    for k, v in (runtime_versions or {}).items():
        if v:
            rt_versions[str(k).strip()] = str(v).strip()

    # Tạo danh sách thành phần dự án cần đối chiếu (từ catalog + tên dependency thực tế)
    candidate_components: List[Tuple[str, List[str]]] = []
    seen_low: Set[str] = set()

    project_set_low = {str(t).strip().lower() for t in (project_techs or [])} | {k.lower() for k in rt_versions}

    for label, aliases in CANONICAL_TECH_CATALOG:
        if label.lower() in project_set_low or any(a in project_set_low for a in aliases):
            candidate_components.append((label, aliases))
            seen_low.add(label.lower())

    for dep_name in rt_versions:
        if dep_name.lower() not in seen_low and len(dep_name) >= 3:
            candidate_components.append((dep_name, [dep_name.lower()]))
            seen_low.add(dep_name.lower())

    exact_version_matches: List[Dict[str, str]] = []
    stack_only_matches: List[Dict[str, str]] = []

    for label, aliases in candidate_components:
        positions: List[int] = []
        for alias in aliases:
            for m in re.finditer(r"(?<![a-z0-9_])" + re.escape(alias) + r"(?![a-z0-9_])", hay_low):
                positions.append(m.start())
        if not positions:
            continue

        # Tìm phiên bản thực tế của thành phần trong dự án
        proj_ver = rt_versions.get(label)
        if not proj_ver:
            for rk, rv in rt_versions.items():
                if rk.lower() == label.lower():
                    proj_ver = rv
                    break

        version_hit_reason: Optional[str] = None
        if proj_ver:
            for pos in positions[:6]:
                window = hay[max(0, pos - 60) : min(len(hay), pos + 140)]
                hit = _check_version_constraint(proj_ver, window)
                if hit:
                    version_hit_reason = hit
                    break

        if version_hit_reason:
            exact_version_matches.append(
                {
                    "component": label,
                    "project_version": proj_ver or "",
                    "reason": version_hit_reason,
                }
            )
        else:
            stack_only_matches.append(
                {
                    "component": label,
                    "project_version": proj_ver or "unknown",
                    "reason": f"Bài báo đề cập công nghệ '{label}' có trong dự án.",
                }
            )

    if exact_version_matches:
        alert_level = "RED"
        match_tier = "EXACT_VERSION"
        summary = f"CẢNH BÁO ĐỎ: Khớp chính xác phiên bản ảnh hưởng ({', '.join(m['component'] for m in exact_version_matches)})."
    elif stack_only_matches:
        alert_level = "YELLOW"
        match_tier = "STACK_ONLY"
        summary = f"CẢNH BÁO VÀNG: Liên quan công nghệ dự án ({', '.join(m['component'] for m in stack_only_matches)})."
    else:
        alert_level = "NONE"
        match_tier = "NONE"
        summary = "Không khớp với stack công nghệ của dự án mục tiêu."

    return {
        "alert_level": alert_level,
        "match_tier": match_tier,
        "summary": summary,
        "exact_version_matches": exact_version_matches,
        "stack_only_matches": stack_only_matches,
    }
