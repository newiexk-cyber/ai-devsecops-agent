# 🛡️ CTI-SENTINEL: Hệ Thống AI Agent Phân Tích Tình Báo CTI & Sinh Kỹ Năng Phòng Thủ Sống

> Đồ án Chuyên ngành (HUTECH — Lớp 23DATA1 — Nhóm 15) | GVHD: **ThS. Đinh Phương Nam**
> Nhóm thực hiện: **Nguyễn Phi Phúc** (2387701131 — AI Core & Live Skill Sync) • **Trần Minh Khang** (2387700027 — Trust Audit, Project Scanner & Benchmark) • **Nguyễn Nhật Lâm** (2387700036 — Pipeline, API, Dashboard & Demo)
>
> **Video Demo vận hành & thực nghiệm đối chứng (Tuần 08):** https://www.youtube.com/watch?v=90T_0cU6qX8

## 1. Luồng xử lý chính của hệ thống (Cập nhật Tuần 08)
1. **Thu thập bản tin CTI thật & Lấy mẫu cân bằng 1–60 tháng (`src/automation/collectors/`, `src/core/skill_sync.py`):**
   - Kéo bài viết từ Cisco Talos, Palo Alto Unit 42, Kaspersky Securelist, Malwarebytes Labs, The Hacker News và CISA KEV / NIST NVD (khử trùng lặp URL, cache SQLite WAL).
   - Hỗ trợ quét lịch sử tùy chọn `history_months` từ **1 đến 60 tháng** theo cơ chế lấy mẫu cân bằng vòng tròn từng tháng.
2. **Quét dự án 3 lớp & Cảnh báo 2 mức Vàng / Đỏ (`src/core/project_scanner.py`):**
   - Phân loại dự án mục tiêu theo 3 lớp phủ 4 phân hệ (`WEB`, `NETWORK`, `ENDPOINT`, `HARDWARE`), tự động bỏ qua thư mục kỹ năng có sẵn (`defense_skills/`, `.claude/`, `.gemini/`, `.cursor/`).
   - Đọc phiên bản runtime & thư viện phụ thuộc thực tế (`package.json`, `requirements.txt`, `pyproject.toml`, `composer.json`, `go.mod`, `*.csproj`, `Dockerfile`) để phân cấp cảnh báo **ĐỎ** (khớp chính xác phiên bản ảnh hưởng) và **VÀNG** (khớp tech stack).
3. **Hybrid Local AI Agent & Chấm điểm tin cậy 4 tiêu chí xAI (`src/core/cti_agent.py`, `src/core/trust_scorer.py`):**
   - Regex trích xuất ứng viên IOC kèm câu ngữ cảnh + Local LLM **Ollama** lọc nhiễu theo ngữ cảnh, chặn hoàn toàn ảo giác bằng kiểm tra Grounding nguyên văn.
   - Chấm điểm tin cậy thực tế theo 4 tiêu chí: $\text{Trust Score} = 0.35 \cdot S_{\text{Authority}} + 0.35 \cdot S_{\text{Consensus}} + 0.30 \cdot S_{\text{Evidence}} - S_{\text{FPRisk}}$, xuất 2 tệp kiểm toán độc lập `trust_score_breakdown.json` và `xai_audit_trail.json`.
4. **Tổng hợp luật riêng theo bài báo, Kiểm chứng Sandbox & Đồng bộ Kỹ năng Sống (`src/core/skill_synthesizer.py`, `skill_verifier.py`, `skill_sync.py`, `action_enforcer.py`):**
   - Tổng hợp luật kiểm toán mã nguồn riêng cho từng bài báo lưu vào bảng SQLite `learned_skill_rules` (gỡ bỏ khuôn mẫu mã nguồn tĩnh).
   - Sinh hàm Python thực thi + đa chuẩn Tool Schema (OpenAI, Claude, Gemini, LangChain), kiểm tra AST + Sandbox Probe (`SANDBOX_VERIFIED`), đồng bộ trực tiếp gói `defense_skills/<slug>/` (`SKILL.md`, `manifest.json`, `scripts/verify_threat.py`, `references/`) vào dự án đích theo quy trình **5 bước**.
   - Module `ActionEnforcer` thực thi phòng thủ mô phỏng Sandbox (Firewall Block, DNS Sinkhole, Endpoint Quarantine) kèm mã kiểm toán `AUD-...` và hoàn tác (Rollback) 1-click.
5. **Bộ 50 bài CTI thật gán nhãn tay & Kết quả thực nghiệm (`src/security/benchmark/`):**
   - Tập 50 bài báo đầy đủ nội dung (`data/benchmark/cti_50_corpus.json`) gán nhãn thủ công làm đáp án đối chuẩn.
   - Kết quả thực nghiệm trên 50 bản tin CTI: **Precision 98,44%**, **Recall 90,49%**, **F1-Score 94,30%**, **0,00% bịa đặt**, **100,00% có dẫn chứng nguyên văn (xAI Grounding)**.

## 2. Cài đặt & Chạy Demo trên máy cục bộ
1. Cài đặt thư viện Python:
   ```bash
   pip install -r requirements.txt
   ```
2. Cấu hình Ollama cục bộ (tuỳ chọn, nếu tắt hệ thống tự fallback minh bạch sang `regex_fallback`):
   ```powershell
   setx OLLAMA_MODELS "D:\ollama_models"
   ollama pull qwen2.5:3b
   ```
3. Khởi động Web Dashboard & REST API:
   ```bash
   python app.py
   ```
   Truy cập Dashboard tại `http://127.0.0.1:8080` và Swagger API Docs tại `http://127.0.0.1:8080/docs`.
4. Chạy toàn bộ bộ kiểm thử tự động (**45 tests passed 100%**):
   ```bash
   python -m pytest tests/ -v
   ```

## 3. Tài liệu & Nhật ký tiến độ (Tuần 01 – Tuần 08)
- Đặc tả thiết kế kiến trúc: [`docs/superpowers/specs/2026-11-10-cti-local-agent-skills-design.md`](docs/superpowers/specs/2026-11-10-cti-local-agent-skills-design.md)
- Kế hoạch triển khai: [`docs/superpowers/plans/2026-11-10-cti-local-agent-skills-plan.md`](docs/superpowers/plans/2026-11-10-cti-local-agent-skills-plan.md)
- Nhật ký tiến độ Tuần 01 – Tuần 08 (Markdown, Word, PDF): xem thư mục [`docs/weekly_logs/`](docs/weekly_logs/)
  - [Tuần 04](docs/weekly_logs/tuan_04.md) • [Tuần 05](docs/weekly_logs/tuan_05.md) • [Tuần 06](docs/weekly_logs/tuan_06.md) • [Tuần 07](docs/weekly_logs/tuan_07.md) • [Tuần 08 (Demo & Hoàn thiện)](docs/weekly_logs/tuan_08.md)
  - Báo cáo Tuần 08 bản nộp PDF: [`docs/weekly_logs/BAO_CAO_TIEN_DO_TUAN_08.pdf`](docs/weekly_logs/BAO_CAO_TIEN_DO_TUAN_08.pdf)
