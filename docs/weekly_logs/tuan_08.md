# Nhật ký Tuần 08 — Tổng hợp Luật Phòng thủ từ Mô hình Cục bộ, Đồng bộ Kỹ năng Sống & Thực nghiệm Đối chứng (Demo)

- **Thời gian:** 30/11/2026 – 06/12/2026 (Tuần thứ 8 / 10 tuần — Tuần Demo & Hoàn thiện)
- **Giai đoạn:** Tổng hợp luật phòng thủ từ mô hình cục bộ, đồng bộ kỹ năng sống theo quy trình 5 bước và thực nghiệm đối chứng
- **Nhánh Git liên quan:** `feat/cti-local-agent-skills` -> hợp nhất `main`
- **GVHD hướng dẫn:** ThS. Đinh Phương Nam
- **Video Demo vận hành & thực nghiệm đối chứng:** https://www.youtube.com/watch?v=90T_0cU6qX8

## 1. Mục tiêu trọng tâm của tuần
- Chấm điểm tin cậy giải trình theo **4 tiêu chí thực tế** ($S_{\text{Authority}}$, $S_{\text{Consensus}}$, $S_{\text{Evidence}}$, $S_{\text{FPRisk}}$) kèm xuất tệp kiểm toán giải trình (`trust_score_breakdown.json`, `xai_audit_trail.json`) cho từng bộ kỹ năng.
- Nhận diện chính xác phiên bản công nghệ/runtime và thư viện phụ thuộc thực tế của dự án mục tiêu nhằm phân cấp cảnh báo 2 mức: **Vàng** (khớp công nghệ/stack) và **Đỏ** (khớp chính xác phiên bản bị ảnh hưởng).
- Xây dựng cơ chế để mô hình AI cục bộ tự tổng hợp luật kiểm toán mã nguồn cùng hướng dẫn vá lỗi riêng cho từng bài báo, lưu vào bảng SQLite `learned_skill_rules`, gỡ bỏ khuôn mẫu mã nguồn tĩnh và đồng bộ trực tiếp gói kỹ năng sống (`SKILL.md`, `manifest.json`, `scripts/verify_threat.py`, `references/`) vào dự án đang bảo vệ theo quy trình 5 bước.
- Hoàn thiện thực nghiệm đối chứng trước và sau khi áp dụng bộ kỹ năng tác tử, kiểm thử tự động 100% không lỗi và quay video thuyết minh demo báo cáo.

## 2. Phân công và nội dung thực hiện chi tiết
- **Nguyễn Phi Phúc (`src/core/`):**
  - Xây dựng cơ chế đồng bộ trực tiếp bộ kỹ năng phòng thủ (`sync_skill_package_to_project` trong `src/core/skill_sync.py`) sang toàn bộ dự án đang đăng ký bảo vệ ngay sau khi hoàn tất phân tích bài báo, chống path traversal khi ghi gói `defense_skills/<skill_slug>/`.
  - Khắc phục hiện tượng dồn dữ liệu khi quét lịch sử dài hạn bằng thuật toán lấy mẫu cân bằng vòng tròn theo từng tháng (`sample_articles_balanced_by_month`), hỗ trợ cửa sổ tùy chọn `history_months` từ 1 đến 60 tháng.
  - Tối ưu tốc độ luồng phân tích và mở rộng bộ kiểm thử tự động toàn dự án lên **45 ca kiểm thử** (`pytest tests/ -v`) vượt qua 100%.

- **Trần Minh Khang (`src/core/`, `src/security/`):**
  - Hoàn thiện bộ chấm điểm tin cậy 4 tiêu chí định lượng trong `src/core/trust_scorer.py` theo công thức:
    $$\text{Trust Score} = 0.35 \cdot S_{\text{Authority}} + 0.35 \cdot S_{\text{Consensus}} + 0.30 \cdot S_{\text{Evidence}} - S_{\text{FPRisk}}$$
    tự động xuất `trust_score_breakdown.json` và `xai_audit_trail.json` (kèm kiểm tra phản thực tế counterfactual).
  - Xây dựng bộ phân loại dự án 3 lớp phủ 4 phân hệ (`WEB`, `NETWORK`, `ENDPOINT`, `HARDWARE`) và bộ đọc phiên bản môi trường + thư viện phụ thuộc thực tế trong `src/core/project_scanner.py` (`extract_project_runtime_versions`, `evaluate_article_stack_match`) để cảnh báo chính xác 2 mức Vàng/Đỏ và bỏ qua thư mục kỹ năng có sẵn (`defense_skills/`, `.claude/`, `.gemini/`, `.cursor/`).
  - Phát triển bảng SQLite `learned_skill_rules` cùng hàm tổng hợp luật riêng theo từng bài báo (`synthesize_article_audit_rule`) giúp mô hình cục bộ tự viết quy tắc kiểm toán sát ngữ cảnh thay cho khuôn mẫu tĩnh.

- **Nguyễn Nhật Lâm (`src/automation/`, Dashboard & Thực nghiệm Demo):**
  - Mở rộng REST API (`src/automation/server.py`) bổ sung các endpoint: `/api/projects/scan-and-register`, `/api/projects/sync-live`, `/api/learned-rules`, `/api/admin/db-reset`, tải kiểm toán `trust_audit` / `xai_audit` và lọc lịch sử cân bằng 1–60 tháng trên `/api/feeds`.
  - Sắp xếp gọn giao diện bảng điều khiển theo đúng trình tự sử dụng, rút gọn quy trình đồng bộ dự án về **5 bước đồng bộ trực tiếp**, hiển thị huy hiệu cảnh báo 2 mức Vàng/Đỏ, thẻ điểm tin cậy 4 tiêu chí xAI và cụm quản trị cơ sở dữ liệu (dọn bài chưa phân tích / reset báo cáo).
  - Thực hiện thực nghiệm đối chứng trên dự án mẫu trước và sau khi tích hợp bộ kỹ năng tác tử, quay video thuyết minh demo trên YouTube và đồng bộ toàn bộ mã nguồn cùng tài liệu báo cáo tuần 08 lên GitHub.

## 3. Kết quả đạt được & Sản phẩm bàn giao
- Toàn bộ **45 ca kiểm thử tự động** (`pytest tests/ -v`), kiểm tra biên dịch Python (`py_compile`) và kiểm tra cú pháp JavaScript (`node --check`) đều đạt **100% không lỗi, không cảnh báo**.
- Chỉ số thực nghiệm trên tập đối chuẩn **50 bản tin CTI** duy trì: **Precision 98,44%**, **Recall 90,49%**, **F1-Score 94,30%**, **0% thông tin bịa đặt (Hallucination)** và **100% có dẫn chứng nguyên văn (xAI Grounding)**.
- Thực nghiệm đối chứng trước/sau cho thấy dự án có đồng bộ bộ kỹ năng tác tử phát hiện thêm **4 lỗ hổng sâu** gồm: leo thư mục xóa tệp HTML (`Path Traversal`), chèn lệnh hệ điều hành (`Command Injection`), bộ sinh số ngẫu nhiên yếu (`Weak PRNG`) và rò rỉ khóa xác thực dạng văn bản rõ; đối chiếu trực tiếp nhóm CVE năm 2026 với điểm tin cậy **94,5 / 100** và sau khi tái cấu trúc vượt qua trọn bộ 4 bộ kiểm thử tự động không gián đoạn luồng người dùng thật.
- Hoàn tất video demo báo cáo trên YouTube: https://www.youtube.com/watch?v=90T_0cU6qX8 và đồng bộ tệp báo cáo Tuần 08 (`BAO_CAO_TIEN_DO_TUAN_08.docx`, `BAO_CAO_TIEN_DO_TUAN_08.pdf`).

## 4. Khó khăn phát sinh & Hướng giải quyết
- **Khuôn mẫu mã minh họa tĩnh lệch công nghệ dự án:** Chuyển sang bảng `learned_skill_rules` yêu cầu mô hình cục bộ sinh cấu trúc luật kiểm toán riêng theo từng bài báo và lọc đúng ngôn ngữ/stack đã quét từ dự án mục tiêu.
- **Tình trạng trộn bài cũ khi quét lại phạm vi thời gian khác:** Bổ sung bộ lọc cân bằng theo tháng `history_months` (1–60 tháng), gắn nhãn dự án theo từng phiên và thêm cụm quản trị cơ sở dữ liệu (`/api/admin/db-reset`) để làm sạch dữ liệu cũ trước phiên quét mới.

## 5. Kế hoạch tuần tiếp theo (Tuần 09 – Hoàn thiện bảo vệ)
- Hoàn thiện quyển báo cáo tổng hợp Đồ án Chuyên ngành bản chính thức, bổ sung đầy đủ hình ảnh giao diện, sơ đồ kiến trúc và bảng số liệu đối chứng thực nghiệm.
- Chuẩn bị bộ slide thuyết trình bảo vệ trước hội đồng và mở rộng kiểm thử trên thêm nhiều dự án mẫu đa ngôn ngữ.
