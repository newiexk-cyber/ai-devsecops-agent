# Nhật ký Tuần 09 — Phân tích Sai số Thực nghiệm & Chuẩn hóa Quyển Báo cáo Đồ án Chuẩn HUTECH

- **Thời gian:** 07/12/2026 – 13/12/2026 (Tuần thứ 9 / 10 tuần — Tổng hợp & Hoàn thiện Báo cáo)
- **Giai đoạn:** Phân tích sai số thực nghiệm (FP/FN), hoàn thiện 6 chương báo cáo Đồ án Chuyên ngành chuẩn định dạng HUTECH và bổ sung API kiểm tra sẵn sàng bảo vệ
- **Nhánh Git liên quan:** `feat/cti-local-agent-skills` -> hợp nhất `main`
- **GVHD hướng dẫn:** ThS. Đinh Phương Nam

## 1. Mục tiêu trọng tâm của tuần
- Phân tích định lượng nguyên nhân gốc của các trường hợp báo nhầm (**11 False Positives**) và bỏ sót (**73 False Negatives**) trên tập đối chuẩn 50 bản tin CTI gán nhãn tay; bổ sung module tự động hóa phân tích sai số vào bộ công cụ Benchmark.
- Hoàn thiện trọn bộ **6 chương** quyển Báo cáo Đồ án Chuyên ngành và định dạng đúng chuẩn trình bày của Trường Đại học Công nghệ TP. HCM (HUTECH) để sẵn sàng in ấn và nộp bản mềm.
- Bổ sung kiểm thử tự động cho module phân tích sai số và endpoint tổng hợp trạng thái sẵn sàng bảo vệ (`/api/benchmark/error-analysis`, `/api/defense-readiness`), đảm bảo hệ thống sạch lỗi biên dịch và 100% test pass.

## 2. Phân công và nội dung thực hiện chi tiết
- **Nguyễn Phi Phúc (`src/security/benchmark/`, Báo cáo Chương 3 & 4):**
  - Xây dựng module phân tích sai số `src/security/benchmark/error_analysis.py` phân loại tự động nguyên nhân gốc của FP (`private_or_documentation_ip`, `vendor_or_reference_domain`, `benign_or_ambiguous_domain`, `reference_cve_noise`, `hash_or_artifact_noise`) và FN (`defanged_or_obfuscated_ioc`, `context_truncation_or_missing`, `missed_hash_or_cve`, `missed_network_ioc`), đồng thời tính chênh lệch cải thiện từ `regex_only` sang `hybrid`.
  - Tích hợp kết xuất mục **Phân tích sai số (Error Analysis)** trực tiếp vào `src/security/benchmark/evaluator.py` và hoàn thiện nội dung kỹ thuật Chương 3 (Phân tích & Thiết kế kiến trúc 4 lớp) cùng Chương 4 (Triển khai Hybrid Agent, Grounding nguyên văn, Fail-Closed AST + Sandbox).

- **Trần Minh Khang (Thực nghiệm đối chuẩn & Báo cáo Chương 5):**
  - Rà soát toàn bộ bảng số liệu thực nghiệm trên tập **50 bản tin CTI thật** (768 IOCs gán nhãn thủ công): đối chiếu Regex Baseline so với Hybrid Local LLM (**Precision 98,44%**, **Recall 90,49%**, **F1-Score 94,30%**, **0,00% bịa đặt**, **100,00% xAI Grounding**).
  - Hoàn thiện mục phân tích sai số trong Chương 5: làm rõ 11 ca FP chủ yếu rơi vào tên miền tham chiếu/hạ tầng trung gian ngữ cảnh mơ hồ và 73 ca FN chủ yếu do ký hiệu làm mờ (defang phức tạp), bảng biểu nhiều tầng hoặc cắt ngữ cảnh ở các bài phân tích rất dài; đề xuất hướng cải tiến phân đoạn cửa sổ trượt (chunking).
  - Tổng hợp số liệu thực nghiệm đối chứng trước/sau khi đồng bộ kỹ năng sống (phát hiện thêm 4 lỗ hổng sâu: Path Traversal, Command Injection, Weak PRNG, Hardcoded Auth Key; điểm tin cậy 94,5/100).

- **Nguyễn Nhật Lâm (`src/automation/`, Kiểm thử & Chuẩn hóa Báo cáo HUTECH):**
  - Mở rộng REST API (`src/automation/server.py`) bổ sung `GET /api/benchmark/error-analysis` và `GET /api/defense-readiness`; viết bộ kiểm thử đơn vị & tích hợp mới `tests/test_benchmark_error_analysis.py` nâng tổng số ca kiểm thử tự động lên **49 ca kiểm thử** (`pytest tests/ -v`) đạt 100%.
  - Biên tập và chuẩn hóa toàn bộ quyển báo cáo Word theo quy định HUTECH: khổ A4 lề đóng gáy (`2,5 / 2,5 / 3,5 / 2,0 cm`), phông chữ 100% **Times New Roman**, bìa chính viền kép xanh navy + bìa phụ có logo HUTECH, đánh số trang 3 phân đoạn (bìa không số, phần đầu chữ số La Mã `i–xiii`, nội dung chính số Ả Rập từ Chương 1), bổ sung đầy đủ Lời mở đầu, Nhiệm vụ đồ án, Danh mục từ viết tắt A–Z và cập nhật tự động Mục lục, Danh mục hình ảnh, Danh mục bảng biểu.
  - Kiểm tra cấu trúc OpenXML (`officecli validate`: 0 lỗi) và xuất bản chính thức `.docx` / `.pdf` (71 trang).

## 3. Kết quả đạt được & Sản phẩm bàn giao
- Module phân tích sai số `src/security/benchmark/error_analysis.py` cùng 2 endpoint mới (`/api/benchmark/error-analysis`, `/api/defense-readiness`) hoạt động ổn định; toàn bộ **49/49 ca kiểm thử tự động** (`pytest tests/ -v`), `py_compile` và `node --check` đều vượt qua 100%.
- Hoàn thiện quyển báo cáo Đồ án Chuyên ngành chuẩn HUTECH bản chính thức (**71 trang**, 6 chương, 0 ghi chú còn sót, kiểm định OpenXML sạch lỗi):
  - `docs/final_submission/Bao_Cao_Do_An_CTI_AI_Agent_HUTECH_Chuan.docx`
  - `docs/final_submission/Bao_Cao_Do_An_CTI_AI_Agent_HUTECH_Chuan.pdf`
- Cập nhật đầy đủ nhật ký tiến độ và phiếu báo cáo Tuần 09 (`BAO_CAO_TIEN_DO_TUAN_09.docx`, `BAO_CAO_TIEN_DO_TUAN_09.pdf`).

## 4. Khó khăn phát sinh & Hướng giải quyết
- **Mục lục tự động (TOC/LOF/LOT) lệch số trang và dính thụt đầu dòng khi gộp nhiều phần soạn thảo:** Nhóm đã chuẩn hóa lại style `TOC1–TOC3` (tắt thụt đầu dòng thừa), sửa 3 đoạn văn bản thường bị gán nhầm style `CaptionBang`, bật lặp tiêu đề đầu bảng (`tblHeader`) chống tách dòng (`cantSplit`) trên các bảng dài và cập nhật lại toàn bộ trường tự động 2 lượt trực tiếp bằng Microsoft Word để khớp số trang tuyệt đối.
- **Một số chú thích bản nháp và nhãn hình cần rà soát kỹ trước khi in:** Thực hiện quét tự động toàn văn bản và rà soát trực quan từng nhóm trang bằng ảnh chụp xuất PDF trước khi chốt bản nộp.

## 5. Kế hoạch tuần tiếp theo (Tuần 10 – Bảo vệ & Bàn giao Cuối kỳ)
- Thiết kế hoàn chỉnh bộ 15 slide thuyết trình bảo vệ trên Canva kèm 6 biểu đồ cỡ chữ lớn cho máy chiếu và kịch bản thuyết minh (Speaker Notes).
- Diễn tập chạy demo trực tiếp, tổng duyệt thời lượng báo cáo 12–15 phút, chuẩn bị trả lời phản biện và đóng gói hoàn chỉnh toàn bộ mã nguồn, báo cáo, slide lên GitHub.
