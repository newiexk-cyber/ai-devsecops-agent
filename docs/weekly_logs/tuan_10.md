# Nhật ký Tuần 10 — Thiết kế Slide Bảo vệ 15 Trang, Diễn tập Demo & Bàn giao Hoàn thiện Đồ án

- **Thời gian:** 14/12/2026 – 20/12/2026 (Tuần thứ 10 / 10 tuần — Tuần Cuối kỳ & Sẵn sàng Bảo vệ)
- **Giai đoạn:** Thiết kế bộ slide bảo vệ 15 trang trên Canva, hoàn thiện biểu đồ kỹ thuật cỡ lớn, diễn tập thuyết trình – demo trực tiếp và đóng gói bàn giao cuối kỳ
- **Nhánh Git liên quan:** `feat/cti-local-agent-skills` -> hợp nhất `main`
- **GVHD hướng dẫn:** ThS. Đinh Phương Nam
- **Video Demo vận hành & thực nghiệm đối chứng:** https://www.youtube.com/watch?v=90T_0cU6qX8

## 1. Mục tiêu trọng tâm của tuần
- Thiết kế hoàn thiện bộ **15 slide thuyết trình bảo vệ** bám sát toàn bộ nội dung và số liệu thực nghiệm trong quyển báo cáo 6 chương, tối ưu độ tương phản, cỡ chữ dễ đọc trên máy chiếu và kèm ghi chú thuyết minh chi tiết cho từng trang.
- Biên tập lại 6 hình vẽ/biểu đồ kỹ thuật ở độ phân giải cao (300 DPI) với chữ lớn, bố cục thoáng, không chồng chéo nhãn để đưa lên slide trình chiếu.
- Tổng duyệt kịch bản thuyết trình 12–15 phút kết hợp demo trực tiếp trên hệ thống CTI-Sentinel, rà soát câu hỏi phản biện hội đồng và đóng gói bàn giao trọn bộ hồ sơ đồ án lên GitHub.

## 2. Phân công và nội dung thực hiện chi tiết
- **Nguyễn Phi Phúc (Kịch bản Demo, Kiểm thử Hồi quy & Rà soát Mã nguồn):**
  - Chuẩn hóa quy trình vận hành demo trực tiếp gồm 5 bước: nạp bản tin CTI -> phân tích Hybrid AI Agent & chấm điểm tin cậy xAI 4 tiêu chí -> sinh Skill đa chuẩn & kiểm chứng AST/Sandbox -> thực thi phòng thủ Sandbox kèm hoàn tác (Rollback) 1-click -> đồng bộ gói `defense_skills/` sang dự án mẫu.
  - Chuẩn bị kịch bản dự phòng (fallback minh bạch `regex_fallback` + video demo sao lưu) để bảo đảm không bị gián đoạn nếu hội trường mất mạng hoặc máy chủ mô hình tải chậm.
  - Chạy lại toàn bộ **49 ca kiểm thử tự động** (`pytest tests/ -v`), kiểm tra biên dịch Python và cú pháp JavaScript ở trạng thái sạch lỗi trước khi đóng gói bàn giao.

- **Trần Minh Khang (Biểu đồ Kỹ thuật 300 DPI & Chuẩn bị Phản biện):**
  - Thiết kế mới 6 biểu đồ/sơ đồ phiên bản trình chiếu (300 DPI, phông chữ phóng lớn cho hội trường):
    1. Sơ đồ kiến trúc hệ thống 4 lớp (`v3_fig1_architecture`).
    2. Cơ chế Hybrid Extraction + Grounding chống ảo giác (`v3_fig2_hybrid_grounding`).
    3. Biểu đồ so sánh Precision / Recall / F1 giữa Regex Baseline và Hybrid Local LLM trên 50 bài CTI (`v3_fig3_benchmark_prf`).
    4. Phân rã sai số 11 FP & 73 FN theo từng nhóm IOC (`v3_fig4_error_breakdown`).
    5. Cấu trúc điểm tin cậy định lượng xAI 4 tiêu chí (`v3_fig5_trust_xai`).
    6. Tỷ lệ bắt mẫu (TPR/FPR) và độ trễ kiểm chứng Sandbox (`v3_fig6_skill_tpr_latency`).
  - Tổng hợp bộ câu hỏi dự kiến từ hội đồng xoay quanh lý do chọn mô hình cục bộ (bảo mật dữ liệu nội bộ, chi phí 0 đồng), cơ chế Grounding chống bịa IOC, giới hạn Recall 90,49% (73 FN) và kiến trúc Fail-Closed không tự động thực thi trực tiếp vào firewall production khi chưa phê duyệt.

- **Nguyễn Nhật Lâm (Slide Canva 15 Trang, Đóng gói Hồ sơ & Đồng bộ GitHub):**
  - Thiết kế và căn chỉnh hoàn thiện bộ **15 slide thuyết trình trên Canva** theo bố cục sáng rõ, mật độ chữ tinh gọn vừa khung, chèn đầy đủ 6 biểu đồ 300 DPI và viết trọn bộ **15 ghi chú thuyết minh (Speaker Notes)** tiếng Việt khớp từng slide.
  - Xuất bản chính thức bản trình chiếu `.pptx` và `.pdf`, kiểm tra lại từng trang slide không tràn khung, không lệch bảng; đồng bộ bản báo cáo chuẩn HUTECH 71 trang và slide vào thư mục `docs/final_submission/` trên kho lưu trữ GitHub.
  - Tổ chức diễn tập báo cáo theo phân vai 3 thành viên (căn đúng thời lượng 12–15 phút), hoàn tất phiếu báo cáo tiến độ Tuần 10 và cập nhật `README.md` tổng kết trọn vẹn lộ trình 10 tuần.

## 3. Kết quả đạt được & Sản phẩm bàn giao
- Bộ **15 slide thuyết trình bảo vệ** hoàn chỉnh (đã xuất `.pptx` và `.pdf`, kèm 15 Speaker Notes tiếng Việt):
  - `docs/final_submission/Slide_Bao_Cao_Do_An_CTI_AI_Agent_HUTECH_Nhom15_Canva.pptx`
  - `docs/final_submission/Slide_Bao_Cao_Do_An_CTI_AI_Agent_HUTECH_Nhom15_Canva.pdf`
- Quyển **Báo cáo Đồ án Chuyên ngành chuẩn HUTECH** bản nộp cuối (71 trang, 6 chương, kiểm định OpenXML không lỗi):
  - `docs/final_submission/Bao_Cao_Do_An_CTI_AI_Agent_HUTECH_Chuan.docx`
  - `docs/final_submission/Bao_Cao_Do_An_CTI_AI_Agent_HUTECH_Chuan.pdf`
- Trọn bộ **Nhật ký & Phiếu báo cáo tiến độ Tuần 01 – Tuần 10** (`docs/weekly_logs/tuan_01.md` đến `tuan_10.md`, kèm bản `.docx`/`.pdf` đến Tuần 10).
- Toàn bộ mã nguồn hệ thống CTI-Sentinel được hợp nhất sạch sẽ vào nhánh `main` trên GitHub với **49/49 ca kiểm thử tự động đạt 100%**.

## 4. Khó khăn phát sinh & Hướng giải quyết
- **Mật độ chữ trên bản slide thử nghiệm đầu tiên còn dày và cỡ chữ trong hình nhỏ khi chiếu xa:** Nhóm đã rút gọn nội dung từng slide theo dạng từ khóa trọng tâm (tối đa 3–5 ý ngắn/trang), tách toàn bộ phần giải thích chi tiết xuống Speaker Notes và vẽ lại riêng bộ 6 biểu đồ phiên bản máy chiếu với kích thước chữ và độ tương phản tăng cường.
- **Đồng bộ nhất quán số liệu giữa mã nguồn, quyển báo cáo 71 trang và bộ 15 slide:** Nhóm tiến hành rà soát chéo 3 chiều trên toàn bộ các chỉ số trọng tâm (50 bài báo, 768 IOCs, Precision 98,44%, Recall 90,49%, F1 94,30%, 0% Hallucination, 100% AST/Sandbox hợp lệ, 4 lỗ hổng sâu đối chứng, Trust Score 94,5/100) trước khi xuất bản tệp nộp cuối.

## 5. Tổng kết 10 tuần thực hiện
- Nhóm 15 đã hoàn thành **100% mục tiêu đề tài** theo đúng tiến độ 10 tuần dưới sự hướng dẫn của **ThS. Đinh Phương Nam**: từ khảo sát – thiết kế kiến trúc, xây dựng bộ 50 bản tin CTI thật gán nhãn tay, phát triển hệ thống Hybrid Local AI Agent + xAI 4 tiêu chí + sinh/đồng bộ kỹ năng sống có kiểm chứng Fail-Closed Sandbox, cho tới hoàn thiện quyển báo cáo chuẩn HUTECH 71 trang và bộ slide bảo vệ 15 trang sẵn sàng ra hội đồng.
