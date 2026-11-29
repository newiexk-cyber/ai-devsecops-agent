# Nhật ký Tuần 06 — Phát triển Giao diện Điều khiển Trung tâm SOC Dashboard & Gán Nhãn Corpus 50 Bài

- **Thời gian:** 16/11/2026 – 22/11/2026
- **Giai đoạn:** Xây dựng giao diện web điều khiển trung tâm, API truyền phát thời gian thực và giao diện gán nhãn dữ liệu chuẩn
- **Nhánh Git liên quan:** `feat/cti-local-agent-skills`
- **GVHD hướng dẫn:** ThS. Đinh Phương Nam

## 1. Công việc từng thành viên trong tuần
- **Nguyễn Phi Phúc (`src/core/`):**
  - Tối ưu hóa chu trình suy luận của mô hình ngôn ngữ cục bộ `qwen2.5:3b` trên máy tính cá nhân (CPU Intel Core i5 / RAM 16GB).
  - Chuẩn hóa prompt hệ thống theo cơ chế Drop-Only (`dropped_iocs`), giới hạn số lượng token suy luận tối đa 512 token để tránh lỗi cắt ngang chuỗi JSON.
  - Bổ sung module ánh xạ kỹ thuật tấn công MITRE ATT&CK (`mitre_mapper.py`) với ranh giới từ ngữ nghiêm ngặt và lọc bỏ câu phủ định, giúp hiển thị ma trận kỹ thuật chính xác trên giao diện.

- **Trần Minh Khang (`src/security/`):**
  - Đọc và thẩm định chi tiết 50 bài báo an ninh mạng thu thập từ các nguồn uy tín hàng đầu (Cisco Talos, Palo Alto Unit 42, Kaspersky Securelist, Malwarebytes Labs).
  - Hoàn thiện tệp đáp án gán nhãn tay `cti_50_corpus.json` và `cti_50_corpus.csv`, phân loại chi tiết từng IOC (`IP`, `Domain`, `URL`, `SHA256`, `MD5`, `CVE`).
  - Viết module đánh giá toán học `evaluator.py`: tính toán các chỉ số `True Positive (TP)`, `False Positive (FP)`, `False Negative (FN)`, `Precision`, `Recall`, `F1-Score` và tỷ lệ hợp lệ cú pháp của kỹ năng phòng thủ.

- **Nguyễn Nhật Lâm (`src/automation/`):**
  - Xây dựng giao diện SOC Dashboard hoàn chỉnh với 4 phân hệ chính:
    1. *Phân tích CTI & XAI*: Hiển thị danh sách nguồn tin tức, trích xuất chỉ số kỹ thuật, thẻ làm giàu dữ liệu và trích dẫn văn bản minh chứng (XAI Citations).
    2. *Studio Sinh Agent Skill*: Hiển thị mã nguồn Python thực thi, đa dạng hóa schema công cụ (OpenAI Function, Claude Tool, Google Gemini, LangChain `@tool`) và kết quả kiểm chứng Sandbox.
    3. *Gán nhãn 50 bài & Benchmark*: Bảng đối chiếu thời gian thực giữa kết quả Agent trích xuất và nhãn con người đã duyệt.
    4. *Kiến trúc & Nhật ký Tuần*: Tài liệu tổng hợp kiến trúc hệ thống và phân công vai trò thành viên.
  - Triển khai các API FastAPI phục vụ tải file đính kèm (`.py`, STIX 2.1 JSON, báo cáo phân tích) và lưu trữ nhật ký phân tích vào SQLite.

## 2. Khó khăn thực tế gặp phải & Cách giải quyết
- **Tải dữ liệu 50 bài báo làm chậm giao diện:** Toàn văn 50 bài báo có dung lượng hơn 500KB văn bản thuần. Nhóm áp dụng kỹ thuật phân trang và tải danh sách tóm tắt ban đầu, chỉ tải chi tiết nội dung khi người dùng nhấp chọn từng bài báo.
- **Trình duyệt hiển thị chậm khi nhận dữ liệu lớn:** Tách biệt luồng xử lý giao diện người dùng, sử dụng kỹ thuật đệm dữ liệu phía Client và cập nhật DOM có chọn lọc theo từng thẻ trạng thái.

## 3. Kết quả đạt được & Sản phẩm bàn giao
- Giao diện web tải hoàn tất dưới 1 giây, hoạt động mượt mà tại địa chỉ `http://127.0.0.1:8080`.
- Hoàn thành giao diện gán nhãn tay 50 bài báo trực quan kèm gợi ý biểu thức chính quy.
- Hệ thống hỗ trợ chuyển đổi linh hoạt giữa chế độ `Hybrid Local LLM` và `Regex Baseline`.
- Hoàn thành tài liệu báo cáo tiến độ Tuần 06 đồng bộ `BAO_CAO_TIEN_DO_TUAN_06.docx`.
