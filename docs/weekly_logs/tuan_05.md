# Nhật ký Tuần 05 — Xây dựng Hunter Agent và Môi trường Sandbox Thử nghiệm

- **Thời gian:** 09/11/2026 – 15/11/2026
- **Giai đoạn:** Hiện thực hóa tác tử phòng thủ chủ động và môi trường Sandbox thử nghiệm kỹ năng
- **Nhánh Git liên quan:** `feat/cti-local-agent-skills`
- **GVHD hướng dẫn:** ThS. Đinh Phương Nam

## 1. Công việc từng thành viên trong tuần
- **Nguyễn Phi Phúc (`src/core/`):**
  - Hiện thực hóa động cơ thực thi của Hunter Agent, thiết lập cơ chế điều phối và nạp động các tệp kỹ năng Python (`agent_skill.py`) vào runtime.
  - Xây dựng module kiểm tra an toàn cây cú pháp trừu tượng (`ast.parse`) trong `skill_verifier.py`, phát hiện và chặn đứng mọi lời gọi nguy hiểm (`eval`, `exec`, `subprocess`, `os.system`, các import trái phép như `shutil`, `socket`).
  - Thiết kế cấu trúc Probe thử nghiệm: tự động sinh mẫu dương tính từ tập IOC đã trích xuất và mẫu âm tính từ telemetry sạch (như `8.8.8.8`, `google.com`) để đo lường khả năng bắt trúng và lọc nhiễu trong Sandbox.

- **Trần Minh Khang (`src/security/`):**
  - Xây dựng môi trường thử nghiệm cô lập phục vụ việc chạy thử kỹ năng mà không tác động tới hệ điều hành máy thật.
  - Chuẩn bị các kịch bản mẫu đe dọa thực tế gồm: kết nối C2 giả lập qua socket, mã băm tập tin backdoor và yêu cầu truy vấn tên miền độc hại.
  - Hoàn thiện module làm giàu dữ liệu IOC `enrichment_service.py` với các nguồn tin cậy miễn phí: Shodan InternetDB, Abuse.ch MalwareBazaar và OpenPhish, tuyệt đối không tạo điểm tin cậy giả khi nguồn cấp không phản hồi.

- **Nguyễn Nhật Lâm (`src/automation/`):**
  - Thiết kế các module kiểm tra lưu lượng mạng và quét tập tin trên hệ thống giả lập cho Hunter Agent.
  - Tối ưu hóa cơ chế timeout cho tiến trình rà soát: thiết lập ngưỡng ngắt tối đa 5 giây cho mỗi kỹ năng để ngăn chặn hiện tượng treo tiến trình hoặc duyệt thư mục vô hạn.
  - Cấu hình hạ tầng cơ sở dữ liệu SQLite ở chế độ `WAL (Write-Ahead Logging)` và `busy_timeout = 5000ms` nhằm tránh xung đột khóa cơ sở dữ liệu khi Hunter Agent đọc/ghi đồng thời với bộ thu thập tin tức.

## 2. Khó khăn thực tế gặp phải & Cách giải quyết
- **Kỹ năng quét tệp tin gây nghẽn tài nguyên CPU:** Khi rà soát mã băm trên cây thư mục sâu, kỹ năng duyệt đệ quy làm tăng tải hệ thống. Nhóm đã giới hạn phạm vi quét vào các thư mục mục tiêu định sẵn (`sandbox_vault`, `/tmp`, thư mục ứng dụng) và bổ sung cơ chế kiểm tra kích thước tệp trước khi tính hash.
- **Xung đột tên module khi nạp động nhiều kỹ năng liên tiếp:** Sử dụng không gian tên riêng biệt (`_build_restricted_globals`) khi gọi `exec(compile(...))` giúp cô lập hoàn toàn môi trường chạy của từng kỹ năng, tránh rò rỉ biến toàn cục giữa các lần thử nghiệm.

## 3. Kết quả đạt được & Sản phẩm bàn giao
- Hunter Agent vượt qua 100% các bài kiểm tra AST an toàn.
- Cơ chế Sandbox Probe phát hiện chính xác 100% mẫu dương tính và không ghi nhận bất kỳ cảnh báo giả nào trên mẫu âm tính.
- Hoàn thành tài liệu báo cáo tiến độ Tuần 05 đồng bộ `BAO_CAO_TIEN_DO_TUAN_05.docx`.
