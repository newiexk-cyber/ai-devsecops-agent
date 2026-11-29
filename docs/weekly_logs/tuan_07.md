# Nhật ký Tuần 07 — Hiện thực hóa Module Hành Động Phòng Thủ Tức Thì, 1-Click Demo & Đo Lường Thực Nghiệm 50 Bài Báo

- **Thời gian:** 23/11/2026 – 29/11/2026
- **Giai đoạn:** Tích hợp toàn diện hệ thống, xây dựng module hành động phòng thủ (Defensive Actions), cơ chế 1-Click Demo và đánh giá thực nghiệm chuẩn bị cho Tuần 08
- **Nhánh Git liên quan:** `feat/cti-local-agent-skills`
- **GVHD hướng dẫn:** ThS. Đinh Phương Nam
- **Ý kiến chỉ đạo của GVHD:** Tập trung đẩy mạnh phần *Hành động (Action)* và *Demo thực nghiệm trực quan*, đảm bảo hệ thống vận hành trơn tru và có số liệu đo lường cụ thể trên 50 bài báo CTI chuẩn trước tuần báo cáo demo (Tuần 08).

## 1. Công việc từng thành viên trong tuần
- **Nguyễn Phi Phúc (`src/core/`):**
  - Xây dựng module thực thi hành động phòng thủ `action_enforcer.py` (`ActionEnforcer`), chuyển đổi trực tiếp kết quả phân tích CTI và Agent Skill thành các hành động phòng vệ cụ thể:
    1. *Network Firewall Block*: Tự động sinh và thực thi quy tắc chặn lưu lượng IP độc hại trên iptables (`iptables -A INPUT -s <IP> -j DROP`) và Windows Firewall (`netsh advfirewall`).
    2. *DNS Sinkhole*: Điều hướng tên miền C2 độc hại về địa chỉ vô hiệu `0.0.0.0` qua cấu hình dnsmasq và tệp hosts.
    3. *Endpoint Quarantine & Hunting*: Quét tìm tệp tin theo mã băm SHA256/MD5 trong môi trường sandbox, tự động chuyển vào kho cách ly an toàn (`.quarantine/vault`) và phân quyền cách ly (`chmod 000`).
    4. *Cơ chế Hoàn tác (Rollback) & Kiểm toán (Audit Trail)*: Gán mã định danh duy nhất (`AUD-...`) cho từng hành động, hỗ trợ hoàn tác 1-click phục hồi trạng thái hệ thống ban đầu mà không để lại tác dụng phụ.
  - Viết bộ kiểm thử TDD `tests/test_action_enforcer.py` xác minh toàn bộ chu trình lập kế hoạch, thực thi trong sandbox và hoàn tác.

- **Trần Minh Khang (`src/security/`):**
  - Chạy thực nghiệm bộ đánh giá Benchmark trên toàn bộ 50 bài báo CTI đã gán nhãn tay, so sánh chi tiết giữa phương pháp `Regex Baseline` truyền thống và `Hybrid AI Agent (Local LLM qwen2.5:3b)`:
    * Tỷ lệ hợp lệ cú pháp của kỹ năng phòng thủ Python sinh ra: **100% (50/50 bài)**.
    * Tỷ lệ bắt trúng mẫu thử dương tính trong Sandbox: **100%**.
    * Tỷ lệ báo động giả trên telemetry sạch: **0%**.
    * AI Agent giúp loại bỏ các tên miền nhiễu (domain tin tức, trang web của tổ chức bảo mật) mà biểu thức chính quy thường bắt nhầm, cải thiện rõ rệt chỉ số F1-Score.
  - Chuẩn hóa báo cáo kết quả thực nghiệm và lưu trữ lịch sử chấm điểm vào `data/benchmark/latest_benchmark_result.json`.

- **Nguyễn Nhật Lâm (`src/automation/`):**
  - Hiện thực hóa tính năng **1-Click End-to-End Demo** (`POST /api/demo/quick-run`): Tự động nạp bản tin tình báo mối đe dọa APT thực tế (chiến dịch khai thác lỗ hổng Palo Alto Networks CVE-2024-3400 của Cisco Talos), kích hoạt chuỗi phân tích AI Agent, sinh mã kỹ năng Python, kiểm chứng AST Sandbox và thực thi đồng loạt 3 hành động phòng thủ (Tường lửa, DNS Sinkhole, Cách ly tệp mã độc) chỉ với một cú nhấp chuột.
  - Cập nhật giao diện Dashboard: Bổ sung nút bấm chạy nhanh Demo nổi bật, bảng theo dõi các hành động phòng thủ kèm trạng thái thực thi thời gian thực và nút hoàn tác trực tiếp trên giao diện.
  - Rà soát toàn bộ tài liệu học tập trong thư mục `D:\01_TaiLieu_HocTap\đồ án\` và thư mục `docs/`: Chuẩn hóa tên đề tài từ các thuật ngữ cũ "Machine Learning" sang "AI AGENT", cập nhật thông tin GVHD ThS. Đinh Phương Nam và mốc thời gian các tuần báo cáo.
  - Đồng bộ đầy đủ các tệp báo cáo tiến độ Word từ Tuần 04 đến Tuần 08 (`BAO_CAO_TIEN_DO_TUAN_*.docx`) vào thư mục tài liệu dự án `docs/weekly_logs/`.

## 2. Khó khăn thực tế gặp phải & Cách giải quyết
- **Tránh việc báo trạng thái ENFORCED giả khi chưa thực thi thật:** Theo đúng khuyến nghị an toàn, nhóm phân tách rõ ràng các trạng thái thực thi: `PLANNED` (Đã lập kế hoạch) -> `SANDBOX_ENFORCED` (Đã kích hoạt trong môi trường giả lập kernel/network) -> `APPLIED` (Triển khai trên máy chủ thật) -> `ROLLED_BACK` (Đã hoàn tác). Mọi hành động đều kèm theo log chi tiết, lệnh thực thi và mã kiểm toán xác minh.
- **Xử lý các địa chỉ IP thử nghiệm trong chuẩn RFC 5737:** Trong các bản tin mẫu ban đầu, các dải IP tài liệu (`198.51.100.0/24`) bị bộ lọc địa chỉ private/reserved loại bỏ. Nhóm đã sử dụng mẫu IOC thực tế có IP định tuyến công cộng độc hại (`91.240.118.172`, `185.220.101.5`) để đảm bảo hệ thống nhận diện và sinh luật tường lửa chính xác 100%.

## 3. Kết quả đạt được & Sản phẩm bàn giao
- Hệ thống hoàn thiện 100% phần **Hành động (Action)** và **Demo tương tác trực quan**, sẵn sàng cho buổi báo cáo đánh giá tuần 8.
- Toàn bộ **36 ca kiểm thử tự động (Unit & Integration Tests)** đều vượt qua thành công trong thời gian dưới 8 giây (`36 passed`).
- Hoàn thành đầy đủ nhật ký tiến độ các tuần từ Tuần 01 đến Tuần 07 trên repository và hoàn thiện tệp báo cáo Word `BAO_CAO_TIEN_DO_TUAN_07.docx`.
- Chuẩn bị sẵn sàng kịch bản trình chiếu demo cho tuần tiếp theo (Tuần 08).
