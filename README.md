# DACN EDR V6.2

**Nhóm 18 · Phát hiện và triệt tiêu Fileless Malware ứng dụng AI**

DACN EDR là nguyên mẫu giám sát hành vi tiến trình trên Windows. Nhóm kết hợp luật phát hiện nhanh với mô hình ngôn ngữ nhỏ chạy cục bộ để tìm hành vi đáng ngờ, thu thập thêm bằng chứng và ghi lại căn cứ của từng quyết định.

[Báo cáo tuần 10](BaoCaoTuan10.md) · [Chuẩn bị mô hình](docs/MODELS.md)

## Kiến trúc và chức năng

![Kiến trúc DACN EDR V6.2 trên Windows](docs/EDR_System_Architecture.png)

- **Thu thập.** Sensor đọc Sysmon qua Windows Event Log. Khi có dữ liệu, hệ thống bổ sung thông tin từ nhật ký PowerShell và đối chiếu tiến trình theo GUID, PID và thời điểm.
- **Phát hiện.** Collector kiểm tra luật trên sự kiện tạo tiến trình, sau đó lưu sự kiện vào hàng đợi SQLite. Worker chuẩn bị dữ liệu cho mô hình nhúng.
- **Điều tra.** ReAct có thể chọn công cụ xem cây tiến trình, thông số bộ nhớ, kết nối mạng hiện tại hoặc các sự kiện liên quan. Agent ghi nhận giới hạn truy cập và kết quả quan sát.
- **Quyết định.** Hệ thống đánh giá bằng chứng và ghi riêng nhận định AI, quyết định chính sách và hành động. Chế độ khởi chạy mặc định là `SIMULATION_ONLY`.
- **Phục hồi trong lab.** Controller có nhánh riêng cho tiến trình con đã đăng ký và tệp thử nghiệm do hệ thống quản lý. Nhánh này kiểm tra quyền sở hữu, xác minh kết thúc, cách ly tệp, theo dõi tái xuất hiện và kiểm tra bản phục hồi bằng SHA-256.

## Mã nguồn

```text
agent/                     Pipeline, AI, ReAct, bằng chứng và controller
Sensor/                    Event Listener và truy vấn PowerShell
utils/                     Tiền xử lý dòng lệnh
config/agent.json          Cấu hình mẫu dùng khi khởi chạy
AI_Training_Week7/scripts/ Hợp đồng đầu vào, nhãn và ẩn danh dữ liệu
docs/                      Sơ đồ hệ thống và hướng dẫn model
main.py                    Điểm khởi chạy
requirements.txt           Thư viện Python
setup_gguf.ps1             Chuẩn bị môi trường
run_gguf.ps1               Kiểm tra tệp và khởi chạy
```

## Môi trường

Dùng Windows 10 x64 trên máy ảo được cấp quyền, Python 3.12 x64 và PowerShell 5.1. Máy cần có Sysmon đang ghi sự kiện và tài khoản được phép đọc kênh Microsoft-Windows-Sysmon/Operational. Dự án dùng pywin32, psutil, SQLite và llama-cpp-python trên CPU.

## Cài đặt và khởi chạy

Mở PowerShell tại thư mục có `main.py`. Kiểm tra phiên bản Python trước khi chạy script cài đặt. Nếu chính sách máy chặn script, liên hệ quản trị viên để sử dụng môi trường đã được phê duyệt.

```powershell
python --version
.\setup_gguf.ps1
.\.venv-gguf\Scripts\python.exe -B main.py --check
```

Script tạo môi trường riêng và cài các thư viện từ requirements.txt. Lệnh `--check` chỉ đọc cấu hình. Dòng `Pipeline: V5` trong kết quả là nhãn cũ của bước kiểm tra cấu hình.

Làm theo [hướng dẫn cài model](docs/MODELS.md) để đặt Qwen2.5-1.5B Q4_K_M và adapter LoRA V3 vào đúng thư mục. Sau khi đối chiếu hash, kiểm tra khả năng nạp mô hình rồi chạy agent.

```powershell
.\.venv-gguf\Scripts\python.exe -B main.py --check-model
.\run_gguf.ps1
```

Dừng bằng Ctrl+C. Tránh chạy đồng thời nhiều agent cùng theo dõi một nguồn sự kiện. Kiểm tra `data/heartbeat.json` để xem trạng thái và `data/decision_audit.jsonl` để đối chiếu quyết định. Hàng đợi nằm tại `data/pending_events.sqlite3`. Giữ các tệp vận hành trên máy được cấp quyền.

## Phạm vi sử dụng

- V4.1 đang được nghiên cứu. Bản vận hành giữ adapter V3. Trọng số và dữ liệu nội bộ được cung cấp riêng.
- Công cụ bộ nhớ đọc metadata. Kết nối đã đóng hoặc sự kiện thiếu có thể làm hạn chế việc điều tra.
- Lệnh khởi chạy thông thường chỉ hỗ trợ mô phỏng. Nhánh lab cần môi trường VMware phù hợp, Defender đang hoạt động, thư mục làm việc `evaluation/` đã chuẩn bị và bộ điều phối được cấp quyền riêng. Bộ thử không nằm trong gói mã nguồn này.
- Nhãn AI không cấp quyền can thiệp. Bằng chứng trên hiện vật vô hại trong lab chưa xác nhận khả năng triệt tiêu malware thực tế.
