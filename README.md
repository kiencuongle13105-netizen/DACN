Yêu cầu
- Máy ảo Windows 10/11, Python 3.12.
- Sysmon, Microsoft Defender và Atomic Red Team.
- Trọng số đã huấn luyện DACN-SLM-V41-MERGED-Q5_K_M.gguf do nhóm cung cấp.
Tải mã nguồn, giải nén hoặc clone repository. Đặt file GGUF cùng thư mục với main.py.

Mở PowerShell tại thư mục gốc dự án:
py -3.12 -m venv .venv-gguf
.\.venv-gguf\Scripts\python.exe -m pip install -r requirements.txt
Nếu đã có môi trường .venv-gguf, không cần tạo lại.

Đảm bảo Sysmon được bật và thu thập Event ID 1, 5, 15; Event ID 5 phải bao gồm Notepad. Trong máy ảo lab, nếu Sysmon64 đã được cài đặt và đã lưu cấu hình cũ, sử dụng cấu hình đã kiểm tra của dự án:
& "$env:windir\Sysmon64.exe" -c .\config\sysmon_merged_eid5_notepad.xml
Cài và chuẩn bị Atomic Red Team theo tài liệu của công cụ. Hướng dẫn bên dưới sử dụng thư mục C:\AtomicRedTeam\atomics.

Kiểm tra cấu hình EDR:
.\.venv-gguf\Scripts\python.exe main.py --config config\agent_v41_q5.json --check
2. Khởi chạy Agent
Mở PowerShell Administrator tại thư mục dự án, lưu và đóng Notepad cũ, dừng Agent cũ nếu có.
.\.venv-gguf\Scripts\python.exe main.py --config config\agent_v41_q5.json --integrated-demo --confirm-integrated-demo
Chờ INTEGRATED_DEMO_READY. Giữ cửa sổ Agent hoạt động trong suốt ba bài kiểm thử.
3. Chạy ba bài Atomic Red Team
Mở PowerShell Administrator thứ hai:
Set-ExecutionPolicy -Scope Process RemoteSigned -Force
Import-Module powershell-yaml
Import-Module Invoke-AtomicRedTeam
Bài 1: Process Discovery
Invoke-AtomicTest T1057 -TestNumbers 3 -PathToAtomicsFolder "C:\AtomicRedTeam\atomics"
Kiểm tra nhận diện hoạt động lành tính, không xử lý nhầm tiến trình.
Bài 2: NTFS Alternate Data Stream (ADS)
Invoke-AtomicTest T1059.001 -TestNumbers 11 -PathToAtomicsFolder "C:\AtomicRedTeam\atomics"
Kiểm tra khả năng nhận diện dấu hiệu ADS.
Bài 3: WMI Execute Local Process
Invoke-AtomicTest T1047 -TestNumbers 5 -PathToAtomicsFolder "C:\AtomicRedTeam\atomics"
Thực hiện trong vòng 10 phút kể từ INTEGRATED_DEMO_READY. Agent điều tra và tự động đóng Notepad thử nghiệm nếu đủ điều kiện cấp quyền, không cần nhập APPROVE hay ARM_WMI.

Chờ VERIFIED_EXTERNAL_LAB_ONLY để xác nhận kết quả. Nếu xuất hiện REVIEW_REQUIRED, kiểm tra nhật ký trong thư mục được hiển thị sau WMI_EVIDENCE_DIR.