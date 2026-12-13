
# BÁO CÁO TIẾN ĐỘ WEEK 9 - NHÓM 18
## 1. Công việc đã thực hiện

### 1.1. Xây dựng và bổ sung dữ liệu huấn luyện

Trong tuần này, nhóm bổ sung dữ liệu lành tính thu thập trực tiếp
từ môi trường Windows VMware, kết hợp với bộ dữ liệu WinLOLBIN
để huấn luyện mô hình AI V3.

| Nguồn dữ liệu | BENIGN | MALICIOUS | Tổng |
|---|---:|---:|---:|
| WinLOLBIN | 500 | 500 | 1000 |
| Windows VMware | 583 | 0 | 583 |
| Tổng cộng | 1083 | 500 | 1583 |

Dữ liệu WinLOLBIN cung cấp các mẫu hành vi sử dụng công cụ
hợp pháp của Windows trong cả ngữ cảnh lành tính và độc hại.

Dữ liệu Windows VMware được thu thập từ các hoạt động
thực tế trong môi trường máy ảo, nhằm bổ sung những hành vi
sử dụng Windows thông thường cho mô hình.

Các thông tin telemetry phục vụ phân tích bao gồm:

- Tên tiến trình.
- Tiến trình cha.
- Câu lệnh thực thi (Command Line).
- Loại sự kiện (Event ID).
- Nhãn phân loại hành vi.

Dữ liệu được phân chia như sau:

| Dataset | BENIGN | MALICIOUS | Tổng |
|---|---:|---:|---:|
| Training | 663 | 302 | 965 |
| Validation | 208 | 104 | 312 |
| Testing | 212 | 94 | 306 |
| Tổng cộng | 1083 | 500 | 1583 |

Mục đích của việc bổ sung dữ liệu BENIGN là cải thiện khả năng
phân biệt giữa hành vi quản trị Windows thông thường và hành vi
lạm dụng công cụ hệ thống để thực hiện Fileless Malware.

### 1.2. Huấn luyện mô hình AI V3

Sử dụng kỹ thuật QLoRA để fine-tune mô hình
Qwen2.5-1.5B-Instruct với bộ dữ liệu đã xây dựng.

| Tham số | Giá trị |
|---|---|
| Base Model | Qwen2.5-1.5B-Instruct |
| Phương pháp | QLoRA |
| LoRA Rank | 16 |
| LoRA Alpha | 16 |
| Learning Rate | 5e-5 |
| Epochs | 2 |
| Context Length | 2048 |
| Training Seed | 3407 |
| Best Checkpoint | 40 |
| Training Time | Khoảng 43 phút |

Sau khi huấn luyện, nhóm chuyển đổi adapter sang định dạng
GGUF để triển khai mô hình trên CPU của máy ảo Windows.

Thực hiện kiểm thử 4 mức LoRA Scale: 0.25, 0.5, 0.75 và 1.0.

Lựa chọn Scale 1.0 để tích hợp vào hệ thống EDR.

### 1.3. Cải tiến hệ thống EDR

- Tích hợp AI V3 vào hệ thống EDR.
- Duy trì kiến trúc Two-stage Detection và Fast Rule Engine.
- Bổ sung Adaptive ReAct, cho phép kết thúc phân tích sớm
  đối với các sự kiện được xác nhận lành tính.
- Giới hạn số lượt điều tra ReAct từ 2 xuống 1 nhằm giảm
  thời gian suy luận trên CPU.
- Duy trì khả năng AI tự lựa chọn công cụ điều tra:
  - Process Tree.
  - Memory Metadata.
  - Network Connections.
  - Event Correlation.
- Khắc phục lỗi tồn đọng hàng đợi hơn 1.200 sự kiện.
- Khắc phục lỗi đối chiếu Decision Audit và Model Version.
- Kiểm thử hệ thống bằng Atomic Red Team.
- Tích hợp chương trình kiểm chứng Real Response.
- Thực hiện so sánh sơ bộ với Windows Defender.

## 2. Kết quả đạt được

### 2.1. Kết quả kiểm định LoRA Scale

Đánh giá trên 136 mẫu shell thuộc Validation Set.

| LoRA Scale | Accuracy | Detection Rate | FPR |
|---|---:|---:|---:|
| 0.25 | 19.12% | 100% | 98.21% |
| 0.50 | 69.12% | 100% | 37.50% |
| 0.75 | 90.44% | 100% | 11.61% |
| 1.00 | 91.18% | 100% | 10.71% |

Scale 1.0 đạt kết quả tốt nhất trong bốn cấu hình được thử nghiệm,
tuy nhiên FPR trên Validation Set vẫn chưa đạt mục tiêu dưới 5%.

### 2.2. Kết quả đánh giá AI V3

Đánh giá mô hình GGUF trên 126 mẫu shell thuộc Test Set,
bao gồm 101 mẫu BENIGN và 25 mẫu MALICIOUS.

| Chỉ số | Kết quả |
|---|---:|
| Accuracy | 98.41% |
| Detection Rate | 100% |
| False Positive Rate | 1.98% |
| Macro F1-score | 97.58% |
| Latency trung bình | 1.759s |
| JSON hợp lệ | 100% |

Confusion Matrix:

| Actual / Predicted | BENIGN | MALICIOUS |
|---|---:|---:|
| BENIGN | 99 | 2 |
| MALICIOUS | 0 | 25 |

Mô hình phát hiện đúng 25/25 mẫu độc hại và nhận diện đúng
99/101 mẫu lành tính.

Đây là kết quả đánh giá offline trên dữ liệu telemetry
đã lưu, không phải kết quả phát hiện mã độc trực tiếp.

### 2.3. Kết quả Atomic Red Team

| Test | MITRE ATT&CK | Hành vi | AI Classification | Latency |
|---|---|---|---|---:|
| AT01 | T1057 | Get-Process | MALICIOUS | 18.110s |
| AT02 | T1124 | Get-Date | BENIGN | 4.235s |
| AT03 | T1082 | Get-PSDrive | MALICIOUS | 13.016s |
| AT04 | T1057 | tasklist | BENIGN | 4.031s |

Kết quả tổng hợp:

| Chỉ số | Kết quả |
|---|---:|
| Atomic Execution Success | 4/4 |
| EDR Audit Matching | 100% |
| Audit Timeout | 0 |
| AI Latency trung bình | 9.848s |
| False Positive Rate | 50% |
| Adaptive Early Exit | 2/4 |
| ReAct Investigation | 2/4 |
| Fast Rule Match | 0/4 |

AI tự lựa chọn Event Correlation trong hai trường hợp
cần điều tra bổ sung.

Thời gian xử lý trung bình:

- Adaptive Early Exit: 4.133s.
- ReAct Investigation: 15.563s.

Bốn bài Atomic thuộc nhóm Discovery lành tính có kiểm soát,
do đó chưa thể sử dụng kết quả này để tính Detection Rate
đối với Fileless Malware thực tế.

### 2.4. Kết quả Real Response

- Kết thúc tiến trình thử nghiệm thật thành công.
- Đối chiếu Decision Audit thành công.
- Thời gian thực hiện Termination: 10.609ms.
- Tổng thời gian phản ứng: 27.250s.
- Xác minh tiến trình đã kết thúc: PASS.

Phản ứng thật được thực hiện tự động bằng chương trình demo
trên tiến trình do chính chương trình khởi tạo và được cấp quyền.

Controller chính vẫn hoạt động ở chế độ SIMULATION_ONLY.
Chưa chứng minh khả năng AI tự động triệt tiêu mã độc thực tế.

### 2.5. So sánh kết quả với tuần trước

| Tiêu chí | Week 8 | Week 9 |
|---|---|---|
| AI Model | V1 | V3 |
| LoRA Scale | 0.25 | 1.0 |
| Dữ liệu VMware bổ sung | Chưa có tập mới | 583 mẫu |
| Fast Rule Engine | Có | Có |
| Two-stage Detection | Có | Có |
| Adaptive ReAct | Không | Có |
| Số lượt điều tra tối đa | 2 | 1 |
| AI Latency | 19.766s | 9.848s |
| FPR trên Atomic Discovery | 100% | 50% |
| Audit Matching | 100% | 100% |
| Real Response | Kiểm thử riêng | Tích hợp benchmark |

Kết quả cải tiến:

- Giảm khoảng 50.18% thời gian phân tích trung bình.
- Tốc độ phân tích tăng khoảng 2.01 lần.
- Giảm FPR trên Atomic Discovery từ 100% xuống 50%.
- Cải thiện khả năng phân biệt hành vi lành tính.
- Tích hợp thành công AI V3 và Adaptive ReAct.
- Kiểm chứng thành công Real Response trong benchmark.

### 2.6. So sánh sơ bộ với Windows Defender

| Tiêu chí | Windows Defender | EDR V4.2 |
|---|---:|---:|
| Số bài Atomic Discovery | 4 | 4 |
| Cảnh báo độc hại ghi nhận | 0 | 2 |
| FPR quan sát được | 0% | 50% |
| SLM tự fine-tune của nhóm | Không | Có |
| ReAct Investigation của nhóm | Không | Có |
| Detection Rate trực tiếp | Chưa đo | Chưa đo |
| Real Response trong demo | Chưa kiểm thử | PASS |

Windows Defender được giữ hoạt động trong suốt quá trình
kiểm thử.

Hiện tại Windows Defender có tỷ lệ cảnh báo sai thấp hơn
trên bốn bài Discovery.

Chưa đủ kết quả thực nghiệm để kết luận EDR của nhóm
có khả năng phát hiện và triệt tiêu Fileless Malware
tốt hơn Windows Defender.

## 3. Vấn đề đang gặp phải

### 3.1. Dữ liệu huấn luyện

- Dữ liệu Windows VMware mới chỉ bao gồm 583 mẫu BENIGN
  được thu thập trong một phiên môi trường thực nghiệm.
- Số lượng mẫu độc hại còn hạn chế, chủ yếu đến từ WinLOLBIN.
- Dữ liệu WinLOLBIN có nguồn gốc tổng hợp, chưa đại diện
  đầy đủ cho telemetry mã độc trong môi trường thực tế.
- Chưa có tập kiểm thử độc lập từ nhiều môi trường Windows.
- Kết quả offline tốt nhưng chưa phản ánh đầy đủ chất lượng
  phát hiện khi triển khai trực tiếp.

### 3.2. Mô hình AI

- FPR trên Validation Set vẫn ở mức 10.71%.
- FPR khi kiểm thử Atomic Discovery vẫn ở mức 50%.
- AI nhận diện nhầm các câu lệnh quản trị thông thường
  như Get-Process và Get-PSDrive thành MALICIOUS.
- Thời gian suy luận AI vẫn chiếm phần lớn độ trễ phản ứng.

### 3.3. Kiến trúc EDR

- Fast Rule Engine chưa được kiểm thử đầy đủ với các hành vi
  Fileless Malware.
- Chưa đo được thời gian phát hiện và ngăn chặn của Fast Rule.
- ReAct chưa kiểm chứng đầy đủ khả năng lựa chọn Process Tree,
  Memory Metadata và Network Connections trong benchmark mới.
- Chưa hoàn thiện cơ chế tự động triệt tiêu Fileless Malware
  dựa trên kết quả phân tích và bằng chứng của AI.

### 3.4. Thực nghiệm và đánh giá

- Số lượng bài Atomic Red Team còn hạn chế.
- Chưa đo Detection Rate trên tập hành vi độc hại trực tiếp.
- Chưa đo Containment Rate đối với Fileless Malware.
- Chưa hoàn thành benchmark đầy đủ với Windows Defender.
- Chưa hoàn thành so sánh Single-stage với Two-stage.
- Chưa hoàn thành đối chứng Sysmon + Sigma trên cùng tập kiểm thử.
