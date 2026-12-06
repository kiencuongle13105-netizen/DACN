BÁO CÁO TIẾN ĐỘ TUẦN 8 – NHÓM 18

1 Thực nghiệm với Atomic Red Team

 Các kịch bản kiểm thử

Nhóm sử dụng Atomic Red Team chính thức để mô phỏng các kỹ thuật Discovery thuộc MITRE ATT&CK Framework.

AT01 – T1057: Process Discovery

- Sử dụng Get-Process để thu thập danh sách tiến trình đang hoạt động.
- Kiểm tra khả năng thu thập sự kiện và phân tích hành vi tiến trình của EDR.

AT02 – T1124: System Time Discovery

- Sử dụng Get-Date để thu thập thông tin thời gian hệ thống.
- Đánh giá khả năng phân biệt hành vi Discovery lành tính và hành vi đáng ngờ.

AT03 – T1082: System Information Discovery

- Thu thập thông tin ổ đĩa và tài nguyên hệ thống.
- Kiểm tra khả năng phân tích ngữ cảnh và lựa chọn công cụ điều tra của ReAct Agent.

AT04 – T1057: Process Discovery

- Sử dụng tasklist để liệt kê các tiến trình Windows.
- Kiểm tra khả năng ghi nhận sự kiện từ tiến trình thực thi trung gian.

Quy trình thực nghiệm

- Khởi động EDR, Sysmon và Windows Defender.
- Thực thi từng bài kiểm thử bằng Invoke-AtomicRedTeam.
- Lưu thông tin thực thi, Technique ID, Process ID và Exit Code.
- Đối chiếu tiến trình thực thi với Decision Audit của EDR.
- Thu thập kết quả phân loại ban đầu và kết quả sau ReAct.
- Ghi nhận các công cụ điều tra được lựa chọn.
- Đo thời gian phân tích của mô hình.
- Thu thập Windows Defender Operational Log trong khoảng thời gian kiểm thử.
- Lưu kết quả dưới định dạng CSV và JSON.

Kết quả thực nghiệm

Nhóm thực hiện hai lượt benchmark với cùng bộ bốn bài kiểm thử Atomic Red Team.

Kết quả tổng hợp:

- Tổng số lượt kiểm thử: 8.
- Số lượt thực thi thành công: 8/8.
- Số lượt đối chiếu được với EDR Audit: 8/8.
- Tỷ lệ đối chiếu sự kiện: 100%.
- Tỷ lệ cảnh báo MALICIOUS trước ReAct: 37,5%.
- Tỷ lệ cảnh báo MALICIOUS sau ReAct: 100%.
- Thời gian phân tích trung bình lần thứ nhất: 19,539 giây.
- Thời gian phân tích trung bình lần thứ hai: 19,992 giây.
- Thời gian phân tích trung bình của cả hai lần: 19,766 giây.
- Chênh lệch thời gian trung bình giữa hai lần: khoảng 2,32%.

Kết quả cho thấy hệ thống EDR có khả năng tự động thu thập sự kiện, phân tích bằng SLM, lựa chọn công cụ điều tra thông qua ReAct và lưu lại toàn bộ quá trình xử lý.

Tuy nhiên, các bài kiểm thử Atomic được lựa chọn là những hành vi Discovery lành tính có kiểm soát. Do đó, tỷ lệ đối chiếu sự kiện 100% không đồng nghĩa với Detection Rate trên mã độc đạt 100%.

So sánh với Windows Defender

Nhóm thực hiện kiểm thử EDR và Windows Defender đồng thời trên cùng môi trường, sử dụng cùng bộ kịch bản Atomic Red Team.

Windows Defender được duy trì hoạt động trong cả hai lượt thực nghiệm.

Các sự kiện được thu thập từ Windows Defender Operational Log bao gồm:

- Event ID 1116: phát hiện mối đe dọa.
- Event ID 1117: thực hiện hành động xử lý.
- Event ID 1118 và 1119: lỗi trong quá trình xử lý.
- Event ID 1121: ASR Block.
- Event ID 1122: ASR Audit.

 Kết quả Windows Defender

- Không ghi nhận sự kiện phát hiện mối đe dọa Event ID 1116 trong tám lượt kiểm thử.
- Không ghi nhận sự kiện xử lý mối đe dọa Event ID 1117 trong tám lượt kiểm thử.
- Tỷ lệ cảnh báo nhầm quan sát được trên tập kiểm thử: 0%.
- Không xác định được thời gian phát hiện do không phát sinh cảnh báo.

 Nhận xét

Windows Defender có kết quả tốt hơn về khả năng hạn chế cảnh báo nhầm trên tập hành vi lành tính được kiểm thử.

EDR của nhóm có ưu điểm về khả năng ghi nhận thông tin tiến trình, phân tích hành vi, tự động lựa chọn công cụ điều tra và cung cấp bằng chứng phục vụ quá trình đánh giá.

Tuy nhiên, chưa thể kết luận hệ thống EDR có khả năng phát hiện mã độc tốt hơn Windows Defender do tập thực nghiệm Atomic hiện tại chưa bao gồm các mẫu độc hại có ground truth dương tính.

  Thực nghiệm phản ứng tự động và kill tiến trình

Nhóm thực hiện kiểm thử khả năng tự động kết thúc tiến trình PowerShell thử nghiệm sau khi nhận được Decision Audit từ EDR.

Quy trình thực nghiệm:

- Khởi tạo tiến trình thử nghiệm do chương trình demo trực tiếp quản lý.
- EDR thu thập và phân tích sự kiện.
- Adapter demo tiếp nhận Decision Audit.
- Đối chiếu thông tin tiến trình.
- Thực hiện hành động kết thúc tiến trình.
- Xác minh tiến trình đã thực sự dừng.
- Lưu kết quả phản ứng và thời gian thực hiện.

Kết quả ba lượt thực nghiệm:

- Lần 1: Kill Latency 13,358 ms; End-to-end Latency 30,703 giây.
- Lần 2: Kill Latency 8,883 ms; End-to-end Latency 32,718 giây.
- Lần 3: Kill Latency 7,725 ms; End-to-end Latency 27,140 giây.

Kết quả tổng hợp:

- Số lượt kill thành công: 3/3.
- Tỷ lệ thành công của demo: 100%.
- Kill Latency trung bình: 9,989 ms.
- End-to-end Latency trung bình: 30,187 giây.
- Cả ba lượt đều xác minh tiến trình đã kết thúc.

Nhóm cũng thực hiện 21 điều kiện kiểm thử chính sách phản ứng và Controller trong chế độ mô phỏng. Toàn bộ các điều kiện kiểm thử đều đạt yêu cầu.

Cơ chế kill thật hiện được thực hiện thông qua adapter demo riêng, giới hạn trong phạm vi tiến trình con được cấp quyền trước. Controller chính vẫn hoạt động ở chế độ SIMULATION_ONLY.

Vì vậy, kết quả trên chứng minh khả năng thực hiện và xác minh hành động kết thúc tiến trình, chưa đại diện cho Containment Rate trên các cuộc tấn công thực tế.

 Tỷ lệ cảnh báo nhầm cao

Mô hình vẫn có xu hướng phân loại các hành vi PowerShell và Discovery lành tính thành MALICIOUS.

False Positive Rate trên tập Holdout đạt 76,47% và trên tập Atomic sau ReAct đạt 100%.

Đây là hạn chế lớn nhất ảnh hưởng đến khả năng triển khai hệ thống trong môi trường thực tế.

 Phạm vi thực nghiệm còn giới hạn

Các bài Atomic chính thức đã thực hiện chủ yếu thuộc nhóm Discovery và có tính chất lành tính trong môi trường kiểm thử.

Chưa có đủ dữ liệu thực nghiệm trực tiếp để đánh giá Detection Rate trên mã độc và so sánh toàn diện với Windows Defender.

Các bài kiểm thử hiện tại cũng chưa kích hoạt Fast Rule Hold trên hành vi tấn công thực tế.

Kết luận tuần 8

Trong tuần 8, nhóm đã thực hiện thành công quá trình kiểm thử và đánh giá nguyên mẫu EDR tích hợp SLM và ReAct Agent.

Các kết quả chính:

- Thực hiện thành công 8/8 lượt kiểm thử Atomic Red Team chính thức.
- Đối chiếu được 100% lượt thực thi với EDR Audit.
- Đánh giá Detection Rate đạt 88,24% trên tập Holdout V3.
- Thời gian phân tích thực tế trung bình đạt 19,766 giây.
- Hoàn thành so sánh với Windows Defender, Sysmon kết hợp Sigma và Single-stage.
- Kiểm chứng thành công 3/3 lượt kill thật tiến trình thử nghiệm.
- Kill Latency trung bình đạt 9,989 ms.
- Hoàn thành 21 điều kiện kiểm thử chính sách phản ứng và Controller.
- Tổng hợp dữ liệu thực nghiệm, thông số đánh giá và bằng chứng phục vụ báo cáo.

Kết quả cho thấy việc tích hợp SLM và ReAct Agent vào hệ thống EDR chạy cục bộ trên máy ảo Windows có tính khả thi.

Tuy nhiên, hệ thống vẫn cần cải thiện tỷ lệ cảnh báo nhầm, thời gian phân tích, khả năng thu thập thông tin điều tra và cơ chế phản ứng tự động trước khi có thể triển khai trong môi trường thực tế.