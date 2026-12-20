# BÁO CÁO TIẾN ĐỘ ĐỒ ÁN CHUYÊN NGÀNH – TUẦN 10

**Nhóm 18**  
**Đề tài** Phát hiện và triệt tiêu Fileless Malware ứng dụng AI

## 1. Những công việc đã thực hiện trong tuần

Trong tuần cuối, nhóm tập trung hoàn thiện DACN EDR V6.2 trên máy ảo Windows 10. Nhóm theo dõi từng sự kiện từ lúc Windows ghi nhận tiến trình đến khi hệ thống đưa ra quyết định. Với các trường hợp được phép phản ứng trong môi trường thử nghiệm, nhóm kiểm tra thêm tiến trình và tệp sau khi xử lý.

### 1.1. Hoàn thiện hệ thống EDR

Nhóm rà soát cách Sensor đọc sự kiện Sysmon từ Windows Event Log và chuẩn hóa thông tin về tiến trình, tiến trình cha, dòng lệnh và thời điểm phát sinh sự kiện. Đối với sự kiện tạo tiến trình, hệ thống kiểm tra nhanh theo luật trước khi đưa dữ liệu vào hàng đợi SQLite. Nhờ tách khâu thu thập khỏi khâu phân tích bằng AI, Sensor có thể tiếp tục nhận sự kiện trong lúc mô hình đang xử lý.

![Kiến trúc DACN EDR V6.2 trên Windows](docs/EDR_System_Architecture.png)

### 1.2. Chuẩn bị dữ liệu và cải tiến AI

- Nhóm khảo sát các nguồn dữ liệu công khai và chuẩn hóa dữ liệu WinLOLBIN cùng dữ liệu lành tính thu trên Windows 10. Khi thu dữ liệu, nhóm ghi lại các thao tác như đọc tệp, xem thông tin máy và xử lý văn bản bằng PowerShell hoặc CMD.
- Nhóm đối chiếu từng thao tác với tiến trình tương ứng trong Sysmon trước khi gắn nhãn. Các sự kiện nền chưa rõ nguồn gốc được để riêng. Nhóm cũng rà soát những mẫu trùng lặp và kiểm tra khả năng giao thoa với dữ liệu đã dùng.
- Nhóm đã huấn luyện DACN-SLM V4.1 bằng phương pháp LoRA trên Google Colab và thử nạp adapter cùng mô hình nền dạng GGUF trên Windows. Khi đối chiếu kết quả phân loại, nhóm kiểm tra lại thứ tự các trường dữ liệu, cách ẩn thông tin cá nhân và nội dung gửi cho mô hình.

### 1.3. Hoàn thiện AI Agent và cơ chế điều tra ReAct

Sau khi phân loại ban đầu, AI Agent có thể chọn công cụ để tìm thêm thông tin. Nhóm đã kiểm tra việc truy lại quan hệ cha – con bằng ProcessGuid và ParentProcessGuid, đọc thông số sử dụng bộ nhớ, xem các kết nối mạng còn mở và tìm sự kiện liên quan.

Nhóm tách riêng trường hợp chưa truy vấn, không thể truy cập dữ liệu và đã truy vấn nhưng không tìm thấy kết quả. Khi xem lại nhật ký, nhóm có thể biết AI đã dùng công cụ nào, nhận được thông tin gì và có thay đổi nhận định hay không. Hệ thống kiểm tra bằng chứng và điều kiện phản ứng riêng trước khi controller thực hiện hành động.

### 1.4. Hoàn thiện phản ứng và phục hồi

- Nhóm tích hợp thao tác kết thúc tiến trình vào controller của EDR. Trong lab, bộ thử tạo và đăng ký tiến trình con vô hại. Controller kiểm tra quyền sở hữu, danh tính, nhật ký quyết định và trạng thái hoạt động của tiến trình trước khi xử lý.
- Nhóm đối chiếu sự kiện tạo và kết thúc tiến trình với mã thoát và nhật ký phản ứng. Nhóm theo dõi thêm các tiến trình lành tính chạy cùng lúc để kiểm tra nguy cơ kết thúc nhầm. Các trường hợp tiến trình tự thoát hoặc được dọn dẹp sau bài thử được tách riêng.
- Với tệp do bộ thử tạo, nhóm sao lưu trước khi cách ly, theo dõi khả năng tệp xuất hiện trở lại rồi phục hồi và so sánh SHA-256 với bản gốc.

Chế độ vận hành mặc định vẫn mô phỏng phản ứng. Việc xử lý được tiến trình và tệp do nhóm quản lý trong lab chưa đủ để kết luận hệ thống triệt tiêu được Fileless Malware thực tế.

### 1.5. Kiểm thử và chuẩn bị bàn giao

Nhóm đã thực hiện các bài Discovery của Atomic Red Team trên máy ảo, gồm xem danh sách tiến trình, ngày giờ và ổ đĩa. Khi xem lại cảnh báo nhầm ở thao tác liệt kê ổ đĩa, nhóm thấy AI đã nhận định sai ngay từ lượt đầu. Công cụ tương quan không tìm thêm được bằng chứng nên hệ thống chuyển trường hợp này sang bước xem xét.

Nhóm dùng lại các bản ghi đã thu để đối chiếu ngoại tuyến, xem xét chi phí của từng lượt suy luận và tìm phần xử lý lặp lại. Cuối tuần, nhóm kiểm tra tích hợp, tách các chương trình nghiên cứu khỏi bản vận hành, rà soát thư viện phụ thuộc và viết lại hướng dẫn cài đặt trên Windows.

## 2. Những công việc đang tiếp tục thực hiện

- Hoàn tất việc chuyển đổi và đối chứng các cấu hình GGUF. Phần đánh giá GGUF trên Colab vẫn đang thực hiện.
- Đối chiếu kết quả giữa Colab và Windows để lựa chọn mô hình triển khai phù hợp. Nhóm vẫn giữ cấu hình mặc định hiện có trong thời gian đánh giá.
- Hoàn thiện kiểm thử cuối cùng, xem lại các trường hợp thiếu sự kiện kết thúc tiến trình và chuẩn bị nội dung demo bảo vệ đồ án.
