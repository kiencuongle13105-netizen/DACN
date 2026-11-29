# BÁO CÁO TIẾN ĐỘ ĐỒ ÁN CHUYÊN NGÀNH – TUẦN 7
 1. Những công việc đã thực hiện trong tuần
 1.1. Nghiên cứu và lựa chọn mô hình AI
- Nghiên cứu các mô hình ngôn ngữ nhỏ (Small Language Model – SLM) phù hợp với hệ thống phát hiện Fileless Malware.
- Lựa chọn mô hình Qwen2.5-1.5B làm mô hình nền để thực hiện fine-tuning.
- Sử dụng mô hình có kích thước nhỏ nhằm giảm mức tiêu thụ tài nguyên phần cứng và hướng đến giảm thời gian suy luận so với mô hình sử dụng ở các tuần trước.
- Xây dựng quy trình huấn luyện AI trên Google Colab sử dụng GPU T4.
1.2. Thu thập và xử lý dữ liệu huấn luyện
Nhóm đã thu thập dữ liệu từ hai bộ dữ liệu phục vụ nghiên cứu an toàn thông tin:
Nguồn 1: WASP Process Snapshots
- Nguồn lưu trữ: Mendeley Data.
- Giấy phép: CC BY 4.0.
- Đường dẫn: https://doi.org/10.17632/gj8vp49xm5.1
- Dữ liệu cung cấp thông tin về các tiến trình trên hệ điều hành Windows, bao gồm các mẫu có hành vi độc hại và lành tính.
- Số lượng mẫu được sử dụng: 6.182 mẫu.
  - BENIGN: 4.286 mẫu.
  - MALICIOUS: 1.896 mẫu.
Nguồn 2: WinLOLBIN-GT
- Nguồn lưu trữ: Zenodo.
- Giấy phép: CC BY 4.0.
- Đường dẫn: https://doi.org/10.5281/zenodo.20533434
- Dữ liệu phục vụ nghiên cứu các hành vi sử dụng công cụ hợp pháp có sẵn trên Windows, bao gồm những hành vi có thể bị lợi dụng để thực hiện tấn công.
- Số lượng mẫu được sử dụng: 1.000 mẫu.
  - BENIGN: 500 mẫu.
  - MALICIOUS: 500 mẫu.
Sau khi thu thập, nhóm thực hiện chuẩn hóa dữ liệu, chuyển đổi sang định dạng phù hợp với phương pháp Supervised Fine-Tuning (SFT), xây dựng cấu trúc đầu vào và đầu ra JSON phục vụ quá trình huấn luyện AI.
Tổng số lượng dữ liệu được chuẩn bị là 7.182 mẫu, được chia thành ba tập:
- Training: 5.744 mẫu.
- Validation: 719 mẫu.
- Testing: 719 mẫu.
 1.3. Thực hiện huấn luyện mô hình AI
Nhóm sử dụng phương pháp QLoRA kết hợp lượng tử hóa NF4 4-bit để giảm lượng tài nguyên GPU cần thiết trong quá trình fine-tuning.
Mô hình được huấn luyện theo phương pháp có giám sát, tập trung tính toán loss trên phần phản hồi của AI nhằm giúp mô hình học cách phân tích và đưa ra kết quả theo cấu trúc yêu cầu.
Kết quả huấn luyện:
- Tên mô hình: DACN-SLM-1.5B-v1.
- Mô hình nền: Qwen2.5-1.5B.
- Phương pháp huấn luyện: QLoRA NF4 4-bit.
- Môi trường huấn luyện: Google Colab – GPU T4.
- Số Epoch: 1/1.
- Số bước huấn luyện: 601/601.
- Training Loss: 0.002688.
- Validation Loss: 0.004051.
- Tiến độ huấn luyện: 100%.
Quá trình huấn luyện đã hoàn thành và mô hình đã được lưu dưới dạng LoRA Adapter trên Google Drive.
 1.4. Xây dựng cơ chế lưu và khôi phục quá trình huấn luyện
- Xây dựng cơ chế tự động lưu checkpoint trong quá trình huấn luyện.
- Cho phép tiếp tục huấn luyện từ checkpoint gần nhất khi môi trường Google Colab bị gián đoạn.
- Thực hiện chuyển dữ liệu và checkpoint sang tài khoản Google Drive khác.
- Khôi phục quá trình huấn luyện từ checkpoint đã lưu và tiếp tục đến bước 601 mà không cần huấn luyện lại từ đầu.
- Lưu trữ mã nguồn huấn luyện, trọng số LoRA Adapter, tokenizer và các thông tin phục vụ triển khai mô hình sau này.
 1.5. Xây dựng chương trình đánh giá mô hình
Xây dựng chương trình đánh giá và so sánh giữa mô hình Qwen2.5-1.5B gốc và mô hình DACN-SLM-1.5B-v1 sau khi fine-tuning trên tập dữ liệu kiểm thử độc lập.
Các chỉ số đánh giá được xây dựng bao gồm:
- Accuracy, Precision, Recall và F1-score.
- TP, FP, TN và FN.
- Tỷ lệ báo nhầm (FPR).
- Tỷ lệ bỏ sót (FNR).
- Tỷ lệ phản hồi đúng định dạng JSON.
- Tỷ lệ phản hồi đúng cấu trúc JSON yêu cầu.
Tuy nhiên, quá trình đánh giá chưa hoàn thành do giới hạn tài nguyên GPU miễn phí của Google Colab.
 2. Những vấn đề còn gặp phải
 2.1. Giới hạn tài nguyên huấn luyện và đánh giá AI
Quá trình huấn luyện phụ thuộc vào tài nguyên GPU miễn phí của Google Colab. Trong quá trình thực hiện, phiên làm việc bị gián đoạn và nhóm phải chuyển dữ liệu sang tài khoản Google khác để tiếp tục huấn luyện.
Mặc dù đã hoàn thành fine-tuning, quá trình đánh giá trên tập kiểm thử độc lập mất nhiều thời gian và chưa hoàn thành do hết tài nguyên GPU miễn phí.
Vì vậy, nhóm chưa có đầy đủ các chỉ số đánh giá để khẳng định mức độ cải thiện của mô hình sau khi huấn luyện so với mô hình gốc.
 2.2. Vấn đề lựa chọn phương án triển khai mô hình AI
Hiện tại, nhóm vẫn đang cân nhắc giữa hai phương án triển khai mô hình AI sau khi fine-tuning.
Phương án 1: Chạy AI bên ngoài hệ thống Agent
Mô hình AI được triển khai thông qua LM Studio hoặc một AI Server riêng. Agent thu thập thông tin tiến trình và gửi dữ liệu đến AI thông qua API để phân tích, sau đó nhận kết quả phản hồi.
Ưu điểm:
- Dễ triển khai, bảo trì và thay đổi mô hình AI.
- Tận dụng tài nguyên phần cứng của máy Host.
- Giảm mức tiêu thụ tài nguyên trên máy được giám sát.
- Có thể triển khai một AI Server phục vụ nhiều Agent.
Nhược điểm:
- Phụ thuộc vào kết nối mạng và trạng thái hoạt động của AI Server.
- Phát sinh độ trễ trong quá trình truyền nhận dữ liệu.
- Agent không thể sử dụng chức năng phân tích AI khi mất kết nối với Server.
Phương án 2: Tích hợp trực tiếp mô hình AI vào hệ thống Agent**
Mô hình AI được tích hợp trực tiếp vào chương trình Agent, cho phép Agent thực hiện phân tích và đưa ra quyết định ngay trên máy được giám sát mà không cần gửi dữ liệu đến AI Server bên ngoài.
Ưu điểm:
- Tăng tính độc lập và tự chủ của hệ thống Agent.
- Không phụ thuộc vào kết nối mạng với AI Server.
- Loại bỏ độ trễ truyền nhận dữ liệu giữa Agent và AI Server.
- Có khả năng hoạt động trong môi trường ngoại tuyến.
Nhược điểm:
- Tiêu thụ thêm tài nguyên RAM, CPU hoặc GPU trên máy được giám sát.
- Làm tăng dung lượng và độ phức tạp khi triển khai Agent.
- Có thể ảnh hưởng đến hiệu suất hoạt động của máy được giám sát.
- Cần tối ưu và lượng tử hóa mô hình để phù hợp với các máy có cấu hình phần cứng thấp.
Hiện tại, nhóm chưa quyết định phương án triển khai chính thức vì cần thực hiện thêm các bài kiểm thử về tốc độ suy luận, mức tiêu thụ tài nguyên và khả năng hoạt động ổn định của từng phương án.
 2.3. Vấn đề độ trễ trong quá trình phát hiện và xử lý Fileless Malware
Mặc dù hệ thống ở các tuần trước đã được bổ sung cơ chế FAST_RULE để tạm dừng tiến trình nghi ngờ trước khi AI đưa ra quyết định, vẫn tồn tại trường hợp tiến trình kết thúc trước khi Agent kịp can thiệp.
Việc sử dụng mô hình SLM 1.5B được kỳ vọng sẽ giúp giảm thời gian suy luận. Tuy nhiên, nhóm chưa tích hợp mô hình mới vào Agent nên chưa thể xác định mức độ cải thiện thực tế.
Ngoài ra, cần tiếp tục tối ưu độ trễ từ thời điểm hệ thống ghi nhận sự kiện, Agent tiếp nhận sự kiện, FAST_RULE xử lý cho đến khi tiến trình được tạm dừng.
 2.4. Các vấn đề cần tiếp tục giải quyết
- Hoàn thành đánh giá mô hình AI trên tập kiểm thử độc lập.
- So sánh kết quả giữa mô hình gốc và mô hình sau fine-tuning.
- Nghiên cứu xuất và lượng tử hóa mô hình sang định dạng phù hợp để triển khai thực tế.
- Lựa chọn phương án chạy AI bên ngoài hoặc tích hợp trực tiếp vào Agent.
- Tích hợp mô hình DACN-SLM-1.5B-v1 vào hệ thống hiện tại.
- Kiểm thử lại bằng Atomic Red Team và các script quản trị lành tính.
- Đánh giá tỷ lệ phát hiện, tỷ lệ báo nhầm, thời gian tạm dừng tiến trình và tỷ lệ tiến trình kết thúc trước khi bị chặn.
- Tiếp tục hoàn thiện hệ thống hướng đến khả năng phát hiện, phân tích và xử lý Fileless Malware hoàn toàn tự động.