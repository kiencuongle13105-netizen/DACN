# Cài mô hình riêng

Dùng bản GGUF do nhóm 18 cung cấp qua kho chia sẻ nội bộ đã được cấp quyền. Nếu đã có bản gốc, dùng lại các tệp đó. Chưa có liên kết tải công khai đã xác minh cho bộ trọng số và adapter của nhóm. Khi nhận quyền truy cập, tải từng tệp theo đúng tên, kiểm tra SHA-256 và đặt trong thư mục `AI_Training_Week7/models/` tính từ gốc mã nguồn.

- Base `qwen2.5-1.5b-instruct-q4_k_m.gguf`  
  `6a1a2eb6d15622bf3c96857206351ba97e1af16c30d7a74ee38970e434e9407e`
- Adapter mặc định `DACN-LoRA-V3-F16.gguf`  
  `8945aa4ab077ea64fbcf31ca9da1430d71074585ba63af25a8920a901b327aca`
- Adapter đối chứng tùy chọn `DACN-LoRA-V4-F16.gguf`  
  `c4c0df5e833ff7843e3896d247990a2bff810626bbe8d1cac1aae139fb20ffe0`

```powershell
New-Item -ItemType Directory -Force -Path .\AI_Training_Week7\models
# Sau khi đặt tệp vào thư mục trên
Get-FileHash .\AI_Training_Week7\models\*.gguf -Algorithm SHA256 | Format-List
```

Dừng nếu hash sai. Đổi tên adapter V4 thành V3 sẽ làm sai cấu hình đối chứng. Để chạy mặc định chỉ cần base và adapter V3. Sau khi kiểm tra, quay lại [hướng dẫn chạy](../README.md).
