# PRIVATE VAULT (Ứng dụng Desktop Quản lý Ảnh/Video Riêng tư với Xác thực Sinh trắc học & Mã hóa AES-256-GCM)

---

## 1. Giới thiệu tổng quan

**Private Vault** là ứng dụng desktop chạy trên Windows được thiết kế để lưu trữ, mã hóa và bảo vệ các tệp hình ảnh và video cá nhân. Ứng dụng kết hợp cơ chế nhận diện khuôn mặt kèm **thử thách người dùng thật chủ động (Active Liveness Detection)**, mã hóa từng khối tệp bằng **AES-256-GCM**, phân tách khóa theo mô hình Envelope Encryption với **Windows DPAPI**, và cơ sở dữ liệu mã hóa toàn diện bằng **SQLCipher**.

---

## 2. Điểm nổi bật về Kiến trúc & Bảo mật

1. **Envelope Encryption & Quản lý khóa phân tầng:**
   - **Master Key (MK):** Khóa ngẫu nhiên 256-bit được tạo bằng `os.urandom(32)` và bọc bởi **Windows DPAPI** (`CryptProtectData`), chỉ mở khóa khi người dùng xác thực thành công.
   - **HKDF Subkey Derivation:** Master Key dẫn xuất thành `K_kek` (Key Encryption Key theo RFC 3394), `K_db` (Khóa SQLCipher), và `K_bio` (Khóa mã hóa vector sinh trắc học).
   - **DEK riêng cho từng tệp (Data Encryption Key):** Mỗi tệp có một khóa DEK 256-bit độc lập được sinh ngẫu nhiên, giới hạn bán kính thiệt hại nếu một khóa bị lộ.
2. **Mã hóa tệp theo khối (Chunked Streaming AES-256-GCM):**
   - Không nạp toàn bộ video dung lượng lớn vào RAM. Video và ảnh được chia thành các khối 1MB, mã hóa và xác thực độc lập bằng 128-bit Authentication Tag.
   - Cơ chế sinh nonce đơn điệu: `base_iv ^ chunk_index` tuyệt đối không tái sử dụng nonce với cùng một DEK.
   - Bất kỳ byte nào bị can thiệp trái phép sẽ bị phát hiện ngay lập tức (`TamperedDataError`).
3. **Nhận diện khuôn mặt & Active Liveness trên CPU:**
   - Sử dụng mô hình **YuNet** (Face Detector) và **SFace** (Face Recognizer) của OpenCV Zoo, chạy cực nhanh và mượt mà trên CPU mà không cần GPU rời hay thư viện nặng.
   - **Thử thách Liveness ngẫu nhiên:** Hệ thống yêu cầu người dùng chớp mắt, quay trái, quay phải hoặc gật đầu theo chuỗi ngẫu nhiên, chống lại việc đưa ảnh tĩnh hoặc video phát lại trước webcam.
   - Vector khuôn mặt được mã hóa hai lớp trước khi lưu vào SQLite/SQLCipher; không bao giờ dùng vector khuôn mặt làm khóa mã hóa trực tiếp.
4. **Vệ sinh bộ nhớ & Cơ chế khóa tự động:**
   - Khi khóa kho hoặc thoát ứng dụng, các khóa bí mật trong RAM được ghi đè bằng `0` (`zero_memory`).
   - Tự động khóa sau khoảng thời gian không thao tác (Auto-lock on idle) và hỗ trợ nút khóa tức thì.
   - Cơ chế khóa lũy tiến (Exponential Lockout) khi nhập sai quá số lần quy định.
5. **Cơ chế xuất/xóa an toàn:**
   - Không để lại tệp giải mã tạm trên ổ đĩa. Các stream video tạm thời được dọn dẹp và ghi đè byte ngay khi đóng trình xem.
   - Khi xuất tệp ra ngoài, hệ thống hiển thị hộp thoại cảnh báo rõ ràng về việc tệp sẽ mất quyền bảo vệ của kho.

---

## 3. Phân tích Giới hạn đối với Quản trị viên Windows (Admin Threats)

> **CẢNH BÁO BẢO MẬT QUAN TRỌNG:**
> - **Khi kho đang khóa (Data-at-Rest):** Dữ liệu được bảo vệ an toàn ngay cả khi kẻ tấn công sao chép ổ cứng, trích xuất tệp `.enc` hoặc cơ sở dữ liệu `vault.db`. Windows DPAPI ngăn chặn việc đọc Master Key từ các phiên đăng nhập khác hoặc trên máy tính khác.
> - **Khi kho đang mở (Data-in-Use) & Quản trị viên Windows có chủ đích:** Một tài khoản Quản trị viên (`NT AUTHORITY\SYSTEM` hoặc Administrator) kiểm soát hoàn toàn hệ điều hành có thể can thiệp vào bộ nhớ tiến trình (`ReadProcessMemory`), đính kèm Debugger (x64dbg / CheatEngine), chèn mã độc DLL, hoặc chụp ảnh màn hình từ DWM.
> - **Nguyên tắc kỹ thuật:** Không có phần mềm nào trên Windows có thể tự bảo vệ an toàn 100% trước một hệ điều hành đã bị kiểm soát bởi root/admin. Nếu cần mức độ chống quản trị viên tuyệt đối, kiến trúc bắt buộc phải chuyển sang thiết bị bảo mật phần cứng độc lập (Hardware Security Module ngoài máy) hoặc máy chủ mã hóa Zero-Knowledge từ xa.

---

## 4. Hướng dẫn cài đặt & Chạy ứng dụng

### 4.1. Yêu cầu hệ thống
- Hệ điều hành: Windows 10 / 11 (64-bit).
- Python: 3.10, 3.11 hoặc 3.12 (64-bit).
- Webcam máy tính (tích hợp hoặc USB).

### 4.2. Cài đặt thư viện
```powershell
pip install -r requirements.txt
```

### 4.3. Khởi chạy ứng dụng
```powershell
python main.py
```

### 4.4. Chạy kiểm thử tự động (Unit & Integration Tests)
```powershell
python -m pytest tests/ -v
```

### 4.5. Đóng gói thành tệp thực thi (.exe) bằng PyInstaller
```powershell
pyinstaller PrivateVault.spec
```
Tệp thực thi sau khi hoàn tất sẽ nằm tại: `dist/PrivateVault/PrivateVault.exe`.

### 4.6. Hướng dẫn Publish lên GitHub
Kho lưu trữ đã được cấu hình sẵn [`.gitignore`](file:///d:/ANDPT/.gitignore) và [`.gitattributes`](file:///d:/ANDPT/.gitattributes) để tự động ngăn chặn việc tải lên các tệp nhạy cảm (khóa `vault.keys`, tệp mã hóa `*.enc`, database `*.db`), bộ nhớ đệm Python (`__pycache__`, `.pytest_cache`) và các artifacts build (`dist/`, `build/`).

Các lệnh đẩy dự án lên GitHub:
```powershell
# 1. Thêm tất cả các tệp nguồn an toàn vào staging
git add .

# 2. Tạo commit ban đầu
git commit -m "feat: initial commit for Private Media Vault with facial authentication and AES-256-GCM"

# 3. Đổi tên nhánh sang main
git branch -M main

# 4. Thêm remote GitHub repository của bạn
git remote add origin https://github.com/<your-username>/<your-repo-name>.git

# 5. Đẩy mã nguồn lên GitHub
git push -u origin main
```

---

## 5. Hướng dẫn Sao lưu & Khôi phục Kho Dữ liệu

### 5.1. Sao lưu
Để sao lưu an toàn kho dữ liệu, sao chép toàn bộ thư mục `vault_data/` sang thiết bị lưu trữ ngoài hoặc dịch vụ lưu trữ đám mây:
- `vault.keys`: Chứa khóa Master Key được bọc bởi DPAPI và mã Master PIN dự phòng.
- `vault.db`: Cơ sở dữ liệu SQLite mã hóa SQLCipher chứa danh mục, tên tệp và vector sinh trắc học đã mã hóa.
- `files/*.enc`: Thư mục chứa toàn bộ ảnh và video đã mã hóa AES-256-GCM.

### 5.2. Khôi phục
1. Cài đặt Private Vault trên máy tính mới.
2. Sao chép thư mục `vault_data/` vào thư mục ứng dụng.
3. Khởi động ứng dụng: Nhập **Master PIN** dự phòng để ứng dụng mở khóa và cấu hình lại Windows DPAPI trên máy tính mới.

