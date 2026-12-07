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

## 4. Hướng dẫn cài đặt & Chạy ứng dụng trên máy mới

### 4.1. Yêu cầu hệ thống & Runtime
- **Hệ điều hành:** Windows 10 hoặc Windows 11 (**64-bit**). *(Ứng dụng sử dụng Windows DPAPI và DirectShow camera nên hiện chỉ hỗ trợ Windows).*
- **Python:** Python **3.10, 3.11 hoặc 3.12 (64-bit)** (khuyến nghị **Python 3.12** để cài trực tiếp các gói prebuilt từ PyPI mà không cần biên dịch C++).
- **Runtime bắt buộc trên Windows:** **Microsoft Visual C++ Redistributable 2015–2022 (x64)** — cần thiết trên các máy Windows mới cài để `PySide6`, `onnxruntime` và `opencv-python` hoạt động ổn định. Tải tại [Microsoft Supported VC++ Redistributable](https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist) (`vc_redist.x64.exe`).
- **Phần cứng:** Webcam (tích hợp hoặc USB) cho bước đăng ký khuôn mặt ban đầu và mở khóa bằng khuôn mặt.

### 4.2. Cài đặt môi trường ảo & thư viện
Mở PowerShell tại **thư mục gốc dự án** (nơi chứa `main.py`, `models/`, `assets/`):

```powershell
# 1. Tạo môi trường ảo .venv
python -m venv .venv

# 2. Nâng cấp pip và cài đặt toàn bộ thư viện
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

*(Tùy chọn)* Thư mục `models/` đã có sẵn trong repo; nếu thiếu bất kỳ file `.onnx` nào (`YuNet`, `SFace`, `MiniFASNetV2`), chạy lệnh sau để tải đủ cả 3 model:
```powershell
.\.venv\Scripts\python.exe scripts/download_models.py
```

### 4.3. Khởi chạy ứng dụng
Luôn chạy từ **thư mục gốc dự án**:
```powershell
.\.venv\Scripts\python.exe main.py
```
- Khi chạy lần đầu trên máy mới (chưa có thư mục `vault_data/`), ứng dụng sẽ tự động mở màn hình **Thiết lập ban đầu** để bạn tạo mật khẩu dự phòng (`8–15` ký tự, gồm chữ hoa, chữ thường, số và ký tự đặc biệt) và quét khuôn mặt khởi tạo kho mới hoàn toàn.

### 4.4. Chạy kiểm thử tự động (Unit & Integration Tests)
```powershell
.\.venv\Scripts\python.exe -m pytest tests/ -v
```

### 4.5. Đóng gói thành tệp thực thi (.exe) bằng PyInstaller
```powershell
.\.venv\Scripts\pyinstaller.exe PrivateVault.spec
```
Tệp thực thi sau khi hoàn tất sẽ nằm tại: `dist/PrivateVault/PrivateVault.exe`.

### 4.6. Hướng dẫn Push lên GitHub
Kho lưu trữ đã cấu hình sẵn [`.gitignore`](file:///d:/ANDPT/.gitignore) và [`.gitattributes`](file:///d:/ANDPT/.gitattributes) để:
- **Bao gồm khi push:** toàn bộ source code, [`assets/`](file:///d:/ANDPT/assets) (icon/SVG) và [`models/`](file:///d:/ANDPT/models) (cả 3 file `.onnx`: YuNet, SFace, MiniFASNetV2) để người khác chỉ cần clone về và cài thư viện là chạy được ngay.
- **Tự động bỏ qua:** dữ liệu kho cá nhân (`vault_data/`, `*.keys`, `*.enc`, `*.db`, `ui_prefs.json`), môi trường ảo (`.venv/`, `venv/`), bộ nhớ đệm (`__pycache__/`, `.pytest_cache/`) và artifacts build (`dist/`, `build/`).

Các lệnh kiểm tra và đẩy dự án lên GitHub:
```powershell
# 1. Kiểm tra trước khi add (đảm bảo không có vault_data/ hay .venv/)
git status

# 2. Thêm các tệp nguồn, assets và models vào staging
git add .

# 3. Tạo commit và đẩy lên GitHub
git commit -m "chore: update setup docs, model downloader, UI assets and .gitignore"
git push
```

---

## 5. Hướng dẫn Sao lưu & Khôi phục Kho Dữ liệu

### 5.1. Sao lưu
Để sao lưu an toàn kho dữ liệu, sao chép toàn bộ thư mục `vault_data/` sang thiết bị lưu trữ ngoài hoặc dịch vụ lưu trữ đám mây:
- `vault.keys`: Chứa khóa Master Key được bọc bởi DPAPI và **Mật khẩu dự phòng** (chuẩn V3).
- `vault.db`: Cơ sở dữ liệu SQLite mã hóa SQLCipher chứa danh mục, tên tệp và vector sinh trắc học đã mã hóa.
- `files/*.enc`: Thư mục chứa toàn bộ ảnh và video đã mã hóa AES-256-GCM.

### 5.2. Khôi phục
1. Cài đặt Private Vault trên máy tính mới.
2. Sao chép thư mục `vault_data/` vào thư mục ứng dụng.
3. Khởi động ứng dụng: Chọn **Dùng mật khẩu** và nhập **Mật khẩu dự phòng** đã đăng ký để mở khóa kho trên máy tính mới (do Windows DPAPI gắn với tài khoản Windows ở máy cũ).

