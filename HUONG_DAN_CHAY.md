# HƯỚNG DẪN CHẠY CHƯƠNG TRÌNH
## Hệ Thống Mô Phỏng Chat P2P Bảo Mật (DES CFB | RSA 2048-bit | SHA-256)

Tài liệu này hướng dẫn cách chuẩn bị môi trường, cài đặt các thư viện cần thiết, khởi chạy ứng dụng web và vận hành toàn bộ luồng mô phỏng mật mã học.

---

## 1. Yêu Cầu Cấu Hình Hệ Thống

Trước khi chạy chương trình, hãy đảm bảo máy tính của bạn đã được cài đặt sẵn:
*   **Python:** Phiên bản **3.10** trở lên (Khuyến nghị 3.12 hoặc 3.14).
*   **Trình duyệt Web:** Chrome, Edge, Firefox hoặc Safari phiên bản mới hỗ trợ hiển thị giao diện hiện đại.
*   **Trình quản lý gói pip:** Đi kèm mặc định khi cài đặt Python.

---

## 2. Cấu Trúc Thư Mục Dự Án

Thư mục làm việc cần đảm bảo các cấu phần cốt lõi sau:
```text
e:\t2\
│
├── app.py                # Web Server (Flask) tiếp nhận yêu cầu từ UI và gọi lõi Cryptography
├── crypto_helper.py       # Lõi mật mã học chứa cài đặt thuật toán (DES, RSA, SHA-256)
├── chat_session.py       # Quản lý máy trạng thái, log phiên và luồng dữ liệu P2P
│
└── static/               # Thư mục chứa giao diện Front-end
    ├── index.html        # Khung cấu trúc HTML5 của Dashboard
    ├── style.css         # CSS giao diện Cyberpunk Dark-Mode và các hiệu ứng động
    └── script.js         # JavaScript điều khiển gọi API và cập nhật trạng thái UI
```

---

## 3. Các Bước Khởi Chạy Hệ Thống

### Bước 1: Mở môi trường dòng lệnh (Terminal / Command Prompt)
Mở PowerShell hoặc Command Prompt trên hệ điều hành Windows và di chuyển vào thư mục dự án:
```powershell
cd "e:\t2"
```

### Bước 2: Cài đặt các thư viện phụ thuộc (Dependencies)
Chạy lệnh sau để tải và cài đặt các thư viện mật mã học chuyên dụng và web framework:
```powershell
pip install cryptography flask pycryptodome
```
*Chi tiết vai trò thư viện:*
*   `cryptography`: Dành cho sinh khóa cặp RSA 2048-bit, mã hóa/giải mã OAEP và chữ ký số PKCS#1.
*   `pycryptodome`: Phục vụ mã hóa đối xứng DES chế độ CFB với block size 64-bit và padding PKCS7 chuẩn xác.
*   `flask`: Web server tối giản dùng để làm trung gian truyền dữ liệu và hiển thị UI dashboard.

### Bước 3: Khởi chạy chương trình Web Server
Chạy file ứng dụng chính bằng Python:
```powershell
python app.py
```
Khi chạy thành công, console sẽ hiển thị thông báo:
```text
 * Serving Flask app 'app'
 * Debug mode: on
 * Running on http://127.0.0.1:5000
```

### Bước 4: Mở giao diện trên Trình duyệt
*   Mở trình duyệt web của bạn.
*   Truy cập vào địa chỉ: **[http://localhost:5000/](http://localhost:5000/)** (hoặc `http://127.0.0.1:5000/`).
*   Giao diện Cyberpunk Dark-mode tuyệt đẹp của chương trình sẽ lập tức xuất hiện.

---

## 4. Hướng Dẫn Vận Hành & Trải Nghiệm Giao Diện

Hệ thống cung cấp một quy trình trực quan từ đầu đến cuối theo đúng thứ tự logic bảo mật:

### Kịch bản 1: Truyền Tin An Toàn Không Can Thiệp (Thông báo ACK thành công)
1.  **Bước 1: Bắt tay (Handshake):** Bấm nút **"Bắt tay ngay"** tại Thẻ Quy Trình 1. Alice và Bob sẽ trao đổi khóa công khai RSA của nhau. Trạng thái Handshake trên header chuyển sang **OK** (Màu xanh).
2.  **Bước 2: Trao đổi khóa phiên (Key Exchange):** Bấm nút **"Trao đổi khóa DES"** tại Thẻ Quy Trình 2. Alice sẽ sinh khóa DES (8 bytes) + IV (8 bytes), ký số và mã hóa gửi Bob giải mã. Khóa DES sau giải mã của hai bên sẽ hiển thị trùng khớp hoàn toàn trên màn hình dạng mã Hex màu vàng.
3.  **Bước 3: Soạn & Gửi tin nhắn:** Tại khung chat của Alice (bên trái) đã được mở khóa, nhập một tin nhắn tùy ý (Ví dụ: `Chào Bob, đây là dữ liệu tối mật!`) và nhấn **Gửi**.
4.  **Bước 4: Xem gói tin trên kênh truyền:** Nhìn vào bảng **Kênh Truyền Dẫn Mạng P2P** ở giữa. Gói tin an toàn dạng JSON gồm 3 trường `cipher`, `hash` và `sig` sẽ hiển thị đầy đủ.
5.  **Bước 5: Giao nhận:** Nhấn nút lớn màu vàng **"Giao nhận gói tin"**. Bob nhận được gói tin, kiểm duyệt chữ ký và tính toàn vẹn thành công, giải mã ra tin nhắn gốc và báo nhận **ACK thành công (màu xanh lá)**. Tin nhắn xuất hiện trên khung chat của Bob.

### Kịch bản 2: Tấn Công Can Thiệp Dữ Liệu Dọc Đường (Thông báo NACK thất bại)
1.  Đảm bảo khóa phiên đã được thiết lập.
2.  Alice soạn một tin nhắn mới (Ví dụ: `Dự án này sẽ hoàn tất vào ngày mai`) và nhấn **Gửi**.
3.  Khi gói tin đang nằm trên **Kênh Truyền Dẫn Mạng P2P** (chưa giao sang cho Bob), hãy nhấn vào nút màu đỏ **"Sửa mã Hash"** (hoặc **"Phá bản mã"**, hoặc **"Giả mạo Chữ ký"**).
4.  Trạng thái gói tin sẽ lập tức đổi sang màu đỏ nhấp nháy: **ĐÃ BỊ CAN THIỆP (Tampered!)**.
5.  Nhấn nút **"Giao nhận gói tin"**.
6.  Bob tiến hành kiểm duyệt nghiêm ngặt:
    *   Nếu bạn sửa chữ ký hoặc bản mã ➔ Bước xác thực chữ ký thất bại!
    *   Nếu bạn sửa mã băm ➔ Bước kiểm tra toàn vẹn SHA-256 thất bại!
7.  Bob lập tức chặn đứng gói tin, **từ chối giải mã** để bảo vệ hệ thống, hiển thị cảnh báo **NACK màu đỏ** và đưa ra lý do phát hiện tấn công. Tin nhắn sửa đổi sẽ không bao giờ lọt vào được hộp chat của Bob.
