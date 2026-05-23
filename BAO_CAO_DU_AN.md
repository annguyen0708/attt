# BÁO CÁO KỸ THUẬT DỰ ÁN
## XÂY DỰNG HỆ THỐNG TRUYỀN TIN P2P BẢO MẬT BẰNG PHƯƠNG PHÁP MẬT MÃ LIÊN HỢP (DES, RSA & SHA-256)

---

## 1. GIỚI THIỆU CHUNG & ĐẶT VẤN ĐỀ

Trong kỷ nguyên số, việc bảo vệ thông tin truyền tải qua mạng internet khỏi các cuộc tấn công nghe lén (Eavesdropping), giả mạo (Spoofing) và sửa đổi dữ liệu (Tampering) là nhiệm vụ sống còn của các hệ thống an ninh thông tin. 

Dự án này tập trung nghiên cứu, thiết kế và triển khai một **Hệ thống Mô phỏng Truyền tin An toàn P2P** giải quyết triệt để 3 bài toán an ninh thông tin cốt lõi thông qua mô hình mật mã liên hợp (Hybrid Cryptosystem):
1.  **Tính bảo mật (Confidentiality):** Đảm bảo chỉ người nhận hợp lệ mới đọc được nội dung thông tin rõ.
2.  **Xác thực & Chống chối bỏ (Authentication & Non-repudiation):** Định danh chính xác người gửi tin và ngăn ngừa việc từ chối trách nhiệm đã gửi thông tin.
3.  **Tính toàn vẹn (Integrity):** Đảm bảo tin nhắn không bị sửa đổi trái phép trên đường truyền.

Dự án được xây dựng trên nền tảng **Python 3** kết hợp công nghệ Web (Flask, HTML5, CSS3, JavaScript) nhằm tạo ra một giao diện dashboard tương tác trực quan, giúp người dùng theo dõi và kiểm chứng từng bước của giao thức an ninh mật mã học.

---

## 2. PHÂN TÍCH KIẾN TRÚC MẬT MÃ VÀ CƠ SỞ TOÁN HỌC

Hệ thống sử dụng sự kết hợp tối ưu giữa ba trường phái mật mã học: mã hóa đối xứng hiệu năng cao, mã hóa bất đối xứng phân phối khóa an toàn và hàm băm một chiều bảo vệ toàn vẹn.

```
                  +----------------------------------------------+
                  |  Mã hóa đối xứng: DES ở chế độ CFB 64-bit    |  ---> Bảo mật (Confidentiality)
                  +----------------------------------------------+
                                         +
                  +----------------------------------------------+
                  |  Mã hóa bất đối xứng: RSA 2048-bit (OAEP)    |  ---> Trao đổi khóa an toàn
                  +----------------------------------------------+
                                         +
                  +----------------------------------------------+
                  |  Chữ ký số: RSA PKCS#1 v1.5 (SHA-256)        |  ---> Xác thực (Authentication)
                  +----------------------------------------------+
                                         +
                  +----------------------------------------------+
                  |  Hàm băm một chiều: SHA-256                  |  ---> Toàn vẹn (Integrity)
                  +----------------------------------------------+
```

### 2.1. Mã Hóa Đối Xứng: DES (CFB Mode)
*   **Đặc tính:** DES (Data Encryption Standard) sử dụng kích thước khối 64-bit và độ dài khóa thực tế 56-bit (8 bytes).
*   **Chế độ phản hồi mật mã (Cipher Feedback - CFB):** Chuyển đổi mã hóa khối thành mã hóa dòng (stream cipher). Chế độ này sử dụng một Vector khởi tạo (IV) ngẫu nhiên 8 bytes cho mỗi phiên để đảm bảo tính ngẫu nhiên của bản mã ngay cả khi mã hóa các văn bản rõ trùng nhau.
*   **Toán học vận hành:**
    *   Khối Ciphertext đầu tiên: $C_1 = P_1 \oplus \text{MSB}_s(E_K(IV))$
    *   Khối Ciphertext tiếp theo: $C_i = P_i \oplus \text{MSB}_s(E_K(C_{i-1}))$
    *   Giải mã: $P_i = C_i \oplus \text{MSB}_s(E_K(C_{i-1}))$ với $C_0 = IV$.
*   **Ưu điểm trong hệ thống:** Chế độ CFB xử lý hiệu quả dữ liệu có độ dài bất kỳ mà không cần thêm ký tự thừa khi giải mã, phản hồi sai số giúp phát hiện các lỗi đường truyền ngay lập tức.

### 2.2. Mã Hóa Bất Đối Xứng: RSA 2048-bit & Padding OAEP
*   **Đặc tính:** RSA dựa trên độ khó toán học của việc phân tích một số nguyên cực lớn thành các thừa số nguyên tố. Hệ thống sử dụng khóa độ dài an toàn 2048-bit.
*   **Toán học vận hành:**
    *   Chọn hai số nguyên tố lớn $p, q$. Tính modul công khai $n = p \cdot q$.
    *   Tính phi hàm Euler: $\phi(n) = (p-1)(q-1)$.
    *   Chọn số mũ công khai $e = 65537$ nguyên tố cùng nhau với $\phi(n)$.
    *   Tính khóa bí mật $d$ thỏa mãn: $d \cdot e \equiv 1 \pmod{\phi(n)}$.
    *   Mã hóa bản rõ $M$: $C = M^e \pmod n$.
    *   Giải mã bản mã $C$: $M = C^d \pmod n$.
*   **Padding OAEP (Optimal Asymmetric Encryption Padding):** Hệ thống tích hợp padding OAEP kết hợp SHA-256. OAEP sử dụng cấu trúc mạng Feistel phi đối xứng kết hợp nguồn ngẫu nhiên để chuyển đổi bản mã thành dạng mật mã an toàn trước tấn công chọn bản mã thích ứng (IND-CCA2), ngăn chặn triệt để các cuộc tấn công toán học tần suất và quan hệ khóa.

### 2.3. Chữ Ký Số RSA (PKCS#1 v1.5 với SHA-256)
*   Để chứng minh tính xác thực và chống chối bỏ, Alice dùng khóa bí mật RSA ($d_{Alice}$) để ký lên dữ liệu băm.
*   **Cơ chế ký số:**
    *   Băm dữ liệu $M$ thu được mã băm $H = \text{SHA-256}(M)$.
    *   Tạo chữ ký số: $S = H^{d_{Alice}} \pmod{n_{Alice}}$ (sử dụng cấu trúc định dạng chuẩn PKCS#1 v1.5 để chèn đệm bảo mật).
*   **Kiểm tra chữ ký số:** Bob nhận được thông điệp và chữ ký $S$.
    *   Giải mã chữ ký bằng khóa công khai của Alice: $H' = S^{e_{Alice}} \pmod{n_{Alice}}$.
    *   So sánh $H'$ trực tiếp với mã băm độc lập của dữ liệu nhận được $H = \text{SHA-256}(M)$. Nếu $H' == H$, chữ ký hoàn toàn hợp lệ.

### 2.4. Tính Toàn Vẹn: Hàm Băm SHA-256
*   Hàm băm SHA-256 ánh xạ thông điệp đầu vào có độ dài bất kỳ thành một chuỗi nhị phân 256-bit cố định.
*   Đặc tính toán học của SHA-256 đảm bảo:
    1.  **Kháng tiền ảnh (One-way):** Không thể suy ngược bản mã ban đầu từ mã Hash.
    2.  **Kháng tiền ảnh thứ hai:** Không thể tìm ra bản tin thứ hai có cùng mã băm với bản tin thứ nhất.
    3.  **Kháng đụng độ (Collision resistance):** Cực kỳ khó để tìm thấy hai bản tin bất kỳ có cùng một mã băm.

---

## 3. THIẾT KẾ KIẾN TRÚC GIAO THỨC TRUYỀN THÔNG P2P

Luồng xử lý P2P diễn ra nghiêm ngặt theo mô hình bốn giai đoạn kế tiếp:

```
[ Alice (Sender) ]                                             [ Bob (Receiver) ]
        |                                                              |
        |================= Giai đoạn 1: Bắt tay P2P ===================|
        |----------------- Gửi thông điệp "Hello!" ------------------->|
        |<---------------- Phản hồi thông điệp "Ready!" ---------------|
        |------ Gửi Alice_RSA_PublicKey ------>                        |
        |                        <------ Gửi Bob_RSA_PublicKey --------|
        |                                                              |
        |============= Giai đoạn 2: Trao đổi khóa phiên ===============|
        | (Sinh khóa DES, ký số định danh,                             |
        |  mã hóa khóa bằng Bob_RSA_Pub)                               |
        |------ Gửi {signed_info, encrypted_des_key} ----------------->|
        |                                       (Bob giải mã RSA,      |
        |                                        xác thực chữ ký Alice)|
        |                                                              |
        |=============== Giai đoạn 3: Soạn & Gửi tin ==================|
        | (Plaintext -> mã hóa DES CFB;                                |
        |  băm cipher bằng SHA-256;                                    |
        |  ký số mã hash bằng Alice_RSA_Priv)                          |
        |------ Đưa gói tin {cipher, hash, sig} lên kênh truyền ------->|
        |                                                              |
        |======== Giai đoạn 4: Bob Tiếp Nhận & Xác Thực ===============|
        |                                       (Bob kiểm duyệt:       |
        |                                        A. Xác thực chữ ký    |
        |                                        B. Kiểm tra toàn vẹn  |
        |                                        C. Giải mã DES)       |
        |<---------------- Trả về phản hồi ACK / NACK -----------------|
```

---

## 4. CHI TIẾT TRIỂN KHAI MÃ NGUỒN

Hệ thống được thiết kế theo mô hình hướng mô-đun hóa cao, tách biệt rõ ràng giữa logic mật mã học, quản lý luồng P2P và giao diện hiển thị:

1.  **`crypto_helper.py` (Mô-đun mật mã học):**
    *   Sử dụng `pycryptodome` để cấu hình chính xác `DES.MODE_CFB` với `segment_size=64` kết hợp các hàm `pad` và `unpad` PKCS7, giải quyết bài toán mã hóa khối tương thích cao.
    *   Sử dụng thư viện `cryptography` để sinh khóa RSA 2048-bit bảo mật cao, xuất/nhập khóa dưới định dạng chuẩn công nghiệp **PEM (PKCS#8 và SubjectPublicKeyInfo)**, mã hóa khóa bất đối xứng qua `OAEP` và ký số qua chữ ký `PKCS1v15`.
2.  **`chat_session.py` (Mô-đun Quản lý Trạng thái):**
    *   Triển khai lớp Singleton `ChatSession` để quản lý tập trung toàn bộ tiến trình phiên P2P.
    *   Lưu trữ các cặp khóa thực tế của Alice và Bob, các bản sao khóa phiên DES và IV sau khi được đồng bộ hóa an toàn.
    *   Duy trì lịch sử tin nhắn chat, log nhật ký chạy hệ thống chi tiết và **Gói tin đang truyền dẫn trên Kênh mạng (Network Channel)** để người dùng can thiệp trực tiếp.
3.  **`app.py` (Web Server Flask):**
    *   Khởi tạo dịch vụ web server tối giản lắng nghe tại cổng `5000`.
    *   Cung cấp các API RESTful JSON: `/api/state` (lấy trạng thái hệ thống), `/api/handshake` (thực hiện bắt tay), `/api/key-exchange` (trao đổi khóa), `/api/send-message` (Alice soạn gói tin), `/api/tamper` (kẻ tấn công can thiệp) và `/api/deliver` (giao tin cho Bob kiểm duyệt).
4.  **`static/` (Giao diện Dashboard):**
    *   `index.html`: Cấu trúc lưới (Grid) hiển thị song song hai client Alice - Bob và Kênh truyền mạng ở giữa.
    *   `style.css`: Ngôn ngữ thiết kế mang hơi hướng Cyberpunk viễn tưởng, sử dụng nền tối sâu thẳm kết hợp đường viền phát sáng (Glow) neon, hiệu ứng micro-animations mượt mà khi đổi trạng thái.
    *   `script.js`: Điều khiển tương tác không đồng bộ (Asynchronous AJAX), tự động đồng bộ hóa trạng thái ứng dụng theo thời gian thực (real-time polling) và kết xuất dữ liệu dạng bảng sắc nét.

---

## 5. ĐÁNH GIÁ KỊCH BẢN PHÒNG THỦ TẤN CÔNG (SECURITY EVALUATION)

Để chứng minh năng lực bảo vệ thông tin thực tế, hệ thống đã thực nghiệm mô phỏng các kịch bản can thiệp dữ liệu trung gian (Man-in-the-middle attack) trên giao diện trực quan:

```
                            [ Gói tin trong kênh truyền ]
                                 { cipher, hash, sig }
                                           |
                                           | <--- Tấn công can thiệp
                                           v
                             [ GÓI TIN ĐÃ BỊ SỬA ĐỔI ]
                                           |
                                           v
                             [ Quy trình kiểm duyệt của Bob ]
                                           |
                   +-----------------------+-----------------------+
                   |                                               |
         [ Sửa bản mã Cipher ]                             [ Sửa mã băm Hash ]
                   |                                               |
                   v                                               v
    Xác thực chữ ký RSA thành công!                 Xác thực chữ ký RSA thành công!
                   |                                               |
                   v                                               v
    So khớp SHA-256: THẤT BẠI!                      So khớp SHA-256: THẤT BẠI!
 (Mã băm thực tế khác mã băm gói tin)            (Mã băm thực tế khác mã băm gói tin)
                   |                                               |
                   v                                               v
     Báo động NACK - Chặn giải mã                    Báo động NACK - Chặn giải mã
```

### Kịch bản 1: Gửi tin nhắn thành công không can thiệp
*   **Hành vi:** Tin nhắn an toàn đi qua mạng ➔ Bob đối chiếu chữ ký số và so sánh mã băm SHA-256 ➔ Khớp hoàn toàn ➔ Bob dùng khóa phiên giải mã DES CFB thu được bản rõ gốc.
*   **Kết quả:** Trả về mã **ACK** màu xanh lá thành công. Tin nhắn được giải mã chính xác và an toàn tuyệt đối.

### Kịch bản 2: Kẻ tấn công sửa đổi bản mã Cipher hoặc sửa mã băm Hash
*   **Hành vi:** Kẻ tấn công chặn gói tin trên kênh truyền mạng, thay đổi 1 byte trong chuỗi Hex của `cipher` hoặc `hash` hòng thay đổi nội dung tin nhắn của Alice.
*   **Cơ chế phòng vệ:** Khi Bob nhận được gói tin đã bị can thiệp:
    1.  Bob tiến hành tự băm bản mã nhận được: $Hash_{computed} = \text{SHA-256}(Cipher_{received})$.
    2.  Bob đối chiếu trực tiếp: $Hash_{computed} \stackrel{?}{=} Hash_{received}$.
    3.  Do tính chất kháng đụng độ mạnh mẽ của SHA-256, sự thay đổi dù nhỏ nhất của Ciphertext lập tức khiến mã Hash thực tế lệch hoàn toàn so với mã Hash đính kèm gói tin.
*   **Kết quả:** Bob lập tức phát hiện sự thay đổi, **dừng ngay quy trình giải mã**, báo lỗi **NACK: Lỗi toàn vẹn dữ liệu (Bản mã đã bị sửa đổi dọc đường)**, chặn đứng tin nhắn giả mạo lọt vào hệ thống chat.

### Kịch bản 3: Kẻ tấn công sửa chữ ký số RSA
*   **Hành vi:** Kẻ tấn công sửa đổi chữ ký số `sig` hoặc giả mạo chữ ký nhằm gửi tin nhắn nặc danh giả làm Alice gửi cho Bob.
*   **Cơ chế phòng vệ:** Bob sử dụng khóa công khai RSA của Alice để xác thực chữ ký đính kèm trên Hash.
*   **Kết quả:** Phép toán bất đối xứng phát hiện chữ ký không được ký bằng khóa riêng tư của Alice. Bob lập tức cảnh báo **NACK: Lỗi chữ ký số**, khẳng định gói tin đã bị giả mạo nguồn gốc hoặc bị can thiệp chữ ký số.

---

## 6. TỔNG KẾT VÀ ĐỊNH HƯỚNG PHÁT TRIỂN

### 6.1. Những kết quả đạt được
*   **Triển khai mật mã liên hợp hoàn chỉnh:** Thiết lập thành công kênh bảo mật kết hợp tính an toàn tuyệt đối của mật mã bất đối xứng (RSA) trong việc truyền khóa và tốc độ vượt trội của mật mã đối xứng (DES) trong việc mã hóa dữ liệu hàng loạt.
*   **Cơ chế phòng vệ nghiêm ngặt:** Triển khai cơ chế xác thực kép (Ký số RSA + Toàn vẹn SHA-256) giúp hệ thống chống lại hoàn toàn các cuộc tấn công thay đổi nội dung tin nhắn và giả mạo danh tính.
*   **Công cụ mô phỏng trực quan đột phá:** Xây dựng thành công mô hình mạng P2P trực quan trên nền giao diện hiện đại, là công cụ giáo dục tuyệt vời minh họa sống động các khái niệm mật mã học trừu tượng thành các hành động trực quan dễ hiểu.

### 6.2. Hạn chế và Định hướng mở rộng trong tương lai
*   **Nâng cấp lõi đối xứng:** Thuật toán DES nguyên bản có chiều dài khóa ngắn (56-bit) ngày nay không còn an toàn trước các hệ thống siêu máy tính dò khóa thô bạo (Brute-force). Định hướng phát triển tương lai sẽ thay thế DES bằng **AES (Advanced Encryption Standard)** ở chế độ GCM (Galois/Counter Mode) để tích hợp sẵn cả mã hóa đối xứng lẫn xác thực dữ liệu tự động (AEAD).
*   **Nâng cấp phân phối khóa:** Kết hợp thuật toán trao đổi khóa **Diffie-Hellman (ECDH)** trên đường cong elliptic để tự sinh khóa phiên chung mà không cần truyền trực tiếp khóa đã mã hóa qua mạng, nâng cao tính bảo mật hoàn hảo về trước (Forward Secrecy).
*   **Hỗ trợ mạng đa nút thực tế:** Mở rộng giao thức mô phỏng từ kết nối song phương Alice-Bob thành mạng lưới phân tán đa kết nối thực tế trên giao thức mạng Socket TCP/IP thực thụ.
