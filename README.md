# Hướng dẫn giải mã Backup Zalo PC (`.zl.zip` → `.tar`)

Thư mục này đóng gói đầy đủ tài liệu và script để lấy `dkey` từ request `/api/login/getLoginInfo` của Zalo PC (thông qua HTTP Toolkit) và giải mã file backup `.zl.zip` thành `.tar`.

## Cấu trúc thư mục

```text
zalo-backup-decrypt/
├── README.md               # Tài liệu hướng dẫn chi tiết
├── requirements.txt        # Thư viện Python cần thiết
├── decrypt_login_info.py   # Giải mã response getLoginInfo -> lấy dkey & verify tar header
└── decrypt_zalo.py         # Giải mã toàn bộ file .zl.zip -> .tar
```

---

## Yêu cầu chuẩn bị

- **macOS** có cài sẵn **Zalo PC** (`/Applications/Zalo.app`) và **HTTP Toolkit**.
- **Python 3.10+** và thư viện `cryptography`:
  ```bash
  pip3 install -r requirements.txt
  ```

---

## Cơ chế giải mã

Quá trình giải mã gồm 2 giai đoạn:

1. **Giải mã `/api/login/getLoginInfo` để lấy `dkey`** (`decrypt_login_info.py`):
   - `dkey` không được tự tính ở client mà do **server Zalo trả về** bên trong payload JSON đã mã hóa (`data.dkey`).
   - Client tính khóa trung gian `enk` (32 bytes) từ `zcid` và `zcid_ext` trên query string của URL:
     ```text
     enk = MD5(zcid_ext).upper()[0::2][:8] + zcid[0::2][:12] + zcid[1::2][::-1][:12]
     ```
   - Dùng **AES-256-CBC** với `key = enk`, `IV = 16 bytes 0x00`, bỏ padding **PKCS7 (128-bit)** để giải mã chuỗi `data` (Base64) từ response → lấy được `dkey` (32 ký tự).

2. **Giải mã `.zl.zip` ra `.tar`** (`decrypt_zalo.py`):
   - Tạo `key` và `iv` từ `dkey`:
     ```text
     key = SHA256(dkey)          # 32 bytes
     iv  = "zie" + dkey[:13]     # 16 bytes
     ```
   - Giải mã 512 byte đầu bằng **AES-256-CBC(key, iv)** và kiểm tra tại offset `257:263` có bắt đầu bằng `b"ustar"` (POSIX/GNU tar magic) để xác thực đúng key.
   - Giải mã streaming toàn bộ file theo từng chunk `4 MiB`, bỏ padding **PKCS7 (128-bit)** ở cuối stream và ghi ra file `.tar`.

---

## Quy trình thực hiện từng bước

### Bước 1: Mở HTTP Toolkit & chạy Zalo PC qua proxy
1. Mở ứng dụng **HTTP Toolkit** (mặc định proxy lắng nghe tại `127.0.0.1:8000`, CA cert tại `~/Library/Preferences/httptoolkit/ca.pem`).
2. **Thoát hẳn Zalo PC** đang chạy ngầm (`Cmd + Q`, kiểm tra cả icon trên menu bar góc trên phải; hoặc chạy lệnh):
   ```bash
   pkill -f Zalo.app
   ```
   > Nếu Zalo vẫn còn process chạy ngầm, lần mở mới sẽ đẩy tín hiệu sang cửa sổ cũ và thoát ngay về dấu nhắc Terminal, không nhận cờ proxy.
3. Mở Zalo PC từ Terminal với cả biến môi trường proxy (cho Node) và cờ Chromium:
   ```bash
   HTTPS_PROXY=http://127.0.0.1:8000 \
   HTTP_PROXY=http://127.0.0.1:8000 \
   NODE_EXTRA_CA_CERTS="$HOME/Library/Preferences/httptoolkit/ca.pem" \
   /Applications/Zalo.app/Contents/MacOS/Zalo \
     --proxy-server=http://127.0.0.1:8000 \
     --ignore-certificate-errors
   ```

---

### Bước 2: Bắt request `/api/login/getLoginInfo`
1. Khi Zalo PC vừa khởi động/đăng nhập, chuyển sang tab **View** trong HTTP Toolkit và tìm request có path `/api/login/getLoginInfo`.
2. Copy 2 thông tin:
   - `<URL>`: toàn bộ URL của request (chứa `zcid=...` và `zcid_ext=...`).
   - `<DATA>`: chuỗi giá trị của trường `"data"` trong JSON response body.

---

### Bước 3: Lấy `dkey` & kiểm tra header file backup
Chạy lệnh sau (thay `<URL>`, `<DATA>`, và đường dẫn file `.zl.zip`):

```bash
python3 decrypt_login_info.py \
  --url "<URL>" \
  --data "<DATA>" \
  --verify-backup /path/to/backup_zalo.zl.zip
```

Nếu thành công, terminal sẽ in ra:
```text
uid: <UID>
dkey found: True (length: 32)
Tar header valid: True
Run decrypt_zalo.py with this dkey:
dkey: <DKEY>
```

---

### Bước 4: Giải mã toàn bộ file `.zl.zip` ra `.tar`
Copy `<DKEY>` ở bước trên và chạy:

```bash
python3 decrypt_zalo.py \
  /path/to/backup_zalo.zl.zip \
  /path/to/backup_zalo.tar \
  --key "<DKEY>"
```

Script sẽ giải mã theo từng chunk 4 MiB và hiển thị tiến trình cho đến khi báo `Done: /path/to/backup_zalo.tar`.

---

### Bước 5: Kiểm tra, giải nén & dọn dẹp
1. Kiểm tra file `.tar` đọc được bình thường:
   ```bash
   tar -tf /path/to/backup_zalo.tar | head -n 10
   ```
2. Giải nén:
   ```bash
   tar -xf /path/to/backup_zalo.tar
   ```
3. Thoát Zalo đang chạy qua proxy (`Ctrl + C` ở Terminal hoặc `Cmd + Q`) và mở lại Zalo PC bình thường.

---

## Xử lý lỗi thường gặp

- **Chạy lệnh mở Zalo xong thoát ngay về dấu nhắc `%`:** Do Zalo vẫn còn process chạy ngầm. Chạy `pkill -f Zalo.app` rồi mở lại.
- **Không thấy request `/api/login/getLoginInfo`:** Request này chỉ gọi khi Zalo khởi động/đăng nhập. Cần thoát hẳn Zalo rồi chạy lại bằng lệnh ở Bước 1.
- **`Tar header INVALID`:** `dkey` không khớp với tài khoản đã tạo file backup `.zl.zip` (ví dụ file backup thuộc tài khoản Zalo khác hoặc khác phiên bản mã hóa).
