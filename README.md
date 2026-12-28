# Mô phỏng Hệ thống Thẻ Thông Minh (Smart Card Simulation)

Ứng dụng web tương tác mô phỏng **4 cơ chế thẻ thông minh** phục vụ học tập và thuyết trình môn **Mật mã và An toàn thông tin**:

1. **PIV 9E/9A** — Xác thực bất đối xứng bằng chữ ký số **ECDSA P-256 + SHA-256** (mã hóa ASN.1 DER, lệnh `GENERAL AUTHENTICATE` 44 byte chuẩn NIST SP 800-73-5), chính sách khóa `9E`/`9A`, Anti-Tearing PIN/PUK, CRL trễ cache 18h, Replay, Relay NFC và `00 B0`.
2. **EMV** — Thanh toán trực tuyến bằng MAC đối xứng **HMAC-SHA-256** (`ARQC` / `ARPC`), tách biệt từ chối hạn mức (`ARC 51`), mô phỏng lỗ hổng **lừa bước PIN (Cambridge 2010)** và **Pre-play với RNG yếu**.
3. **UMTS AKA** — Xác thực hai phía trên thẻ USIM với khóa dài hạn `K` cô lập khỏi mạng phục vụ, kiểm tra kép **MAC** và **cửa sổ chống phát lại `SQN`**.
4. **MIFARE EV1** — Thẻ nhớ không tiếp xúc **MIFARE Ultralight EV1** (không có CPU), các trang EEPROM 4 byte bảo vệ ghi bằng `PWD_AUTH` và giới hạn bộ đếm 24-bit đọc/tăng không cần mật khẩu.

Ứng dụng thực hiện **mật mã thật bằng Web Crypto API** của trình duyệt, không giả lập chuỗi kết quả tĩnh.

---

## 1. Công nghệ sử dụng

- **Giao diện & Build**: React 19, TypeScript 5.7, Vite 6, Lucide React
- **Mật mã học**: Web Crypto API (`crypto.subtle`) — `ECDSA` đường cong `P-256` (`extractable: false`) với `SHA-256`, `HMAC-SHA-256`, so sánh thời gian hằng (`constantTimeEqual`)
- **Kiểm thử**: Vitest 3, `@testing-library/react`, `happy-dom`

---

## 2. Cài đặt & Khởi chạy

Yêu cầu **Node.js** (đã kèm `npm`).

```powershell
# 1. Cài đặt thư viện (chỉ cần chạy lần đầu)
npm install

# 2. Chạy server phát triển (mặc định http://localhost:5173/)
npm run dev

# 3. Chạy kiểm thử tự động
npm test

# 4. Đóng gói bản build sản xuất (kiểm tra TypeScript + Vite)
npm run build

# 5. Xem thử bản build sản xuất
npm run preview
```

> Khi mới mở trang `http://localhost:5173/`, chương trình **tự động cá thể hóa** một chiếc thẻ PIV với cặp khóa ECDSA P-256 thật (`9E` và `9A`), `PIN = 1234`, `PUK = 12345678`, `Retry = 3/3` để bạn thao tác ngay.

---

## 3. Tổng quan giao diện (5 khu vực từ trên xuống dưới)

### 3.1. Thanh điều hướng trên cùng
- **4 tab chọn cơ chế thẻ**: `PIV 9E/9A`, `EMV`, `UMTS AKA`, `MIFARE EV1`.
- **Các nút công cụ góc phải**:
  - **`Tự động` / `Từng bước`**: Chế độ `Tự động` chạy lần lượt tất cả các bước (~0,65 giây/bước). Chế độ `Từng bước` dừng ở bước `①` và hiện nút **`Bước tiếp (k/N)`** để bạn chủ động chuyển bước khi thuyết trình.
  - **`APDU (N)`**: Mở ngăn kéo **APDU Inspector** bên phải (xem bảng giải nghĩa byte và nhật ký gói Hex). `N` là số lượng gói APDU đã truyền.
  - **`So sánh`**: Mở ngăn kéo **Bảng So sánh (Bảng 1 / Slide 20)** đối chiếu nhanh 4 cơ chế thẻ.
  - **Nút Mặt trăng / Mặt trời**: Chuyển đổi giao diện Sáng (Warm Ivory / Deep Navy / Gold) và Tối (Dark Navy).

### 3.2. Thanh kịch bản nhanh & thao tác phần cứng
- Bên trái: các **nút kịch bản mẫu** (bấm 1 lần để tự áp dụng cấu hình và chạy ngay tình huống đó).
- Bên phải (riêng tab `PIV 9E/9A`): `Cá thể hóa`, `Rút thẻ` / `Cắm thẻ`, `00 B0`, `Replay`, `Relay`.
- Nút vàng ngoài cùng: **`Chạy`** (hoặc **`Quét vé`** ở tab `MIFARE EV1`) — chạy lại theo đúng các công tắc, ô nhập bạn đang chọn ở sân khấu bên dưới.

### 3.3. Dải kết luận 3 tầng độc lập
Mỗi lần chạy đều trả về **3 ô đánh giá tách biệt** nhằm chứng minh `APDU 90 00 ≠ Xác thực đúng ≠ Cấp phép`:

| Tầng | Ý nghĩa |
| :--- | :--- |
| **`① Giao tiếp APDU`** | Lệnh có truyền và thực thi xong trên vi mạch hay không (`90 00`, `69 82`, `69 83`, `98 62`, `ACK`/`NAK`). |
| **`② Bằng chứng Mật mã`** | Chữ ký ECDSA / ARQC / MAC + SQN có hợp lệ với thử thách mới hay không (`VERIFY = ACCEPT/REJECT`, `ARQC HỢP LỆ/SAI`, `MAC + SQN + RES ✓`). |
| **`③ Quyền & Chính sách`** | Quyết định nghiệp vụ cuối cùng (`MỞ CỬA`, `TỪ CHỐI QUYỀN`, `HẾT HẠN MỨC (51)`, `CHẶN RELAY`, `YÊU CẦU RESYNC`, `QUA CỔNG`). |

Ý nghĩa màu sắc: **Xanh lá** (đạt / hợp lệ) · **Vàng** (cảnh báo / lỗ hổng / thiếu xác minh người dùng) · **Đỏ** (bị chặn / lỗi / từ chối).

### 3.4. Sân khấu 3 thực thể (từ trái sang phải)

```text
[ Thẻ Smart Card ]  ⟷  [ Đầu đọc / POS / Mạng phục vụ ]  ⟷  [ Bên xác minh / Ngân hàng / Mạng nhà / Cổng vé ]
```

- **Bên trái — Vi mạch thẻ (màu Navy – Gold)**: Cắt lộ khoang **EEPROM** (bền vững, giữ khi rút thẻ) và khoang **RAM** (tạm thời, xóa ngay khi ngắt nguồn). Với `MIFARE EV1`, hiển thị lưới trang EEPROM 4 byte và bộ đếm `CNT0`. Khi bấm **`Rút thẻ`**, thẻ trượt tách sang bên trái khỏi đầu đọc.
- **Ở giữa — Thiết bị trung gian**: Đầu đọc cửa / Máy POS / Mạng phục vụ / Đầu đọc NFC. Không giữ khóa bí mật dài hạn.
- **Bên phải — Bên xác minh**: Hệ thống cửa / Ngân hàng phát hành / Mạng nhà (AuC) / Hệ thống cổng vé.
- **Hai kênh truyền SVG động** ở giữa các thực thể:
  - Làn trên (`→`): gói tin đi từ trái sang phải.
  - Làn dưới (`←`): gói tin đi từ phải sang trái.
  - Khi có tấn công trên đường truyền thẻ–đầu đọc, biểu tượng **`Kẻ tấn công`** màu đỏ xuất hiện cùng đường chích dây thẳng vào làn đang bị can thiệp.
  - Khi rút thẻ ở chế độ `PIV 9E/9A`, dây bên trái chuyển trạng thái **`NGẮT NGUỒN`**.

### 3.5. Thanh dòng thời gian các bước (`①` .. `⑧`)
- Liệt kê toàn bộ các bước của lượt chạy gần nhất thành các nút tròn `①`, `②`, `③`...
- Có thể **bấm trực tiếp vào bất kỳ bước nào** để xem lại gói tin tương ứng trên dây SVG và đọc dòng tóm tắt `FROM → TO` ngay bên dưới.

---

## 4. Hướng dẫn thao tác chi tiết từng cơ chế

### 4.1. Tab `PIV 9E/9A` (Chữ ký số & phần cứng thẻ)

**Thông số mặc định trên thẻ**
- Khóa `9E` (CAK): ECDSA P-256 (`extractable = false`), **không yêu cầu PIN**.
- Khóa `9A` (PKI-AUTH): ECDSA P-256 (`extractable = false`), **yêu cầu xác thực PIN trên RAM**.
- `PIN`: `1234` · `PUK`: `12345678` · Số lượt thử tối đa: `3/3`.

**Các nút kịch bản nhanh (theo thứ tự từ trái sang phải)**
| Nút | Tác dụng |
| :--- | :--- |
| **`UID tĩnh`** | Đọc mã định danh tĩnh qua lệnh `FF CA 00 00 00` — chứng minh đầu đọc ngây thơ dễ bị chép thẻ mà không cần khóa riêng. |
| **`9E chuẩn`** | Chạy xác thực chuẩn 8 bước với khóa `9E` (chứng thư hợp lệ, CRL đồng bộ, có quyền). Ô ③ cảnh báo vàng vì `9E` không xác minh người cầm thẻ. |
| **`9A (PIN)`** | Chuyển sang khóa `9A` và chạy. Nếu chưa xác thực PIN sẽ trả `69 82`; đã xác thực PIN (`PIN OK` trên RAM) thì cả 3 ô xanh. |
| **`Sai quyền`** | Thẻ hợp lệ (`VERIFY = ACCEPT`) nhưng nhân viên bị thu hồi quyền vào phòng → ô ③ đỏ **`TỪ CHỐI QUYỀN`**. |
| **`CRL trễ 18h`** | Chứng thư đã bị CA thu hồi nhưng bản lưu CRL cục bộ chưa đồng bộ → cảnh báo **`CRL TRỄ 18H`** và **`RỦI RO CACHE 18H`**. |

**Các nút tấn công & phần cứng (theo thứ tự từ trái sang phải)**
| Nút | Tác dụng |
| :--- | :--- |
| **`00 B0`** | Kẻ tấn công gửi lệnh đòi đọc trộm Private Key (`00 B0 00 00 00`) → thẻ từ chối với **`69 82`**. |
| **`Replay`** | Chèn lại chữ ký cũ (hoặc chữ ký biến đổi nếu chưa có chữ ký trước) vào thử thách `m` mới → dù **`APDU 90 00`**, ô ② vẫn chặn **`VERIFY = REJECT`**. |
| **`Relay`** | Mô phỏng chuyển tiếp NFC với độ trễ **`RTT = 185ms`**. Chữ ký thật vẫn hợp lệ! Nếu tắt `Giới hạn RTT NFC` sẽ cảnh báo **`BỊ LỪA RELAY!`**; nếu bật sẽ chặn **`CHẶN RELAY`** (`> 50ms`). |
| **`Rút thẻ` / `Cắm thẻ`** | Ngắt/cấp nguồn `VCC`. Khi rút, thẻ trượt sang trái, toàn bộ **RAM** hiện **`ĐÃ XÓA (NGẮT NGUỒN)`** nhưng **EEPROM** (gồm `Retry`, trạng thái khóa, `ATC`) vẫn giữ nguyên. |
| **`Cá thể hóa`** | Sinh lại cặp khóa ECDSA P-256 mới (`9E` & `9A`), đặt lại `PIN = 1234`, `Retry = 3/3`, `ATC = 0`, xóa chữ ký bắt được trước đó. |

**Điều khiển thủ công trên sân khấu**
- **Trên `Đầu đọc cửa` (cột giữa)**:
  - Nút gạt **`9E · CAK`** / **`9A · PIN`**: chọn khóa ký.
  - Ô nhập **`PIN`** + nút **`PIN`**: gửi lệnh `VERIFY PIN` (`00 20 00 00 04`).
  - Khung **`PUK (12345678)`** + nút **`Mở khóa`**: chỉ hiện ra khi thẻ đã bị khóa (`ĐÃ KHÓA`).
  - Công tắc **`Giới hạn RTT NFC`**: bật kiểm tra ngưỡng độ trễ để chặn Relay.
- **Trên `Bên xác minh` (cột phải)**:
  - Danh sách **`Chứng thư`**: `Hợp lệ` / `Hết hạn` / `Thu hồi (CA)`.
  - Công tắc **`Đồng bộ CRL`**: tắt để mô phỏng trễ cache 18 giờ.
  - Công tắc **`Quyền vào phòng`**: tắt để mô phỏng nhân viên không còn quyền ra vào.

**Cách thử quy trình Anti-Tearing & mở khóa PUK**
1. Nhập sai PIN (ví dụ `0000`) và bấm **`PIN`** 3 lần liên tiếp.
2. Quan sát bộ đếm `PIN` trong **EEPROM** giảm `2/3` → `1/3` → thẻ chuyển **`ĐÃ KHÓA`** và ô **PUK** xuất hiện.
3. Bấm **`Rút thẻ`** rồi **`Cắm thẻ`** — **RAM** bị xóa sạch nhưng **EEPROM** vẫn giữ trạng thái **`ĐÃ KHÓA`**.
4. Bấm **`Mở khóa`** (giữ `12345678`) → thẻ trở lại **`HOẠT ĐỘNG`**, `PIN 3/3`.

---

### 4.2. Tab `EMV` (Thanh toán trực tuyến ARQC / ARPC)

- **Kịch bản nhanh**:
  - **`ARQC + ARPC`**: Thanh toán chuẩn với `CSPRNG`, đủ hạn mức, có `ARPC` xác thực ngược từ ngân hàng.
  - **`Hết hạn mức`**: `ARQC` đúng (ô ② xanh) nhưng bị từ chối ở tầng chính sách **`HẾT HẠN MỨC (51)`** (ô ③ đỏ).
  - **`Lừa PIN (2010)`**: Mô phỏng tấn công chêm mạch (Wedge Attack) báo `CVM=01` cho POS nhưng `CVM=00` cho thẻ.
  - **`Pre-play RNG yếu`**: Mô phỏng phát lại `ARQC` thu trước khi POS dùng bộ sinh `UN` đoán được (`00 00 01 00`).
- **Điều khiển thủ công**:
  - **Trên `Máy POS` (giữa)**: `Số tiền (₫)` và `Bộ sinh UN` (`CSPRNG` / `RNG yếu`).
  - **Trên `Ngân hàng` (phải)**: công tắc `Đủ hạn mức`, `Phản hồi ARPC`, `Đối chiếu CVM`.
- **Thử nghiệm điểm nhấn**: Với kịch bản **`Lừa PIN (2010)`**, thử gạt **tắt** công tắc **`Đối chiếu CVM`** rồi bấm lại **`Lừa PIN (2010)`** → ngân hàng bỏ lọt giao dịch (**`DUYỆT NHẦM!`**). Gạt **bật** lại sẽ chặn với **`ARQC SAI`**.

---

### 4.3. Tab `UMTS AKA` (Xác thực hai phía trên thẻ USIM)

- **Trạng thái khởi tạo trong EEPROM**: `SEQ_MS(i) = 100`, `Max = 105`, `Δ = 8`, `L = 6`.
- **Phân tách khóa**: `Mạng phục vụ` (giữa) luôn hiển thị **`K = ∅`** — chỉ chuyển tiếp `RAND, AUTN` và so sánh `RES = XRES`.
- **Hai bước kiểm tra trên USIM**:
  1. Kiểm tra `XMAC == MAC`: sai sẽ dừng ngay với mã **`98 62`** (lỗi xác thực mạng).
  2. Kiểm tra cửa sổ `SEQ`: `SEQ_MS(i) < SEQ ≤ Max + Δ` và `Max - SEQ < L`. Nếu sai dù MAC đúng sẽ trả gói **`AUTS`** và báo **`YÊU CẦU RESYNC`**.
- **Kịch bản nhanh (theo thứ tự từ trái sang phải)**:
  - **`Sai MAC`**: Dừng ngay ở bước kiểm tra đầu tiên (`98 62`).
  - **`SEQ = 100`**: MAC đúng nhưng bị từ chối đồng bộ (`AUTS` / `YÊU CẦU RESYNC`).
  - **`SEQ = 120`**: Vượt ngưỡng `Max + Δ = 113` (`YÊU CẦU RESYNC`).
  - **`SEQ = 103`**: Vẫn được chấp nhận dù `< 105` (vì `103 > 100` và `105 - 103 = 2 < 6`). Sau khi chấp nhận, `SEQ_MS(i)` cập nhật lên `103`.
- **Điều khiển thủ công trên `Mạng nhà (AuC)` (phải)**: ô nhập `SEQ`, hai nút chọn nhanh `103` / `100`, công tắc `Sai MAC trong AUTN`, và nút **`Đặt lại SQN`** (đưa bộ số về lại `100 / 105`).

> Lưu ý: Để quan sát cả 3 trường hợp với bộ số gốc, nên bấm `Sai MAC` và `SEQ = 100` trước khi bấm `SEQ = 103` (hoặc bấm **`Đặt lại SQN`** để thử lại).

---

### 4.4. Tab `MIFARE EV1` (Thẻ nhớ không tiếp xúc)

- **Cấu trúc hiển thị trên thẻ (trái)**:
  - **EEPROM 4-Byte Pages**: `P0` (`UID 0–3`), `P1` (`UID 4–6`), `P4` (`Mã vé`), `P5` (`Trạng thái`: `00 00 00 01` = CHƯA DÙNG, `00 00 00 00` = ĐÃ DÙNG).
  - **Counter 24-bit**: `CNT0` (khởi tạo `0`).
- **Kịch bản nhanh (theo thứ tự từ trái sang phải)**:
  - **`Thiếu PWD`**: Thử ghi `P5` không có `PWD_AUTH` → mạch logic cố định trả **`NAK (04)`**.
  - **`Quét có PWD`**: Gửi `PWD_AUTH (2026)` rồi ghi `P5 = 00 00 00 00` → **`QUA CỔNG`**. Bấm nút **`Quét vé`** lần nữa sẽ bị **`TỪ CHỐI`** (vé đã dùng).
  - **`Counter mở`**: Gửi `A5 00 01 00 00` không cần mật khẩu → **`CNT0` vẫn tăng lên** (chứng minh giới hạn phần cứng).
  - **`Phát hành vé`**: Ghi lại `P5 = 00 00 00 01` (vé mới sẵn sàng).
- **Điều khiển thủ công**: công tắc `PWD_AUTH (2026)` và nút `Tăng Counter` ở cột giữa; nút `Phát hành vé mới` ở cột phải; nút `Quét vé` ở thanh trên.

---

## 5. Hai ngăn kéo công cụ

- **`APDU Inspector`** (nút **`APDU (N)`** trên thanh trên cùng):
  - Hiển thị lệnh `CMD` và phản hồi `RES` thô của lần chạy PIV gần nhất kèm **bảng giải nghĩa 9 trường byte** (`CLA`, `INS`, `P1`, `P2`, `Lc`, `Dữ liệu lệnh`, `Le`, `Dữ liệu đáp ứng`, `SW1 SW2`) của `GENERAL AUTHENTICATE (00 87 11 9E/9A)`.
  - Hiển thị **Nhật ký Hex thời gian thực** phân biệt `Terminal → Card` / `Card → Terminal`, tô màu xanh cho `90 00`, đỏ cho mã lỗi và có nút **`Xóa`**.
- **`Bảng So sánh`** (nút **`So sánh`** trên thanh trên cùng):
  - So sánh 4 cơ chế theo 7 tiêu chí: *Loại chip, Mục đích, Bên xác minh, Loại khóa, Bằng chứng, Căn cứ tin cậy, Giới hạn*.
  - Có thể **bấm trực tiếp vào tiêu đề cột** (`PIV 9E/9A`, `EMV`, `UMTS AKA`, `MIFARE EV1`) để nhảy thẳng sang tab tương ứng.

---

## 6. Giao thức APDU & Mã trạng thái được hỗ trợ

| Lệnh Hex | Tên lệnh | Chức năng |
| :--- | :--- | :--- |
| `00 A4 04 00 ...` | `SELECT AID` | Kết nối ứng dụng thẻ, trả ATR/FCI, cấp khóa phiên RAM nếu đã cá thể hóa. |
| `00 CB 3F FF 05 5C 03 5F C1 [01\|05]` | `GET DATA (PIV Cert)` | Đọc chứng thư chứa khóa công khai `9E` (`01`) hoặc `9A` (`05`). |
| `00 20 00 [00\|80] 04 [PIN]` | `VERIFY PIN` | Xác thực PIN theo quy tắc **Anti-Tearing** (giảm `retryCounter` trước khi so sánh). |
| `00 2C 00 [00\|80] 08 [PUK]` | `UNBLOCK PIN` | Mở khóa thẻ khi `PUK` khớp, đặt lại `retryCounter = 3`. |
| `00 87 11 [9E\|9A] 26 7C 24 82 00 81 20 \|\| h(32B) \|\| 00` | `GENERAL AUTHENTICATE` | Ký số ECDSA P-256 trên `h = SHA-256(m)`, trả `7C L1 82 L2 \|\| σ_DER \|\| SW`. |
| `00 88 00 00 ...` | `INTERNAL AUTHENTICATE` | Ký `Nonce \|\| Amount \|\| ATC` (hỗ trợ kiểm thử giao thức CDA). |
| `00 B0 00 00 00` | `READ PRIVATE KEY` | Luôn bị từ chối với **`69 82`**. |
| `FF CA 00 00 00` | `GET UID (PC/SC)` | Đọc mã định danh tĩnh của thẻ để đối chiếu với thử thách–đáp ứng. |

| Mã trạng thái | Ý nghĩa |
| :--- | :--- |
| `90 00` | Lệnh thực thi thành công trên chip (không thay thế cho bước kiểm tra chữ ký hay chính sách). |
| `63 Cx` | Sai PIN, còn `x` lượt thử (`63 C0` → khóa thẻ). |
| `63 00` | Sai PUK khi mở khóa thẻ. |
| `69 82` | Từ chối bảo mật (chưa xác thực PIN với khóa `9A`, hoặc lệnh cấm đọc khóa riêng `00 B0`). |
| `69 83` | Thẻ đã bị khóa PIN. |
| `69 85` | Thẻ chưa được cá thể hóa cặp khóa. |
| `98 62` | Lỗi xác thực MAC phía USIM (`UMTS AKA`). |
| `ACK (0A)` / `NAK (04)` | Phản hồi chấp nhận / từ chối ghi của mạch cố định `MIFARE EV1`. |

---

## 7. Kiến trúc bảo mật & Cấu trúc mã nguồn

- Toàn bộ `EEPROM` và `RAM` bên trong `SmartCardChip` sử dụng **ECMAScript private fields (`#eeprom`, `#ram`)** và `CryptoKey` không cho phép xuất (`extractable: false`).
- `CardTerminal` **không import `SmartCardChip`** và không truy cập được khóa riêng — mọi giao tiếp đều đi qua interface `transmitAPDU(hexCommand)`.

```text
src/
├── App.tsx                             # Điều phối 4 cơ chế, kịch bản, nhịp bước & 2 ngăn kéo
├── index.css                           # Giao diện Sáng/Tối, SVG animation, thẻ Navy–Gold
├── core/
│   ├── SmartCardChip.ts                # Vi mạch thẻ cô lập (#eeprom, #ram, ECDSA P-256, Anti-Tearing)
│   ├── CardTerminal.ts                 # Đầu đọc thẻ (chỉ giao tiếp qua transmitAPDU)
│   ├── ApduChannel.ts                  # Kênh truyền, ghi log Hex và mô phỏng can thiệp gói tin
│   ├── types.ts                        # Định nghĩa kiểu dữ liệu APDU & snapshot vi mạch
│   ├── protocolTypes.ts                # Kiểu dữ liệu bước chạy & kết luận 3 tầng
│   ├── piv/PivSystem.ts                # Luồng PIV 9E/9A, CRL 18h, ACL, UID tĩnh, Replay, Relay
│   ├── emv/EmvOnlineEngine.ts          # Luồng EMV trực tuyến ARQC/ARPC, Cambridge 2010, Pre-play
│   ├── aka/UmtsAkaEngine.ts            # Luồng UMTS AKA, kiểm tra MAC và cửa sổ SQN
│   └── mifare/MifareEv1Engine.ts       # Mô phỏng EEPROM 4B, PWD_AUTH và bộ đếm 24-bit
├── utils/
│   ├── der.ts                          # Chuyển đổi ASN.1 DER & phân tích 9 trường byte 00 87 11
│   └── hex.ts                          # Chuyển đổi hex/byte, RNG và constantTimeEqual
├── components/
│   ├── TopMechanismBar.tsx             # Thanh trên cùng (4 tab + công cụ)
│   ├── ScenarioPresetBar.tsx           # Thanh kịch bản nhanh & thao tác phần cứng
│   ├── ThreeLayerVerdictStrip.tsx      # Dải kết luận 3 tầng độc lập
│   ├── ThreeActorStage.tsx             # Sân khấu [Thẻ] ⟷ [Đầu đọc] ⟷ [Bên xác minh] & SVG
│   ├── ApduByteInspectorDrawer.tsx     # Ngăn kéo soi byte APDU & nhật ký Hex
│   └── ComparisonMatrixDrawer.tsx      # Ngăn kéo bảng so sánh 4 cơ chế
└── __tests__/
    └── App.e2e.test.tsx                # Kiểm thử E2E toàn bộ giao diện 4 cơ chế (happy-dom)
```

> *Ghi chú*: Các file test đơn vị cho lõi mật mã và 4 cơ chế nằm tại `src/core/__tests__/smartcard.test.ts` và `src/core/__tests__/mechanisms.test.ts`. Các file component phiên bản cũ (`TerminalColumn.tsx`, `AttackerApduColumn.tsx`, `ChipInternalsColumn.tsx`, `QuickActionBar.tsx`, `InteractiveDiagramStage.tsx`, `HexLogDrawer.tsx`) không được `App.tsx` sử dụng.

---

## 8. Kiểm thử tự động

Chạy toàn bộ bộ test bằng lệnh `npm test`:

- **`src/core/__tests__/smartcard.test.ts`** (4 test): Kiểm tra cô lập hoàn toàn `CardTerminal` khỏi `privateKey`, quy tắc Anti-Tearing khi mất nguồn, chu trình khóa PIN 3 lần / rút thẻ / mở khóa PUK và xác thực CDA.
- **`src/core/__tests__/mechanisms.test.ts`** (5 test): Kiểm tra mã hóa ASN.1 DER & gói lệnh 44 byte `00 87 11 9E/9A`, PIV (`9E`/`9A`, CRL 18h, ACL, Replay, Relay, `00 B0`, UID tĩnh), EMV (`ARQC`/`ARPC`, hạn mức, Cambridge 2010, Pre-play), UMTS AKA (`SEQ=103/100/120`, sai MAC) và MIFARE EV1 (`NAK`, `01 → 00`, Counter không cần mật khẩu).
- **`src/__tests__/App.e2e.test.tsx`** (1 test tổng hợp): Kiểm tra thao tác giao diện xuyên suốt cả 4 tab, chế độ từng bước, hai ngăn kéo `APDU Inspector` / `Bảng So sánh` và chuyển đổi nền Sáng/Tối.
