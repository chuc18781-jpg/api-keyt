# API Key Service cho Vercel

API key công khai + trang admin (quản lý khóa, quy tắc, nhật ký). Chạy serverless trên Vercel, lưu dữ liệu ở Upstash Redis (có gói miễn phí). Không cần cài thư viện nào.

## Triển khai (khoảng 10 phút)

### 1. Đưa code lên GitHub
Tạo repo mới, đẩy toàn bộ thư mục này lên (giữ nguyên cấu trúc `api/`, `lib/`, `public/`, `vercel.json`).

### 2. Tạo dự án trên Vercel
vercel.com → **Add New → Project** → chọn repo vừa tạo → **Framework Preset: Other** → Deploy (lần đầu sẽ chạy nhưng chưa dùng được, vì chưa có Redis).

### 3. Gắn Upstash Redis
Trong dự án Vercel: **Storage** (hoặc **Marketplace**) → chọn **Upstash Redis** → tạo database (chọn vùng gần vùng chạy hàm, ví dụ Singapore) → **Connect to Project**. Vercel tự thêm các biến môi trường `KV_REST_API_URL` và `KV_REST_API_TOKEN` (hoặc `UPSTASH_REDIS_REST_URL/TOKEN`); code nhận cả hai kiểu.

> Nếu bạn gắn một Redis thường (Vercel thêm biến `REDIS_URL`) thay vì Upstash REST, code cũng tự dùng `REDIS_URL` (kết nối TCP/TLS). Nếu có cả hai, ưu tiên Upstash REST.

### 4. Đặt mật khẩu admin
**Settings → Environment Variables**, thêm:

| Tên | Giá trị |
|---|---|
| `ADMIN_PASSWORD` | mật khẩu admin mạnh, từ 10 ký tự |
| `SESSION_SECRET` *(khuyên dùng)* | một chuỗi ngẫu nhiên dài, dùng để ký phiên đăng nhập |

### 5. Deploy lại
**Deployments → ⋯ → Redeploy** để các biến có hiệu lực.

### 6. Dùng
- Admin: `https://ten-mien-cua-ban.vercel.app/admin`
- Gọi API: `curl -H "X-API-Key: wk_..." https://ten-mien-cua-ban.vercel.app/api/v1/verify`

Cách dùng admin (tạo quy tắc, tạo khóa, mã lỗi) giống bản trước. Quy tắc "Mặc định" được tạo sẵn.

## Cổng người dùng (trang chủ `/`)

Khách vào trang chủ, đăng ký bằng email + mật khẩu (từ 8 ký tự), rồi tự tạo/tắt/đổi tên/đổi khóa/xóa khóa API của mình và xem lượt dùng.
- Admin → tab **Người dùng**: khóa/mở, đặt lại mật khẩu, xóa tài khoản (xóa luôn khóa của họ). Khóa tài khoản sẽ vô hiệu hóa mọi khóa API của người đó.
- Admin → **Cài đặt chung → Đăng ký tài khoản người dùng**: bật/tắt đăng ký, chọn quy tắc áp cho khóa của người dùng, số khóa tối đa mỗi người (mặc định 3).
- Chưa có xác minh email và quên mật khẩu qua email (cần dịch vụ gửi mail). Người quên mật khẩu nhờ admin đặt lại.
- Chống dò mật khẩu: tối đa 10 lần sai/10 phút theo IP và theo email; tối đa 10 lượt đăng ký/giờ mỗi IP.

## Khác với bản chạy trên máy

- Dữ liệu ở Redis thay cho SQLite. Khóa chỉ lưu dạng băm SHA-256.
- Giới hạn tốc độ là **cửa sổ cố định 60 giây** (đếm bằng Redis), nên chính xác kể cả khi Vercel chạy nhiều bản sao của hàm.
- Phiên đăng nhập admin là cookie có ký (HMAC), 8 giờ. Đổi mật khẩu thì mọi phiên cũ mất hiệu lực.
- Mật khẩu: lần đầu dùng `ADMIN_PASSWORD`. Sau khi bạn đổi trong trang admin, mật khẩu mới lưu trong Redis và biến môi trường bị bỏ qua. **Quên mật khẩu?** Vào bảng điều khiển Upstash, chạy `HDEL settings admin_pw`, rồi dùng lại `ADMIN_PASSWORD`.
- Nhật ký giữ 500 yêu cầu gần nhất; thống kê 24 giờ tính theo từng giờ.

## Thêm endpoint của riêng bạn

Trong `api/index.js`, hàm `handlePublic`, thêm một nhánh `if (pathname === '/api/v1/ten-endpoint' ...)` cạnh `verify`/`ping`/`echo`. Mọi đường dẫn dưới `/api/v1/` đều tự động được kiểm tra khóa, quy tắc, tốc độ và hạn mức. Hoặc để backend khác của bạn gọi `/api/v1/verify` để xác thực khóa.

## Lưu ý

- Mỗi yêu cầu API gọi Redis khoảng 4–5 lần (qua pipeline); đặt vùng chạy hàm gần vùng Redis để nhanh. Gói miễn phí Upstash có giới hạn số lệnh mỗi ngày, nếu lưu lượng lớn hãy nâng gói.
- Yêu cầu bị từ chối cũng được ghi nhật ký; ai đó spam khóa sai sẽ tốn lệnh Redis. Có thể bật Vercel Firewall để chặn lưu lượng bất thường.
- Quy tắc "origin" chỉ có tác dụng với trình duyệt (CORS); client phía server có thể tự đặt header Origin.
- Chạy thử cục bộ không cần Vercel: `bash test/run.sh` (dùng Redis giả lập).
