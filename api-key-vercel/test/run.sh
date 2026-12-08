#!/bin/bash
# Kiểm thử end-to-end với Redis giả lập. Dùng: bash test/run.sh   (PARSE_BODY=1 để mô phỏng req.body của Vercel)
cd "$(dirname "$0")/.."
T=$(mktemp -d)
export MOCK_PORT=4455 PORT=3456 UPSTASH_REDIS_REST_URL=http://127.0.0.1:4455 UPSTASH_REDIS_REST_TOKEN=testtoken ADMIN_PASSWORD='matkhau-test-123'
node test/mock-upstash.js & MP=$!
node test/dev-server.js > $T/server.log 2>&1 & SP=$!
sleep 1
B=http://127.0.0.1:3456
A=(-H 'Content-Type: application/json' -H 'X-Requested-With: admin' -b $T/cj -c $T/cj)
pass=0; fail=0
chk(){ if [ "$2" = "$3" ]; then echo "OK   $1"; pass=$((pass+1)); else echo "FAIL $1 (muốn $3, nhận $2)"; fail=$((fail+1)); fi; }
code(){ curl -s -o /dev/null -w '%{http_code}' "$@"; }
py(){ python3 -c "import sys,json;d=json.load(sys.stdin);print($1)"; }
# tránh cửa sổ 60 giây bị cắt đôi giữa chừng
s=$(date +%S); [ "$s" -ge 54 ] && sleep $((61 - s))

chk "health" "$(code $B/health)" 200
chk "trang admin" "$(code $B/admin)" 200
chk "admin chưa đăng nhập bị chặn" "$(code $B/admin/api/keys)" 401
chk "thiếu header CSRF" "$(code -X POST -H 'Content-Type: application/json' -d '{"password":"matkhau-test-123"}' $B/admin/api/login)" 403
chk "sai mật khẩu" "$(code -X POST "${A[@]}" -d '{"password":"sai"}' $B/admin/api/login)" 401
chk "đăng nhập đúng" "$(code -X POST "${A[@]}" -d '{"password":"matkhau-test-123"}' $B/admin/api/login)" 200
chk "cookie giả bị từ chối" "$(code -H 'Cookie: sid=abc.def' $B/admin/api/keys)" 401
chk "có quy tắc mặc định" "$(curl -s "${A[@]}" $B/admin/api/rules | py "d['rules'][0]['name']")" "Mặc định"

curl -s -X POST "${A[@]}" -d '{"name":"Chặt","rate_per_min":3,"daily_quota":100,"allowed_endpoints":"/api/v1/ping\n/api/v1/verify"}' $B/admin/api/rules >/dev/null
RID=$(curl -s "${A[@]}" $B/admin/api/rules | py "[r['id'] for r in d['rules'] if r['name']=='Chặt'][0]")
chk "trùng tên quy tắc" "$(code -X POST "${A[@]}" -d '{"name":"Chặt"}' $B/admin/api/rules)" 409
chk "IP sai định dạng" "$(code -X POST "${A[@]}" -d '{"name":"x","allowed_ips":"abc.def"}' $B/admin/api/rules)" 400

KJ=$(curl -s -X POST "${A[@]}" -d "{\"name\":\"Test\",\"rule_id\":$RID}" $B/admin/api/keys)
KEY=$(echo "$KJ" | py "d['key']"); KID=$(echo "$KJ" | py "d['id']")

chk "không có key" "$(code $B/api/v1/verify)" 401
chk "key sai" "$(code -H 'X-API-Key: wk_saisai' $B/api/v1/verify)" 401
chk "verify X-API-Key" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 200
chk "verify Bearer" "$(code -H "Authorization: Bearer $KEY" $B/api/v1/ping)" 200
chk "endpoint ngoài quy tắc" "$(code -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d '{}' $B/api/v1/echo)" 403
chk "key trong query string không nhận" "$(code "$B/api/v1/verify?api_key=$KEY")" 401
chk "yêu cầu thứ 3 qua" "$(code -H "X-API-Key: $KEY" $B/api/v1/ping)" 200
chk "yêu cầu thứ 4 bị 429" "$(code -H "X-API-Key: $KEY" $B/api/v1/ping)" 429
chk "429 có Retry-After" "$(curl -s -i -H "X-API-Key: $KEY" $B/api/v1/ping | grep -ci '^retry-after')" 1

curl -s -X PUT "${A[@]}" -d '{"rate_per_min":0,"allowed_endpoints":""}' $B/admin/api/rules/$RID >/dev/null
chk "echo POST trả lại JSON" "$(curl -s -X POST -H "X-API-Key: $KEY" -H 'Content-Type: application/json' -d '{"a":1}' $B/api/v1/echo | py "d['echo']['a']")" 1

curl -s -X PATCH "${A[@]}" -d '{"active":false}' $B/admin/api/keys/$KID >/dev/null
chk "key bị khóa" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 403
curl -s -X PATCH "${A[@]}" -d '{"active":true,"expires_at":1000}' $B/admin/api/keys/$KID >/dev/null
chk "key hết hạn" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 403
curl -s -X PATCH "${A[@]}" -d '{"expires_at":null}' $B/admin/api/keys/$KID >/dev/null
chk "hết hạn xóa đi dùng lại được" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 200

curl -s -X PUT "${A[@]}" -d '{"allowed_ips":"10.0.0.0/8"}' $B/admin/api/rules/$RID >/dev/null
chk "IP ngoài danh sách" "$(code -H 'X-Forwarded-For: 8.8.8.8' -H "X-API-Key: $KEY" $B/api/v1/verify)" 403
chk "IP trong CIDR" "$(code -H 'X-Forwarded-For: 10.1.2.3' -H "X-API-Key: $KEY" $B/api/v1/verify)" 200
curl -s -X PUT "${A[@]}" -d '{"allowed_ips":"","allowed_origins":"https://ok.example"}' $B/admin/api/rules/$RID >/dev/null
chk "origin sai" "$(code -H 'Origin: https://evil.example' -H "X-API-Key: $KEY" $B/api/v1/verify)" 403
chk "origin đúng" "$(code -H 'Origin: https://ok.example' -H "X-API-Key: $KEY" $B/api/v1/verify)" 200
chk "preflight CORS" "$(code -X OPTIONS -H 'Origin: https://ok.example' $B/api/v1/verify)" 204

curl -s -X PUT "${A[@]}" -d '{"blocked_ips":"1.2.3.4"}' $B/admin/api/settings >/dev/null
chk "IP chặn toàn cục" "$(code -H 'X-Forwarded-For: 1.2.3.4' -H "X-API-Key: $KEY" $B/api/v1/verify)" 403
curl -s -X PUT "${A[@]}" -d '{"blocked_ips":"","enabled":false}' $B/admin/api/settings >/dev/null
chk "dịch vụ tắt" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 503
curl -s -X PUT "${A[@]}" -d '{"enabled":true}' $B/admin/api/settings >/dev/null
chk "bật lại" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 200

# hạn mức ngày
curl -s -X PUT "${A[@]}" -d '{"allowed_origins":"","daily_quota":2}' $B/admin/api/rules/$RID >/dev/null
KJ2=$(curl -s -X POST "${A[@]}" -d "{\"name\":\"Quota\",\"rule_id\":$RID}" $B/admin/api/keys); K2=$(echo "$KJ2" | py "d['key']")
code -H "X-API-Key: $K2" $B/api/v1/ping >/dev/null; code -H "X-API-Key: $K2" $B/api/v1/ping >/dev/null
chk "hết hạn mức ngày" "$(code -H "X-API-Key: $K2" $B/api/v1/ping)" 429
curl -s -X PUT "${A[@]}" -d '{"daily_quota":1000}' $B/admin/api/rules/$RID >/dev/null

chk "danh sách khóa có số lượt" "$(curl -s "${A[@]}" $B/admin/api/keys | py "[k for k in d['keys'] if k['id']==$KID][0]['total_requests']>3")" True
chk "thống kê 24h" "$(curl -s "${A[@]}" $B/admin/api/stats | py "d['last24h']['total']>10 and d['last24h']['limited']>=1")" True
chk "nhật ký" "$(curl -s "${A[@]}" "$B/admin/api/logs?limit=5" | py "len(d['logs'])")" 5

NEW=$(curl -s -X POST "${A[@]}" -d '{}' $B/admin/api/keys/$KID/rotate | py "d['key']")
chk "khóa cũ mất hiệu lực" "$(code -H "X-API-Key: $KEY" $B/api/v1/verify)" 401
chk "khóa mới dùng được" "$(code -H "X-API-Key: $NEW" $B/api/v1/verify)" 200
chk "không xóa quy tắc đang dùng" "$(code -X DELETE "${A[@]}" $B/admin/api/rules/$RID)" 409
chk "xóa khóa" "$(code -X DELETE "${A[@]}" $B/admin/api/keys/$KID)" 200
chk "khóa đã xóa không dùng được" "$(code -H "X-API-Key: $NEW" $B/api/v1/verify)" 401
curl -s -X DELETE "${A[@]}" $B/admin/api/keys/$(echo "$KJ2" | py "d['id']") >/dev/null
chk "xóa quy tắc" "$(code -X DELETE "${A[@]}" $B/admin/api/rules/$RID)" 200

if curl -s $B/../__dump >/dev/null 2>&1; then :; fi
DUMP=$(curl -s http://127.0.0.1:4455/__dump)
if echo "$DUMP" | grep -q "$NEW"; then echo "FAIL khóa gốc nằm trong Redis"; fail=$((fail+1)); else echo "OK   Redis chỉ lưu hash, không lưu khóa gốc"; pass=$((pass+1)); fi

chk "đổi mật khẩu" "$(code -X POST "${A[@]}" -d '{"current":"matkhau-test-123","next":"matkhau-moi-4567"}' $B/admin/api/password)" 200
chk "phiên cũ bị hủy" "$(code -b $T/cj $B/admin/api/keys)" 401
chk "mật khẩu cũ không dùng được" "$(code -X POST "${A[@]}" -d '{"password":"matkhau-test-123"}' $B/admin/api/login)" 401
chk "mật khẩu mới dùng được" "$(code -X POST "${A[@]}" -d '{"password":"matkhau-moi-4567"}' $B/admin/api/login)" 200
for i in 1 2 3 4 5 6; do code -X POST "${A[@]}" -H 'X-Forwarded-For: 9.9.9.9' -d '{"password":"sai"}' $B/admin/api/login >/dev/null; done
chk "khóa đăng nhập sau nhiều lần sai" "$(code -X POST "${A[@]}" -H 'X-Forwarded-For: 9.9.9.9' -d '{"password":"matkhau-moi-4567"}' $B/admin/api/login)" 429

kill $SP $MP 2>/dev/null
echo "---- $pass đạt, $fail lỗi ----"
grep -iE 'error|TypeError' $T/server.log | head
