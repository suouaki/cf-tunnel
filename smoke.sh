#!/usr/bin/env bash
# 冒烟测试: 使用假的 cloudflared 桩程序，验证校验函数、多隧道生命周期、
# 固定隧道多域名/单服务编辑、v1.1 数据迁移。用法: bash tests/smoke.sh
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T=$(mktemp -d)
export HOME="$T/home"; mkdir -p "$HOME" "$T/bin"
export CF_TUNNEL_HOME="$T/cfhome" PATH="$T/bin:$PATH" NO_COLOR=1 STUB_STATE="$T/stub.state"
S="bash $ROOT/cf-tunnel.sh"
trap '$S stop >/dev/null 2>&1; rm -rf "$T"' EXIT
pass=0; fail=0
check() { if eval "$2"; then pass=$((pass+1)); echo "  ok   - $1"; else fail=$((fail+1)); echo "  FAIL - $1"; fi; }
pidof_inst() { cat "$CF_TUNNEL_HOME/tunnels/$1/run/tunnel.pid" 2>/dev/null; }
UUID=11111111-2222-3333-4444-555555555555

cat >"$T/bin/cloudflared" <<'STUB'
#!/usr/bin/env bash
UUID=11111111-2222-3333-4444-555555555555
args=" $* "
[ "${1:-}" = "--version" ] && { echo "cloudflared version 2099.1.0 (stub)"; exit 0; }
case "$args" in
  *" tunnel login "*) mkdir -p "$HOME/.cloudflared"; : >"$HOME/.cloudflared/cert.pem"; exit 0 ;;
  *" tunnel list "*) echo "ID NAME CREATED CONNECTIONS"; [ -f "$STUB_STATE" ] && while read -r n; do echo "$UUID $n 2026-11-27T00:00:00Z"; done <"$STUB_STATE"; exit 0 ;;
  *" tunnel create "*) n=${@: -1}; echo "$n" >>"$STUB_STATE"; mkdir -p "$HOME/.cloudflared"; echo '{}' >"$HOME/.cloudflared/$UUID.json"; echo "Created tunnel $n with id $UUID"; exit 0 ;;
  *" route dns "*) echo "Added CNAME ${@: -1}"; echo "route ${@: -1}" >>"$STUB_STATE.dns"; exit 0 ;;
  *" tunnel delete "*) exit 0 ;;
esac
echo "INFO args: $*"
case "$args" in *" run "*) echo "INFO token-env-set=${TUNNEL_TOKEN:+yes}";; *) echo "INFO https://stub-$RANDOM.trycloudflare.com";; esac
trap 'exit 0' TERM; while :; do sleep 1; done
STUB
chmod +x "$T/bin/cloudflared"

echo "[校验函数]"
# shellcheck disable=SC1090
( source "$ROOT/cf-tunnel.sh"
  ok_=0; for c in 'valid_port 8080' 'valid_port 65535' '! valid_port 0' '! valid_port 65536' '! valid_port abc' \
    'valid_scheme https' '! valid_scheme ftp' 'valid_fqdn app.example.com' '! valid_fqdn foo' 'valid_host 127.0.0.1' 'valid_host [::1]'; do
    eval "$c" || { echo "  FAIL - $c"; ok_=1; }; done
  tk=$(extract_token "cloudflared service install eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abc")
  [ "$tk" = eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9abc ] || { echo "  FAIL - token"; ok_=1; }
  exit $ok_ ) && { pass=$((pass+1)); echo "  ok   - 校验函数全部通过"; } || { fail=$((fail+1)); }

echo "[多个临时隧道]"
out=$($S quick -p 3000 -d -y 2>&1)
check "默认隧道名 quick-3000 且输出临时域名" 'echo "$out" | grep -q "quick-3000" && echo "$out" | grep -q trycloudflare.com'
$S quick -p 3001 -t vite -d -y >/dev/null 2>&1
lst=$($S list 2>&1)
check "list 显示两个运行中隧道" '[ "$(echo "$lst" | grep -c 运行中)" = 2 ]'
check "两个隧道 PID 不同" '[ "$(pidof_inst quick-3000)" != "$(pidof_inst vite)" ] && [ -n "$(pidof_inst vite)" ]'
out2=$($S quick -p 3000 -d -y 2>&1)
check "重复启动同一隧道不重复拉起" 'echo "$out2" | grep -q "配置无变化"'
check "quick 配置文件非空" 'grep -q no-autoupdate "$CF_TUNNEL_HOME/quick-config.yml"'
$S service edit -t vite -p 4000 -y >/dev/null 2>&1
check "编辑临时隧道转发端口并自动重启" 'grep -q "http://127.0.0.1:4000" "$CF_TUNNEL_HOME/tunnels/vite/cf-tunnel.log"'
check "临时隧道不允许添加第二个服务" '$S service add -t vite --hostname a.example.com -y 2>&1 | grep -q "只能转发一个"'
$S stop -t vite >/dev/null 2>&1
check "stop -t 只停止指定隧道" '[ -z "$(pidof_inst vite)" ] && [ -n "$(pidof_inst quick-3000)" ]'
$S stop >/dev/null 2>&1
st=$($S status 2>&1)
check "stop 全部后均为已停止" '[ "$(echo "$st" | grep -c 已停止)" -ge 2 ]'
check "多隧道 logs 不带 -t 需指定" '$S logs 2>&1 | grep -q "请用 -t 指定"'
check "logs -t 可读取" '$S logs -t quick-3000 -n 3 | grep -q "args:"'

echo "[固定隧道: 多域名 + 单服务编辑]"
$S named --mode cli -t dev --hostname a.example.com -p 8080 -y -d >/dev/null 2>&1
CFG="$CF_TUNNEL_HOME/tunnels/dev/config.yml"
check "创建隧道并生成 config.yml(含 404 兜底)" 'grep -q "hostname: a.example.com" "$CFG" && grep -q "http_status:404" "$CFG"'
check "绑定了 DNS" 'grep -q "a.example.com" "$STUB_STATE.dns"'
p1=$(pidof_inst dev)
$S service add -t dev --hostname b.example.com -p 9090 --host-header localhost -y >/dev/null 2>&1
check "新增第二个域名服务" 'grep -q "b.example.com" "$CFG" && grep -q "127.0.0.1:9090" "$CFG" && grep -q "httpHostHeader: localhost" "$CFG"'
check "新增服务后自动重启(PID 变化)" '[ -n "$(pidof_inst dev)" ] && [ "$(pidof_inst dev)" != "$p1" ]'
$S service edit -t dev --service b.example.com -p 9191 -y >/dev/null 2>&1
check "仅编辑 b 的端口" 'grep -q "127.0.0.1:9191" "$CFG" && grep -q "127.0.0.1:8080" "$CFG" && ! grep -q ":9090" "$CFG"'
$S service edit -t dev --service 1 --hostname c.example.com -y >/dev/null 2>&1
check "按编号改域名 a->c 并绑定新 DNS" 'grep -q "hostname: c.example.com" "$CFG" && ! grep -q "hostname: a.example.com" "$CFG" && grep -q "c.example.com" "$STUB_STATE.dns"'
check "重复域名被拒绝" '$S service edit -t dev --service 2 --hostname c.example.com -y 2>&1 | grep -q "已被第"'
sl=$($S service list -t dev 2>&1)
check "service list 列出两个服务" 'echo "$sl" | grep -q "1) c.example.com" && echo "$sl" | grep -q "2) b.example.com"'
$S service rm -t dev --service c.example.com -y >/dev/null 2>&1
check "删除单个服务后仅保留 b" '! grep -q "c.example.com" "$CFG" && grep -q "b.example.com" "$CFG"'
check "services.conf 与 config 一致(1 行)" '[ "$(grep -c . "$CF_TUNNEL_HOME/tunnels/dev/services.conf")" = 1 ]'
$S stop >/dev/null 2>&1

echo "[Token 隧道 + 删除]"
TOK=eyJhIjoiMTIzNDU2Nzg5MCIsInQiOiJhYmNkZWYiLCJzIjoieHl6In0=
CF_TUNNEL_TOKEN=$TOK $S named --mode token -t tk -y -d >/dev/null 2>&1; sleep 1
TF="$CF_TUNNEL_HOME/tunnels/tk/token.env"
check "Token 文件权限 600" '[ "$(stat -c %a "$TF" 2>/dev/null || stat -f %Lp "$TF")" = 600 ]'
check "Token 经环境变量传入且不在日志" 'grep -q "token-env-set=yes" "$CF_TUNNEL_HOME/tunnels/tk/cf-tunnel.log" && ! grep -q "$TOK" "$CF_TUNNEL_HOME/tunnels/tk/cf-tunnel.log"'
check "token 隧道拒绝服务编辑" '$S service edit -t tk -y 2>&1 | grep -q "Zero Trust"'
$S delete -t tk -y >/dev/null 2>&1
check "delete 后隧道目录被移除" '[ ! -d "$CF_TUNNEL_HOME/tunnels/tk" ]'

echo "[v1.1 数据迁移]"
T2="$T/legacy"; mkdir -p "$T2/run"
printf "MODE=quick\nSCHEME=http\nHOST=127.0.0.1\nPORT=7000\nHOST_HEADER=''\nNO_TLS_VERIFY=0\nTUNNEL_NAME=''\nTUNNEL_HOSTNAME=''\n" >"$T2/profile.conf"
mig=$(CF_TUNNEL_HOME="$T2" $S list 2>&1)
check "旧配置迁移为 default 隧道" 'echo "$mig" | grep -q "default" && echo "$mig" | grep -q "7000"'


echo "[v1.3: v1.2 数据零破坏读取]"
L="$CF_TUNNEL_HOME/tunnels"
mkdir -p "$L/legacy12/run" "$L/tok12/run"
printf "MODE=cli\nTUNNEL_NAME=old-remote\nTUNNEL_ID=99999999-8888-7777-6666-555555555555\n" >"$L/legacy12/profile.conf"
printf 'a.old.example.com|http|127.0.0.1|8080||0\nb.old.example.com|https|localhost|8443|app.local|1\n' >"$L/legacy12/services.conf"
printf "MODE=token\nTUNNEL_NAME=''\nTUNNEL_ID=''\n" >"$L/tok12/profile.conf"
printf 'TUNNEL_TOKEN=%s\n' "$TOK" >"$L/tok12/token.env"; chmod 600 "$L/tok12/token.env"
before=$(cat "$L/legacy12/profile.conf" "$L/legacy12/services.conf" "$L/tok12/profile.conf" "$L/tok12/token.env" | cksum)
lst=$($S list 2>&1); $S status >/dev/null 2>&1; $S service list -t legacy12 >/dev/null 2>&1
after=$(cat "$L/legacy12/profile.conf" "$L/legacy12/services.conf" "$L/tok12/profile.conf" "$L/tok12/token.env" | cksum)
check "只读命令不改动旧文件" '[ "$before" = "$after" ]'
check "旧 token.env 权限仍为 600" '[ "$(stat -c %a "$L/tok12/token.env" 2>/dev/null || stat -f %Lp "$L/tok12/token.env")" = 600 ]'
check "list 标注本地名与远端隧道名" 'echo "$lst" | grep -q "legacy12 (远端: old-remote)"'
check "list 逐条显示 cli 全部域名->本地服务" 'echo "$lst" | grep -q "a.old.example.com .*-> http://127.0.0.1:8080" && echo "$lst" | grep -q "b.old.example.com .*-> https://localhost:8443" && echo "$lst" | grep -q "Host:app.local"'
check "未备注的 token 隧道提示可添加域名备注" 'echo "$lst" | grep -q "Zero Trust 控制台路由 - 可编辑添加域名备注"'

echo "[v1.3: Token 备注域名]"
$S service edit -t tok12 --hostname app.example.com -y >/dev/null 2>&1
lst=$($S list 2>&1)
check "token 备注域名 + [控制台托管] 标识" 'echo "$lst" | grep -q "app.example.com .*\[控制台托管\]"'
check "备注写入 profile 且 token.env 未变" 'grep -q "NOTE_HOSTNAME=app.example.com" "$L/tok12/profile.conf" && grep -q "$TOK" "$L/tok12/token.env"'
$S service edit -t tok12 --hostname "a.example.com, b.example.com" -y >/dev/null 2>&1
check "支持多个备注域名(逗号分隔)" '$S list 2>&1 | grep -q "b.example.com .*\[控制台托管\]"'
check "非法备注域名被拒绝" '$S service edit -t tok12 --hostname "not a domain" -y 2>&1 | grep -q "无效"'
$S service edit -t tok12 --hostname - -y >/dev/null 2>&1
check "可清除备注域名" '$S list 2>&1 | grep -q "可编辑添加域名备注"'
CF_TUNNEL_TOKEN=$TOK $S named --mode token -t tk3 --hostname note.example.com -y -d >/dev/null 2>&1
check "named --mode token --hostname 创建时写入备注" '$S list 2>&1 | grep -q "note.example.com"'
$S stop -t tk3 >/dev/null 2>&1

echo "[v1.3: 待重启标注 / 端口监听预警 / 配置备份]"
python3 - "$T/port" <<'PY' &
import socket,sys,time
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",0)); s.listen(5)
open(sys.argv[1],"w").write(str(s.getsockname()[1])); time.sleep(60)
PY
LP=$!; for _ in 1 2 3 4 5 6 7 8 9 10; do [ -s "$T/port" ] && break; sleep 0.3; done; PORT_OK=$(cat "$T/port")
out=$($S quick -p "$PORT_OK" -t lis -d -y 2>&1)
check "本地端口有监听时不告警" '! echo "$out" | grep -q "暂无服务监听"'
out=$($S quick -p 3999 -t nolis -d -y 2>&1)
check "本地端口无监听仅告警且仍启动" 'echo "$out" | grep -q "127.0.0.1:3999 暂无服务监听" && [ -n "$(pidof_inst nolis)" ]'
check "运行中未改配置不标注待重启" '! $S list 2>&1 | grep -q "待重启生效"'
sed -i.bak 's/|3999|/|3998|/' "$L/nolis/services.conf"
check "配置指纹变化后 list 标注 [待重启生效]" '$S list 2>&1 | grep nolis | grep -q "待重启生效"'
check "status 详情同样标注" '$S status -t nolis 2>&1 | grep -q "待重启生效"'
$S restart -t nolis >/dev/null 2>&1
check "重启后标注消失" '! $S list 2>&1 | grep -q "待重启生效"'
check "list 运行中展示 trycloudflare 临时域名" '$S list 2>&1 | grep nolis -A1 | grep -q "=>  https://stub-.*trycloudflare.com" || $S list 2>&1 | grep -q "=>  https://stub-"'
$S stop -t lis >/dev/null 2>&1; $S stop -t nolis >/dev/null 2>&1; kill $LP 2>/dev/null
check "service 变更生成备份" '[ "$(ls "$CF_TUNNEL_HOME/tunnels/dev/backups" 2>/dev/null | grep -c "^services.conf")" -ge 1 ]'
check "备份目录权限 700" '[ "$(stat -c %a "$CF_TUNNEL_HOME/tunnels/dev/backups" 2>/dev/null || stat -f %Lp "$CF_TUNNEL_HOME/tunnels/dev/backups")" = 700 ]'

echo "[v1.3: doctor / 权限 / SHA256]"
chmod 644 "$L/tok12/token.env"
doc=$($S doctor 2>&1)
check "doctor 输出各检查段" 'echo "$doc" | grep -q "cloudflared stub\|2099.1.0" && echo "$doc" | grep -q "外网连通性" && echo "$doc" | grep -q "授权与凭据"'
check "doctor 检出 token.env 权限异常" 'echo "$doc" | grep -q "token.env 权限为 644"'
check "doctor 检出 cli 凭据缺失" 'echo "$doc" | grep -q "缺少隧道凭据"'
check "doctor 检查本地端口监听" 'echo "$doc" | grep -q "127.0.0.1:8080 暂无监听"'
chmod 600 "$L/tok12/token.env"
check "目录权限 700" '[ "$(stat -c %a "$CF_TUNNEL_HOME" 2>/dev/null || stat -f %Lp "$CF_TUNNEL_HOME")" = 700 ]'
( source "$ROOT/cf-tunnel.sh"; f="$T/blob"; echo hello >"$f"; h=$(sha256_of "$f")
  FLAG_SHA256=$h; verify_sha256 "$f" >/dev/null 2>&1 || exit 1
  FLAG_SHA256=$(echo "$h" | tr a-f A-F); verify_sha256 "$f" >/dev/null 2>&1 || exit 2
  FLAG_SHA256=deadbeef; verify_sha256 "$f" >/dev/null 2>&1 && exit 3
  FLAG_SHA256=""; verify_sha256 "$f" || exit 4; exit 0 ) && { pass=$((pass+1)); echo "  ok   - SHA256 校验: 匹配/大小写/不匹配/未设置"; } || { fail=$((fail+1)); echo "  FAIL - SHA256 校验"; }

echo "[自启(无 systemd 环境降级)]"
st5=$($S autostart status -t dev 2>&1)
check "自启状态: 未配置" 'echo "$st5" | grep -q "未配置"'

echo; echo "通过 $pass, 失败 $fail"; [ "$fail" = 0 ]
