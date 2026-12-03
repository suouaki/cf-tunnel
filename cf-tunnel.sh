#!/usr/bin/env bash
# =============================================================================
# cf-tunnel.sh — Cloudflare Tunnel 内网穿透管理脚本
#   * 跨平台: Linux / macOS / Windows(Git Bash, MSYS2, Cygwin) / WSL
#   * 多隧道: 每个隧道是一个独立实例(独立 PID/日志/自启服务)
#       - 临时隧道(quick): 一个实例转发一个本地服务, 可创建多个实例
#       - 固定隧道(cli):   一个实例可挂多个域名 -> 多个本地服务, 可单独增删改
#       - 固定隧道(token): Token 托管, 路由由 Zero Trust 控制台管理
#   * 管理: 隧道管理菜单, start / stop / status / logs, systemd / launchd 自启
#   * 兼容 Bash 3.2+ (macOS 自带 bash 可直接运行)
# =============================================================================
VERSION="1.3.0"
set -o pipefail

CF_HOME="${CF_TUNNEL_HOME:-$HOME/.cf-tunnel}"
export CF_TUNNEL_HOME="$CF_HOME"
TUNNELS_DIR="$CF_HOME/tunnels"
EMPTY_CFG="$CF_HOME/quick-config.yml"
CFD_DIR="$HOME/.cloudflared"
RELEASE_BASE="https://github.com/cloudflare/cloudflared/releases/latest/download"
DOWNLOAD_PAGE="https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/downloads/"
MAX_LOG_BYTES=5242880
FLAG_SHA256="${CF_TUNNEL_SHA256:-}"

SELF="${BASH_SOURCE[0]:-$0}"
SELF="$(cd "$(dirname "$SELF")" 2>/dev/null && pwd)/$(basename "$SELF")"

# ----------------------------------------------------------------------------
# 日志输出
# ----------------------------------------------------------------------------
if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
  C_B=$'\033[34m'; C_G=$'\033[32m'; C_Y=$'\033[33m'; C_R=$'\033[31m'; C_0=$'\033[0m'
else
  C_B=""; C_G=""; C_Y=""; C_R=""; C_0=""
fi
info() { printf '%s[INFO]%s %s\n' "$C_B" "$C_0" "$*"; }
ok()   { printf '%s[OK]%s   %s\n' "$C_G" "$C_0" "$*"; }
warn() { printf '%s[WARN]%s %s\n' "$C_Y" "$C_0" "$*" >&2; }
err()  { printf '%s[ERR]%s  %s\n' "$C_R" "$C_0" "$*" >&2; }
die()  { err "$*"; exit 1; }

have()    { command -v "$1" >/dev/null 2>&1; }
is_root() { [ "$(id -u)" = "0" ]; }
as_root() { if is_root; then "$@"; else sudo "$@"; fi; }
priv()    { local s=$1; shift; if [ "$s" = system ]; then as_root "$@"; else "$@"; fi; }
now()     { date '+%Y-%m-%d %H:%M:%S'; }

INTERACTIVE=0
if [ -t 0 ] && [ -t 1 ]; then INTERACTIVE=1; fi

confirm() { # confirm "问题" [Y|N]   非交互模式直接返回默认值
  local def=${2:-Y} hint a
  if [ "$def" = Y ]; then hint="Y/n"; else hint="y/N"; fi
  if [ "$INTERACTIVE" != 1 ]; then [ "$def" = Y ]; return; fi
  read -r -p "$1 [$hint]: " a
  a=${a:-$def}
  case "$a" in y|Y|yes|YES|Yes) return 0 ;; *) return 1 ;; esac
}

# ----------------------------------------------------------------------------
# 校验函数
# ----------------------------------------------------------------------------
valid_port() {
  case "$1" in ''|*[!0-9]*) return 1 ;; esac
  [ "${#1}" -le 5 ] && [ "$((10#$1))" -ge 1 ] && [ "$((10#$1))" -le 65535 ]
}
valid_scheme() { [ "$1" = http ] || [ "$1" = https ]; }
valid_host()   { [[ "$1" =~ ^[][A-Za-z0-9._:-]+$ ]]; }
valid_hostheader() { [[ "$1" =~ ^[A-Za-z0-9._:-]*$ ]]; }
valid_fqdn() { [[ "$1" =~ ^([A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?\.)+[A-Za-z]{2,}$ ]]; }
valid_tname() { [[ "$1" =~ ^[A-Za-z0-9._-]+$ ]]; }
valid_note() { # 备注域名: 空 或 逗号分隔的合法域名
  local v=${1// /} x
  [ -z "$v" ] && return 0
  local IFS=,
  for x in $v; do valid_fqdn "$x" || return 1; done
  return 0
}
sha256_of() {
  if have sha256sum; then sha256sum "$1" | cut -d' ' -f1
  elif have shasum; then shasum -a 256 "$1" | cut -d' ' -f1
  elif have openssl; then openssl dgst -sha256 "$1" | awk '{print $NF}'; fi
}
verify_sha256() { # 可选: 设置 --sha256 或 CF_TUNNEL_SHA256 时校验下载文件
  [ -n "$FLAG_SHA256" ] || return 0
  local got exp
  got=$(sha256_of "$1"); [ -n "$got" ] || { err "缺少 sha256sum/shasum/openssl，无法校验"; return 1; }
  exp=$(printf '%s' "$FLAG_SHA256" | tr 'A-F' 'a-f')
  if [ "$got" != "$exp" ]; then err "SHA256 不匹配: 期望 $exp, 实际 $got"; return 1; fi
  ok "SHA256 校验通过"
}
extract_token() { printf '%s' "$1" | grep -oE 'eyJ[A-Za-z0-9_=+/.-]{20,}' | head -1; }

# ----------------------------------------------------------------------------
# 平台检测 (FR-01.1)
# ----------------------------------------------------------------------------
OS=""; ARCH=""; IS_WSL=0
detect_platform() {
  [ -n "$OS" ] && return 0
  local u m
  u=$(uname -s); m=$(uname -m)
  case "$u" in
    Linux*)  OS=linux; grep -qi microsoft /proc/version 2>/dev/null && IS_WSL=1 ;;
    Darwin*) OS=darwin ;;
    MINGW*|MSYS*|CYGWIN*) OS=windows ;;
    *) die "不支持的操作系统: $u (仅支持 Linux / macOS / Windows Git Bash·MSYS2·Cygwin)" ;;
  esac
  case "$m" in
    x86_64|amd64) ARCH=amd64 ;;
    aarch64|arm64) ARCH=arm64 ;;
    armv7l|armv7|armv6l|armhf) ARCH=arm ;;
    i386|i686|x86) ARCH=386 ;;
    *) die "不支持的 CPU 架构: $m" ;;
  esac
  case "$OS-$ARCH" in
    darwin-arm|darwin-386) die "macOS 不支持的架构: $m" ;;
    windows-arm) die "Windows 不支持的架构: $m" ;;
  esac
}

native_path() { if [ "$OS" = windows ] && have cygpath; then cygpath -m "$1"; else printf '%s' "$1"; fi; }

# ----------------------------------------------------------------------------
# cloudflared 查找与安装 (FR-01)
# ----------------------------------------------------------------------------
CFD=""
find_cloudflared() {
  local p
  CFD=""
  for p in cloudflared cloudflared.exe; do
    if have "$p"; then CFD=$(command -v "$p"); return 0; fi
  done
  for p in "$HOME/.local/bin/cloudflared" "$HOME/.local/bin/cloudflared.exe" \
           /usr/local/bin/cloudflared /opt/homebrew/bin/cloudflared \
           "/c/Program Files (x86)/cloudflared/cloudflared.exe" \
           "/c/Program Files/cloudflared/cloudflared.exe"; do
    if [ -x "$p" ]; then CFD=$p; return 0; fi
  done
  return 1
}

download() { curl -fL --retry 3 --connect-timeout 15 -o "$2" "$1"; }

add_to_path_hint() {
  case ":$PATH:" in *":$1:"*) return ;; esac
  export PATH="$1:$PATH"
  warn "$1 不在 PATH 中，本次运行已临时加入。请将下面一行加入 ~/.bashrc 或 ~/.zshrc:"
  warn "  export PATH=\"$1:\$PATH\""
}

# 将二进制放入 PATH 目录: root/sudo -> /usr/local/bin, 否则 ~/.local/bin
install_binary() { # src name
  local src=$1 name=$2 dest
  chmod +x "$src"
  if is_root; then
    mkdir -p /usr/local/bin && cp "$src" "/usr/local/bin/$name" && chmod 755 "/usr/local/bin/$name" && { ok "已安装到 /usr/local/bin/$name"; return 0; }
  elif have sudo && { sudo -n true 2>/dev/null || { [ "$INTERACTIVE" = 1 ] && confirm "需要 sudo 才能安装到 /usr/local/bin，是否使用 sudo？(否则安装到 ~/.local/bin)" Y && sudo -v; }; }; then
    if sudo mkdir -p /usr/local/bin && sudo cp "$src" "/usr/local/bin/$name" && sudo chmod 755 "/usr/local/bin/$name"; then
      ok "已安装到 /usr/local/bin/$name"; return 0
    fi
    warn "sudo 安装失败，回退到用户目录"
  fi
  dest="$HOME/.local/bin"
  mkdir -p "$dest" && cp "$src" "$dest/$name" && chmod 755 "$dest/$name" || return 1
  ok "已安装到 $dest/$name"
  add_to_path_hint "$dest"
}

install_linux() {
  have curl || die "缺少 curl，请先安装 (如 apt install curl / apk add curl / yum install curl)"
  local cands c url tmp good=0
  if [ "$ARCH" = arm ]; then cands="armhf arm"; else cands="$ARCH"; fi
  tmp=$(mktemp)
  for c in $cands; do
    url="$RELEASE_BASE/cloudflared-linux-$c"
    info "下载 $url"
    if download "$url" "$tmp"; then
      verify_sha256 "$tmp" || { rm -f "$tmp"; die "下载文件 SHA256 校验失败，已中止安装"; }
      chmod +x "$tmp"
      if "$tmp" --version >/dev/null 2>&1; then good=1; break; fi
      warn "cloudflared-linux-$c 无法在本机运行，尝试其他构建"
    fi
  done
  [ "$good" = 1 ] || { rm -f "$tmp"; die "下载/校验失败。请检查网络或代理(HTTPS_PROXY)，或手动安装: $DOWNLOAD_PAGE"; }
  install_binary "$tmp" cloudflared; local rc=$?
  rm -f "$tmp"; return $rc
}

install_darwin() {
  if have brew; then
    info "使用 Homebrew 安装 cloudflared"
    brew install cloudflared && return 0
    warn "brew 安装失败，改用官方二进制包"
  fi
  have curl || die "缺少 curl"
  local tmp dir url="$RELEASE_BASE/cloudflared-darwin-$ARCH.tgz"
  tmp=$(mktemp); dir=$(mktemp -d)
  info "下载 $url"
  download "$url" "$tmp" || { rm -rf "$tmp" "$dir"; die "下载失败，请检查网络/代理，或手动安装: $DOWNLOAD_PAGE"; }
  verify_sha256 "$tmp" || { rm -rf "$tmp" "$dir"; die "下载文件 SHA256 校验失败，已中止安装"; }
  tar -xzf "$tmp" -C "$dir" || { rm -rf "$tmp" "$dir"; die "解压失败"; }
  install_binary "$dir/cloudflared" cloudflared; local rc=$?
  rm -rf "$tmp" "$dir"; return $rc
}

install_windows() {
  if have winget || have winget.exe; then
    info "使用 winget 安装 cloudflared"
    winget install --id Cloudflare.cloudflared -e --accept-source-agreements --accept-package-agreements && return 0
    warn "winget 安装失败，改用下载 exe"
  fi
  have curl || die "缺少 curl"
  local a=$ARCH url tmp
  [ "$a" = arm64 ] && { warn "官方未提供 Windows arm64 构建，使用 amd64 版本(依赖系统模拟)"; a=amd64; }
  url="$RELEASE_BASE/cloudflared-windows-$a.exe"
  tmp=$(mktemp)
  info "下载 $url"
  download "$url" "$tmp" || { rm -f "$tmp"; die "下载失败，请检查网络/代理，或手动安装: $DOWNLOAD_PAGE"; }
  verify_sha256 "$tmp" || { rm -f "$tmp"; die "下载文件 SHA256 校验失败，已中止安装"; }
  mkdir -p "$HOME/.local/bin" && cp "$tmp" "$HOME/.local/bin/cloudflared.exe" && chmod 755 "$HOME/.local/bin/cloudflared.exe"
  rm -f "$tmp"
  ok "已安装到 $HOME/.local/bin/cloudflared.exe"
  add_to_path_hint "$HOME/.local/bin"
}

install_cloudflared() {
  detect_platform
  info "平台: $OS/$ARCH$([ "$IS_WSL" = 1 ] && echo ' (WSL)')"
  case "$OS" in
    linux) install_linux ;; darwin) install_darwin ;; windows) install_windows ;;
  esac
  hash -r 2>/dev/null
  if ! find_cloudflared || ! "$CFD" --version >/dev/null 2>&1; then
    die "安装后仍无法运行 cloudflared。请参考官方指引手动安装: $DOWNLOAD_PAGE"
  fi
  ok "cloudflared 就绪: $("$CFD" --version 2>&1 | head -1)"
}

ensure_cfd() {
  detect_platform
  if find_cloudflared; then
    info "cloudflared: $("$CFD" --version 2>&1 | head -1)  ($CFD)"
    return 0
  fi
  warn "未检测到 cloudflared"
  if confirm "是否自动安装 cloudflared？" Y; then install_cloudflared; else die "已取消。手动安装指引: $DOWNLOAD_PAGE"; fi
}

# ----------------------------------------------------------------------------
# 隧道实例: 每个实例一个目录 $CF_HOME/tunnels/<name>/
#   profile.conf   MODE / TUNNEL_NAME / TUNNEL_ID
#   services.conf  服务列表, 每行: 域名|协议|主机|端口|Host头|跳过TLS校验
#   token.env      Tunnel Token (仅 token 模式, 600)
#   config.yml     cloudflared 配置 (仅 cli 模式, 由 services.conf 生成)
#   run/ , cf-tunnel.log
# ----------------------------------------------------------------------------
INST="" INST_DIR="" RUN_DIR="" PID_FILE="" META_FILE="" LOG_FILE="" PROFILE_FILE="" TOKEN_FILE="" SERVICES_FILE="" CFG_FILE=""
SERVICE_NAME="" LAUNCHD_LABEL="" INST_NEW=1

use_instance() {
  INST=$1
  INST_DIR="$TUNNELS_DIR/$INST"
  RUN_DIR="$INST_DIR/run"
  PID_FILE="$RUN_DIR/tunnel.pid"; META_FILE="$RUN_DIR/tunnel.meta"
  LOG_FILE="$INST_DIR/cf-tunnel.log"
  PROFILE_FILE="$INST_DIR/profile.conf"; TOKEN_FILE="$INST_DIR/token.env"
  SERVICES_FILE="$INST_DIR/services.conf"; CFG_FILE="$INST_DIR/config.yml"
  SERVICE_NAME="cf-tunnel-$INST"; LAUNCHD_LABEL="com.user.cf-tunnel.$INST"
  unset TUNNEL_TOKEN
}
use_instance default

ensure_dirs() { mkdir -p "$RUN_DIR" "$CFD_DIR" && chmod 700 "$CF_HOME" "$TUNNELS_DIR" "$INST_DIR" "$RUN_DIR" 2>/dev/null; return 0; }
instance_exists() { [ -f "$TUNNELS_DIR/$1/profile.conf" ]; }
list_instances() {
  local d
  [ -d "$TUNNELS_DIR" ] || return 0
  for d in "$TUNNELS_DIR"/*/; do [ -f "${d}profile.conf" ] && basename "$d"; done
  return 0
}

MODE=quick TUNNEL_NAME="" TUNNEL_ID="" NOTE_HOSTNAME=""
load_profile() {
  MODE=quick; TUNNEL_NAME=""; TUNNEL_ID=""; NOTE_HOSTNAME=""
  # shellcheck disable=SC1090
  [ -f "$PROFILE_FILE" ] && . "$PROFILE_FILE"
  return 0
}
save_profile() {
  ensure_dirs
  local tmp="$PROFILE_FILE.tmp.$$" k
  : >"$tmp"
  for k in MODE TUNNEL_NAME TUNNEL_ID NOTE_HOSTNAME; do printf '%s=%q\n' "$k" "${!k}" >>"$tmp"; done
  chmod 600 "$tmp"; mv "$tmp" "$PROFILE_FILE"
}

# 创建/打开实例(不存在则创建目录), 设置 INST_NEW
open_instance() {
  valid_tname "$1" || die "隧道名称无效: $1 (仅限字母/数字/./_/-)"
  if instance_exists "$1"; then INST_NEW=0; else INST_NEW=1; fi
  use_instance "$1"; ensure_dirs; load_profile
}

TARGETS=()
resolve_targets() {
  TARGETS=()
  local n
  if [ -n "$FLAG_TUNNEL" ]; then
    instance_exists "$FLAG_TUNNEL" || die "隧道不存在: $FLAG_TUNNEL (使用 list 查看)"
    TARGETS=("$FLAG_TUNNEL"); return 0
  fi
  while read -r n; do [ -n "$n" ] && TARGETS+=("$n"); done <<<"$(list_instances)"
  return 0
}
# 对每个目标隧道在子线程(subshell)中执行函数, 单个失败不影响其他
each_target() {
  resolve_targets
  if [ ${#TARGETS[@]} -eq 0 ]; then info "尚未创建任何隧道。使用 quick / named 新建"; return 0; fi
  local n
  for n in "${TARGETS[@]}"; do ( use_instance "$n"; load_profile; "$@" ); done
  return 0
}
single_target() {
  resolve_targets
  case ${#TARGETS[@]} in
    0) die "尚未创建任何隧道" ;;
    1) use_instance "${TARGETS[0]}"; load_profile ;;
    *) if [ "$INTERACTIVE" = 1 ]; then choose_instance || exit 0
       else die "存在多个隧道，请用 -t 指定: ${TARGETS[*]}"; fi ;;
  esac
}

# ---- 服务列表 ----
TUNNEL_HOSTNAME="" SCHEME=http HOST=127.0.0.1 PORT=8080 HOST_HEADER="" NO_TLS_VERIFY=0
reset_target() { TUNNEL_HOSTNAME=""; SCHEME=http; HOST=127.0.0.1; PORT=8080; HOST_HEADER=""; NO_TLS_VERIFY=0; }
target_url() { printf '%s://%s:%s' "$SCHEME" "$HOST" "$PORT"; }
svc_line() { printf '%s|%s|%s|%s|%s|%s' "$TUNNEL_HOSTNAME" "$SCHEME" "$HOST" "$PORT" "$HOST_HEADER" "$NO_TLS_VERIFY"; }
svc_count() { local n=0; [ -f "$SERVICES_FILE" ] && n=$(grep -c . "$SERVICES_FILE"); echo "$n"; }
svc_load() {
  local l; l=$(sed -n "${1}p" "$SERVICES_FILE" 2>/dev/null)
  [ -n "$l" ] || return 1
  IFS='|' read -r TUNNEL_HOSTNAME SCHEME HOST PORT HOST_HEADER NO_TLS_VERIFY <<<"$l"
}
svc_find_host() { [ -f "$SERVICES_FILE" ] && awk -F'|' -v h="$1" '$1==h{print NR; exit}' "$SERVICES_FILE"; return 0; }
svc_put() { # idx line ; idx>count 表示追加
  local n=$1 line=$2 tmp="$SERVICES_FILE.tmp.$$"
  if [ "$n" -gt "$(svc_count)" ]; then printf '%s\n' "$line" >>"$SERVICES_FILE"
  else awk -v n="$n" -v l="$line" 'NR==n{print l;next}{print}' "$SERVICES_FILE" >"$tmp" && mv "$tmp" "$SERVICES_FILE"; fi
}
svc_del() { local tmp="$SERVICES_FILE.tmp.$$"; awk -v n="$1" 'NR!=n' "$SERVICES_FILE" >"$tmp" && mv "$tmp" "$SERVICES_FILE"; }
backup_cfg() { # 修改服务前备份 services.conf / config.yml, 各保留最近 10 份
  local d="$INST_DIR/backups" ts f n
  ts=$(date +%Y%m%d%H%M%S)
  mkdir -p "$d" && chmod 700 "$d" 2>/dev/null
  for f in services.conf config.yml; do
    [ -f "$INST_DIR/$f" ] && cp "$INST_DIR/$f" "$d/$f.$ts"
    ls -1t "$d" 2>/dev/null | grep "^$f\." | tail -n +11 | while read -r n; do rm -f "$d/$n"; done
  done
  return 0
}
svc_show() {
  local i=0 h s ho p hh nt
  if [ "$(svc_count)" = 0 ]; then echo "  (暂无服务)"; return 0; fi
  while IFS='|' read -r h s ho p hh nt; do
    [ -n "$s" ] || continue
    i=$((i + 1))
    printf '  %d) %-28s -> %s://%s:%s%s%s\n' "$i" "${h:-<临时 trycloudflare 域名>}" "$s" "$ho" "$p" "${hh:+  Host:$hh}" "$([ "$nt" = 1 ] && echo '  [跳过TLS校验]')"
  done <"$SERVICES_FILE"
}
resolve_service_sel() { # 编号或域名 -> 编号
  local sel=$1 n; n=$(svc_count)
  case "$sel" in
    ''|*[!0-9]*) svc_find_host "$sel" ;;
    *) [ "$sel" -ge 1 ] && [ "$sel" -le "$n" ] && echo "$sel" ;;
  esac
  return 0
}

load_token() {
  if [ -z "${TUNNEL_TOKEN:-}" ] && [ -f "$TOKEN_FILE" ]; then
    TUNNEL_TOKEN=$(sed -n 's/^TUNNEL_TOKEN=//p' "$TOKEN_FILE" | head -1)
  fi
  [ -n "${TUNNEL_TOKEN:-}" ]
}
save_token() {
  ensure_dirs
  ( umask 077; printf 'TUNNEL_TOKEN=%s\n' "$TUNNEL_TOKEN" >"$TOKEN_FILE" )
  chmod 600 "$TOKEN_FILE"
  ok "Token 已保存到 $TOKEN_FILE (权限 600)"
}

# 迁移 v1.1 单实例数据 -> tunnels/default
migrate_legacy() {
  [ -f "$CF_HOME/profile.conf" ] && [ ! -d "$TUNNELS_DIR/default" ] || return 0
  info "检测到 v1.1 旧数据，迁移为隧道 \"default\" ..."
  local m
  (
    MODE=quick; SCHEME=http; HOST=127.0.0.1; PORT=8080; HOST_HEADER=""; NO_TLS_VERIFY=0; TUNNEL_NAME=""; TUNNEL_HOSTNAME=""
    # shellcheck disable=SC1090,SC1091
    . "$CF_HOME/profile.conf"
    use_instance default; ensure_dirs
    TUNNEL_ID=""
    case "$MODE" in quick|cli) svc_put 1 "$(svc_line)" ;; esac
    save_profile
  )
  m=$TUNNELS_DIR/default
  [ -f "$CF_HOME/token.env" ] && mv "$CF_HOME/token.env" "$m/token.env"
  [ -f "$CF_HOME/cf-tunnel.log" ] && mv "$CF_HOME/cf-tunnel.log" "$m/cf-tunnel.log"
  [ -d "$CF_HOME/run" ] && { cp -R "$CF_HOME/run/." "$m/run/" 2>/dev/null; rm -rf "$CF_HOME/run"; }
  mv "$CF_HOME/profile.conf" "$CF_HOME/profile.conf.v1.1.bak"
  ok "迁移完成 (旧 systemd/launchd 服务如已启用，请执行: $0 autostart enable -t default 重新生成)"
}

# ----------------------------------------------------------------------------
# 参数解析 & 交互输入
# ----------------------------------------------------------------------------
FLAG_MODE="" FLAG_PORT="" FLAG_HOST="" FLAG_SCHEME="" FLAG_HOST_HEADER="" FLAG_TUNNEL="" FLAG_TUNNEL_HOSTNAME="" FLAG_SERVICE=""
FLAG_TOKEN="${CF_TUNNEL_TOKEN:-}" FLAG_NO_TLS_VERIFY=0
NO_SAVE_TOKEN=0 BACKGROUND="" YES=0 SCOPE="" FOLLOW=0 LINES_N=50
REST=()
FLAG_NOTE_HOSTNAME=""

reset_flags() {
  FLAG_MODE="" FLAG_PORT="" FLAG_HOST="" FLAG_SCHEME="" FLAG_HOST_HEADER="" FLAG_TUNNEL="" FLAG_TUNNEL_HOSTNAME="" FLAG_SERVICE=""
  FLAG_TOKEN="${CF_TUNNEL_TOKEN:-}" FLAG_NO_TLS_VERIFY=0 NO_SAVE_TOKEN=0 BACKGROUND="" REST=() FLAG_NOTE_HOSTNAME=""
}
clear_service_flags() { FLAG_PORT="" FLAG_HOST="" FLAG_SCHEME="" FLAG_HOST_HEADER="" FLAG_TUNNEL_HOSTNAME="" FLAG_SERVICE="" FLAG_NO_TLS_VERIFY=0; }

parse_opts() {
  while [ $# -gt 0 ]; do
    case "$1" in
      -d|--background) BACKGROUND=1 ;;
      --foreground) BACKGROUND=0 ;;
      -y|--yes) YES=1; INTERACTIVE=0 ;;
      --system) SCOPE=system ;;
      --user) SCOPE=user ;;
      -t|--tunnel|--tunnel-name) FLAG_TUNNEL=${2:?缺少隧道名称}; shift ;;
      --service) FLAG_SERVICE=${2:?缺少服务编号或域名}; shift ;;
      -p|--port) FLAG_PORT=${2:?缺少端口值}; shift ;;
      --host) FLAG_HOST=${2:?缺少主机地址}; shift ;;
      --scheme) FLAG_SCHEME=${2:?缺少协议}; shift ;;
      --host-header) FLAG_HOST_HEADER=${2:?缺少 Host 头}; shift ;;
      --no-tls-verify) FLAG_NO_TLS_VERIFY=1 ;;
      --mode) FLAG_MODE=${2:?缺少模式}; shift ;;
      --token) FLAG_TOKEN=${2:?缺少 token}; shift ;;
      --no-save-token) NO_SAVE_TOKEN=1 ;;
      --hostname) FLAG_TUNNEL_HOSTNAME=${2:?缺少域名}; shift ;;
      --note-host) FLAG_NOTE_HOSTNAME=${2:?缺少备注域名}; shift ;;
      --sha256) FLAG_SHA256=${2:?缺少 SHA256 值}; shift ;;
      -f|--follow) FOLLOW=1 ;;
      -n|--lines) LINES_N=${2:?缺少行数}; shift ;;
      -h|--help) usage; exit 0 ;;
      --) shift; REST+=("$@"); break ;;
      -*) die "未知参数: $1 (使用 --help 查看用法)" ;;
      *) REST+=("$1") ;;
    esac
    shift
  done
}

# prompt_field 变量名 提示 校验函数 ; 优先级: 命令行参数 > 交互输入 > 当前值
prompt_field() {
  local name=$1 label=$2 validator=$3 flagvar="FLAG_$1" cur val
  cur=${!name}
  if [ -n "${!flagvar:-}" ]; then
    val=${!flagvar}; [ "$val" = "-" ] && val=""
    "$validator" "$val" || die "参数 $name 的值无效: $val"
    printf -v "$name" '%s' "$val"; return 0
  fi
  if [ "$INTERACTIVE" = 1 ]; then
    while :; do
      read -r -p "$label [${cur}]: " val
      val=${val:-$cur}; [ "$val" = "-" ] && val=""
      if "$validator" "$val"; then printf -v "$name" '%s' "$val"; return 0; fi
      warn "输入无效，请重新输入"
    done
  fi
  "$validator" "$cur" || die "缺少有效的 $name (当前值: '${cur}')，请通过参数指定"
}

configure_target() { # FR-02 (以当前全局字段为默认值，便于编辑)
  prompt_field PORT "本地转发端口 (1-65535)" valid_port
  PORT=$((10#$PORT))
  prompt_field HOST "本地监听地址 (127.0.0.1 / localhost / 局域网IP)" valid_host
  prompt_field SCHEME "协议 (http/https)" valid_scheme
  prompt_field HOST_HEADER "自定义 Host 请求头 (Vite/Webpack 403 时使用, 留空不设置, - 清除)" valid_hostheader
  if [ "$SCHEME" = https ]; then
    if [ "$FLAG_NO_TLS_VERIFY" = 1 ]; then NO_TLS_VERIFY=1
    elif confirm "本地 https 服务使用自签名证书？(跳过证书校验)" "$([ "$NO_TLS_VERIFY" = 1 ] && echo Y || echo N)"; then NO_TLS_VERIFY=1
    else NO_TLS_VERIFY=0; fi
  else
    NO_TLS_VERIFY=0
  fi
  info "转发目标: $(target_url)${HOST_HEADER:+  (Host: $HOST_HEADER)}"
}

configure_token() { # 子模式 2A; $1=force 表示强制重新输入
  local t force=${1:-}
  if [ -n "$FLAG_TOKEN" ]; then
    t=$(extract_token "$FLAG_TOKEN"); [ -n "$t" ] || die "无法识别 Token (应以 eyJ 开头)"
    TUNNEL_TOKEN=$t
  else
    if [ -f "$TOKEN_FILE" ] && [ "$force" != force ]; then
      if [ "$INTERACTIVE" != 1 ] || confirm "检测到已保存的 Token，是否复用？(否=替换)" Y; then
        load_token && { info "复用已保存的 Token"; return 0; }
      fi
    fi
    [ "$INTERACTIVE" = 1 ] || die "非交互模式请通过 --token 或环境变量 CF_TUNNEL_TOKEN 提供 Token"
    while :; do
      read -rs -p "请粘贴 Tunnel Token (输入不回显): " t; echo
      t=$(extract_token "$t"); [ -n "$t" ] && break
      warn "未识别到有效 Token，请重试"
    done
    TUNNEL_TOKEN=$t
  fi
  if [ "$NO_SAVE_TOKEN" != 1 ] && confirm "是否将 Token 保存到本地 (权限 600)，以便后台/自启复用？" Y; then
    save_token
  else
    warn "Token 未持久化：仅当前会话有效，后台重启/开机自启将无法使用"
  fi
  warn "Token 模式下转发目标/域名以 Zero Trust 控制台 Public Hostname 路由规则为准"
}

# ----------------------------------------------------------------------------
# 固定隧道(CLI 模式): 隧道创建 / DNS / 多服务 ingress
# ----------------------------------------------------------------------------
ensure_cert() {
  ensure_dirs
  if [ ! -f "$CFD_DIR/cert.pem" ]; then
    info "未发现 $CFD_DIR/cert.pem，开始 Cloudflare 授权 (将输出授权链接)"
    "$CFD" tunnel login || die "授权失败"
    [ -f "$CFD_DIR/cert.pem" ] || die "授权后仍未生成 cert.pem"
  fi
}

tunnel_id_by_name() {
  "$CFD" tunnel list --name "$1" 2>/dev/null | awk -v n="$1" '$2==n && length($1)==36 {print $1; exit}'
}

ensure_remote_tunnel() { # 创建或复用同名隧道 -> TUNNEL_ID
  local out id
  id=$(tunnel_id_by_name "$TUNNEL_NAME")
  if [ -n "$id" ]; then
    ok "复用已有隧道 $TUNNEL_NAME ($id)"
  else
    info "创建隧道 $TUNNEL_NAME"
    out=$("$CFD" tunnel create "$TUNNEL_NAME" 2>&1) || { err "$out"; die "创建隧道失败"; }
    id=$(printf '%s' "$out" | grep -oE '[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}' | head -1)
    [ -n "$id" ] || die "无法解析 Tunnel ID: $out"
    ok "已创建隧道 $TUNNEL_NAME ($id)"
  fi
  [ -f "$CFD_DIR/$id.json" ] || die "缺少本地凭据 $CFD_DIR/$id.json。该隧道可能创建于其他机器：请拷贝凭据文件，或换一个隧道名称新建。"
  TUNNEL_ID=$id
}

route_dns() { # $1=域名
  local out rc
  info "绑定 DNS: $1 -> $TUNNEL_NAME"
  out=$("$CFD" tunnel route dns "$TUNNEL_NAME" "$1" 2>&1); rc=$?
  if [ $rc -eq 0 ]; then ok "DNS 路由已绑定: $1"
  elif printf '%s' "$out" | grep -qi 'already exist'; then warn "DNS 记录已存在: $1 (如需改指向请在 Cloudflare DNS 中检查该 CNAME)"
  else err "$out"; err "提示: 域名需属于 cert.pem 授权的 Cloudflare 站点(zone)"; return 1; fi
}

write_config_yml() {
  [ -n "$TUNNEL_ID" ] || TUNNEL_ID=$(tunnel_id_by_name "$TUNNEL_NAME")
  [ -n "$TUNNEL_ID" ] || { err "无法确定 Tunnel ID (隧道 $TUNNEL_NAME)"; return 1; }
  [ "$(svc_count)" -gt 0 ] || { err "隧道 $INST 尚无服务，请先添加域名/服务"; return 1; }
  save_profile
  local tmp="$CFG_FILE.tmp.$$" h s ho p hh nt
  {
    echo "tunnel: $TUNNEL_ID"
    echo "credentials-file: $(native_path "$CFD_DIR/$TUNNEL_ID.json")"
    echo "ingress:"
    while IFS='|' read -r h s ho p hh nt; do
      [ -n "$h" ] || continue
      echo "  - hostname: $h"
      echo "    service: $s://$ho:$p"
      if [ -n "$hh" ] || [ "$nt" = 1 ]; then
        echo "    originRequest:"
        [ -n "$hh" ] && echo "      httpHostHeader: $hh"
        [ "$nt" = 1 ] && echo "      noTLSVerify: true"
      fi
    done <"$SERVICES_FILE"
    echo "  - service: http_status:404"
  } >"$tmp"
  if [ -f "$CFG_FILE" ] && cmp -s "$tmp" "$CFG_FILE"; then rm -f "$tmp"; else mv "$tmp" "$CFG_FILE"; ok "已生成 $CFG_FILE"; fi
}

cli_add_service() { # 新增(或按域名更新)一个域名->本地服务
  local idx
  reset_target
  prompt_field TUNNEL_HOSTNAME "公网域名 (如 app.example.com)" valid_fqdn
  idx=$(svc_find_host "$TUNNEL_HOSTNAME")
  if [ -n "$idx" ]; then info "域名已存在 (第 $idx 项)，将更新其转发目标"; svc_load "$idx"; fi
  configure_target
  route_dns "$TUNNEL_HOSTNAME" || return 1
  backup_cfg
  svc_put "${idx:-$(($(svc_count) + 1))}" "$(svc_line)"
  write_config_yml || return 1
  ok "服务已保存: $TUNNEL_HOSTNAME -> $(target_url)"
}

token_note_edit() { # Token 隧道: 编辑备注公网域名(仅本地展示)
  prompt_field NOTE_HOSTNAME "备注公网域名 (仅本地展示，不影响控制台路由；多个用逗号分隔；- 清除)" valid_note
  NOTE_HOSTNAME=${NOTE_HOSTNAME// /}
  save_profile
  ok "[$INST] 备注域名已更新: ${NOTE_HOSTNAME:-<空>}"
}

choose_service() { # 选择服务编号 -> SEL_IDX
  local n c; n=$(svc_count); SEL_IDX=""
  [ "$n" -gt 0 ] || { warn "没有可操作的服务"; return 1; }
  if [ -n "$FLAG_SERVICE" ]; then
    SEL_IDX=$(resolve_service_sel "$FLAG_SERVICE"); [ -n "$SEL_IDX" ] || die "找不到服务: $FLAG_SERVICE"; return 0
  fi
  if [ "$n" = 1 ]; then SEL_IDX=1; return 0; fi
  [ "$INTERACTIVE" = 1 ] || die "存在多个服务，请用 --service <编号|域名> 指定"
  svc_show
  while :; do
    read -r -p "选择服务编号 (0 取消): " c || return 1
    [ "$c" = 0 ] && return 1
    SEL_IDX=$(resolve_service_sel "$c"); [ -n "$SEL_IDX" ] && return 0
    warn "无效编号"
  done
}

service_edit() { # $1=编号 ; 单一服务编辑
  local idx=$1 old dup
  svc_load "$idx" || die "服务不存在: $idx"
  old=$TUNNEL_HOSTNAME
  if [ "$MODE" = cli ]; then
    prompt_field TUNNEL_HOSTNAME "公网域名" valid_fqdn
    dup=$(svc_find_host "$TUNNEL_HOSTNAME")
    if [ -n "$dup" ] && [ "$dup" != "$idx" ]; then die "域名 $TUNNEL_HOSTNAME 已被第 $dup 项使用"; fi
  fi
  configure_target
  if [ "$MODE" = cli ] && [ "$TUNNEL_HOSTNAME" != "$old" ]; then
    route_dns "$TUNNEL_HOSTNAME" || return 1
    warn "旧域名 $old 的 DNS 记录仍保留，如不再使用请在 Cloudflare DNS 中删除"
  fi
  backup_cfg
  svc_put "$idx" "$(svc_line)"
  [ "$MODE" = cli ] && { write_config_yml || return 1; }
  ok "服务已更新: ${TUNNEL_HOSTNAME:-临时隧道} -> $(target_url)"
  maybe_restart
}

service_remove() { # $1=编号
  local idx=$1 h
  svc_load "$idx" || die "服务不存在: $idx"
  h=$TUNNEL_HOSTNAME
  if [ "$YES" != 1 ] && ! confirm "确认删除服务 $h -> $(target_url) ？" N; then info "已取消"; return 0; fi
  backup_cfg
  svc_del "$idx"
  if [ "$(svc_count)" -gt 0 ]; then write_config_yml
  else warn "隧道 $INST 已无服务，在重新添加前无法启动"; fi
  ok "已删除服务: $h"
  warn "Cloudflare 上 $h 的 DNS 记录未删除，如不再使用请到 DNS 控制台移除"
  maybe_restart
}

# ----------------------------------------------------------------------------
# 开机自启: systemd / launchd (FR-06)
# ----------------------------------------------------------------------------
systemd_unit_path() { if [ "$1" = system ]; then echo "/etc/systemd/system/$SERVICE_NAME.service"; else echo "$HOME/.config/systemd/user/$SERVICE_NAME.service"; fi; }
launchd_plist_path() { if [ "$1" = system ]; then echo "/Library/LaunchDaemons/$LAUNCHD_LABEL.plist"; else echo "$HOME/Library/LaunchAgents/$LAUNCHD_LABEL.plist"; fi; }
svc_file() { case "$OS" in linux) systemd_unit_path "$1" ;; darwin) launchd_plist_path "$1" ;; esac; }

installed_scope() {
  local s
  case "$OS" in linux|darwin) ;; *) return 0 ;; esac
  for s in user system; do [ -f "$(svc_file "$s")" ] && { echo "$s"; return 0; }; done
  return 0
}

sd_available() { have systemctl && [ -d /run/systemd/system ]; }
sd_ctl() { local s=$1; shift; if [ "$s" = user ]; then systemctl --user "$@"; else as_root systemctl "$@"; fi; }
lc_ctl() { local s=$1; shift; if [ "$s" = system ]; then as_root launchctl "$@"; else launchctl "$@"; fi; }
lc_domain() { if [ "$1" = system ]; then echo system; else echo "gui/$(id -u)"; fi; }

svc_is_active() {
  case "$OS" in
    linux) if [ "$1" = user ]; then systemctl --user is-active --quiet "$SERVICE_NAME" 2>/dev/null; else systemctl is-active --quiet "$SERVICE_NAME" 2>/dev/null; fi ;;
    darwin) launchctl print "$(lc_domain "$1")/$LAUNCHD_LABEL" 2>/dev/null | grep -q 'state = running' ;;
    *) return 1 ;;
  esac
}
svc_enabled() {
  case "$OS" in
    linux) if [ "$1" = user ]; then systemctl --user is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; else systemctl is-enabled --quiet "$SERVICE_NAME" 2>/dev/null; fi ;;
    darwin) [ -f "$(launchd_plist_path "$1")" ] ;;
    *) return 1 ;;
  esac
}
service_active() { local s; s=$(installed_scope); [ -n "$s" ] && svc_is_active "$s"; }

svc_start() {
  case "$OS" in
    linux) sd_ctl "$1" start "$SERVICE_NAME" ;;
    darwin) lc_ctl "$1" bootstrap "$(lc_domain "$1")" "$(launchd_plist_path "$1")" 2>/dev/null || lc_ctl "$1" load -w "$(launchd_plist_path "$1")" ;;
  esac
}
svc_stop() {
  case "$OS" in
    linux) sd_ctl "$1" stop "$SERVICE_NAME" ;;
    darwin) lc_ctl "$1" bootout "$(lc_domain "$1")/$LAUNCHD_LABEL" 2>/dev/null || lc_ctl "$1" unload "$(launchd_plist_path "$1")" ;;
  esac
}

xml_escape() { printf '%s' "$1" | sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }
svc_path_env() { echo "$(dirname "${CFD:-/usr/local/bin/cloudflared}"):$HOME/.local/bin:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"; }

install_self_copy() {
  ensure_dirs
  if [ "$SELF" != "$CF_HOME/cf-tunnel.sh" ]; then cp "$SELF" "$CF_HOME/cf-tunnel.sh"; fi
  chmod 755 "$CF_HOME/cf-tunnel.sh"
}

gen_systemd_unit() {
  local scope=$1 wanted=default.target
  [ "$scope" = system ] && wanted=multi-user.target
  {
    echo "[Unit]"
    echo "Description=Cloudflare Tunnel $INST via cf-tunnel.sh (mode=$MODE)"
    echo "Wants=network-online.target"
    echo "After=network-online.target"
    echo
    echo "[Service]"
    echo "Type=simple"
    [ "$scope" = system ] && echo "User=$(id -un)"
    echo "Environment=\"HOME=$HOME\""
    echo "Environment=\"CF_TUNNEL_HOME=$CF_HOME\""
    echo "Environment=\"PATH=$(svc_path_env)\""
    echo "ExecStart=$BASH \"$CF_HOME/cf-tunnel.sh\" _run $INST"
    echo "Restart=always"
    echo "RestartSec=5"
    echo
    echo "[Install]"
    echo "WantedBy=$wanted"
  }
}

gen_launchd_plist() {
  local scope=$1
  cat <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LAUNCHD_LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>/bin/bash</string>
    <string>$(xml_escape "$CF_HOME/cf-tunnel.sh")</string>
    <string>_run</string>
    <string>$(xml_escape "$INST")</string>
  </array>
  <key>EnvironmentVariables</key>
  <dict>
    <key>HOME</key><string>$(xml_escape "$HOME")</string>
    <key>CF_TUNNEL_HOME</key><string>$(xml_escape "$CF_HOME")</string>
    <key>PATH</key><string>$(xml_escape "$(svc_path_env)")</string>
  </dict>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ThrottleInterval</key><integer>10</integer>
  <key>StandardOutPath</key><string>$(xml_escape "$LOG_FILE")</string>
  <key>StandardErrorPath</key><string>$(xml_escape "$LOG_FILE")</string>
$( [ "$scope" = system ] && echo "  <key>UserName</key><string>$(id -un)</string>" )
</dict>
</plist>
EOF
}

# ----------------------------------------------------------------------------
# 命令构造与前台运行
# ----------------------------------------------------------------------------
CMD=()
build_cmd() {
  CMD=("$CFD" tunnel --no-autoupdate)
  case "$MODE" in
    quick)
      svc_load 1 || { err "临时隧道 $INST 缺少转发目标"; return 1; }
      # 存在 ~/.cloudflared/config.yml 时 Quick Tunnel 会拒绝启动: 传入独立配置规避
      CMD+=(--config "$(native_path "$EMPTY_CFG")" --url "$(target_url)")
      [ -n "$HOST_HEADER" ] && CMD+=(--http-host-header "$HOST_HEADER")
      [ "$NO_TLS_VERIFY" = 1 ] && CMD+=(--no-tls-verify) ;;
    token) CMD+=(run) ;;
    cli)   CMD+=(--config "$(native_path "$CFG_FILE")" run "$TUNNEL_NAME") ;;
    *) return 1 ;;
  esac
  return 0
}
prepare_env() {
  case "$MODE" in
    token) load_token || { err "未找到 Tunnel Token ($TOKEN_FILE)"; return 1; }; export TUNNEL_TOKEN ;;
    cli)   [ -n "$TUNNEL_NAME" ] || { err "配置中缺少隧道名称"; return 1; }
           write_config_yml || return 1
           unset TUNNEL_TOKEN ;;
    quick) unset TUNNEL_TOKEN; ensure_dirs
           # 配置文件不能为空(否则 cloudflared 报 was empty)，写入一个无害的键即可
           grep -q 'no-autoupdate' "$EMPTY_CFG" 2>/dev/null || printf 'no-autoupdate: true\n' >"$EMPTY_CFG" ;;
    *) err "未知模式: $MODE"; return 1 ;;
  esac
}

run_foreground() {
  find_cloudflared || die "未找到 cloudflared"
  guard_not_running || return 1
  prepare_env || return 1
  build_cmd || return 1
  warn_unlistened
  info "隧道 $INST (模式 $MODE)   按 Ctrl+C 停止"
  "${CMD[@]}"; local rc=$?
  info "隧道进程已退出 (code=$rc)"
  return $rc
}

# 内部命令: 供后台启动 / systemd / launchd 调用, 前台 exec cloudflared 并写入日志
cmd_run_internal() {
  local name=${1:-}
  [ -n "$name" ] || { echo "用法: _run <隧道名称>" >&2; exit 1; }
  use_instance "$name"; ensure_dirs; rotate_log
  exec >>"$LOG_FILE" 2>&1
  printf '[%s] cf-tunnel: starting instance=%s\n' "$(now)" "$INST"
  load_profile; detect_platform
  find_cloudflared || { err "未找到 cloudflared"; exit 1; }
  prepare_env || exit 1
  build_cmd || exit 1
  write_meta
  printf '[%s] cf-tunnel: mode=%s\n' "$(now)" "$MODE"
  exec "${CMD[@]}"
}

# ----------------------------------------------------------------------------
# 后台进程管理 (FR-05)
# ----------------------------------------------------------------------------
rotate_log() {
  [ -f "$LOG_FILE" ] || return 0
  local sz; sz=$(wc -c <"$LOG_FILE" 2>/dev/null | tr -d ' ')
  if [ "${sz:-0}" -gt "$MAX_LOG_BYTES" ]; then mv -f "$LOG_FILE" "$LOG_FILE.1"; fi
}
read_pid()   { [ -f "$PID_FILE" ] && tr -dc '0-9' <"$PID_FILE"; }
pid_alive()  { [ -n "$1" ] && kill -0 "$1" 2>/dev/null; }
pid_is_ours() {
  local n; n=$(ps -p "$1" -o comm= 2>/dev/null) || return 0
  [ -z "$n" ] && return 0
  case "$n" in *cloudflared*|*bash*|*cf-tunnel*|*sh) return 0 ;; *) return 1 ;; esac
}
is_running() { local p; p=$(read_pid); [ -n "$p" ] && pid_alive "$p" && pid_is_ours "$p"; }
meta_get()   { sed -n "s/^$1=//p" "$META_FILE" 2>/dev/null | head -1; }
fingerprint() { # 不含仅用于展示的 NOTE_HOSTNAME, 与 v1.2 指纹保持兼容
  { grep -v '^NOTE_HOSTNAME=' "$PROFILE_FILE" 2>/dev/null; cat "$SERVICES_FILE" "$TOKEN_FILE" 2>/dev/null; } | cksum | cut -d' ' -f1
}
pending_restart() { # 运行中且配置指纹与运行期指纹不一致
  { is_running || service_active; } || return 1
  local fp; fp=$(meta_get FP); [ -n "$fp" ] || return 1
  [ "$fp" != "$(fingerprint)" ]
}
write_meta() {
  local target hosts
  case "$MODE" in
    quick) svc_load 1; target=$(target_url) ;;
    cli)   target="$(svc_count) 个域名服务" ;;
    *)     target="Zero Trust 控制台路由" ;;
  esac
  hosts=""; [ "$MODE" = cli ] && hosts=$(awk -F'|' '{printf "%s ",$1}' "$SERVICES_FILE")
  mkdir -p "$RUN_DIR"
  { echo "MODE=$MODE"; echo "TARGET=$target"; echo "HOSTS=$hosts"; echo "STARTED=$(now)"; echo "FP=$(fingerprint)"; } >"$META_FILE"
}
port_listening() { # host port
  local h=${1#[}; h=${h%]}
  [ "$h" = "0.0.0.0" ] && h=127.0.0.1
  if ( exec 3<>"/dev/tcp/$h/$2" ) 2>/dev/null; then return 0; fi
  have nc && nc -z -w2 "$h" "$2" >/dev/null 2>&1
}
warn_unlistened() { # 本地端口无监听时仅提示, 不阻断启动
  case "$MODE" in quick|cli) ;; *) return 0 ;; esac
  [ -f "$SERVICES_FILE" ] || return 0
  local h s ho p hh nt
  while IFS='|' read -r h s ho p hh nt; do
    [ -n "$s" ] || continue
    port_listening "$ho" "$p" || warn "[$INST] 本地 $ho:$p 暂无服务监听${h:+ ($h)}；隧道仍会启动，请确认本地服务已运行"
  done <"$SERVICES_FILE"
  return 0
}

guard_not_running() {
  if is_running; then
    warn "[$INST] 已在后台运行 (PID $(read_pid))，避免重复拉起。可先执行: $0 stop -t $INST"; return 1
  fi
  if service_active; then
    warn "[$INST] 已由系统自启服务托管运行，避免重复拉起。可先执行: $0 stop -t $INST"; return 1
  fi
  return 0
}

# 配置变更后: 若隧道正在运行则询问是否重启生效
maybe_restart() {
  if is_running; then
    if [ "$(meta_get FP)" = "$(fingerprint)" ]; then info "[$INST] 运行中，配置无变化"; return 0; fi
    confirm "[$INST] 正在运行，配置已变更，是否重启使其生效？" Y || { warn "变更将在下次重启后生效"; return 0; }
    stop_current; start_background
  elif service_active; then
    confirm "[$INST] 自启服务正在运行，是否重启使其生效？" Y || { warn "变更将在下次重启后生效"; return 0; }
    local s; s=$(installed_scope); svc_stop "$s"; svc_start "$s" && ok "服务已重启"
  fi
  return 0
}

quick_url() { # 仅取最近一次启动之后的域名, 避免显示过期域名
  [ -f "$LOG_FILE" ] || return 0
  local n; n=$(grep -n 'cf-tunnel: starting' "$LOG_FILE" 2>/dev/null | tail -1 | cut -d: -f1)
  tail -n +"${n:-1}" "$LOG_FILE" 2>/dev/null | grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' | grep -v '//api\.' | tail -1
  return 0
}

wait_quick_url() { # $1=日志起始偏移
  local off=$1 i url p fresh
  p=$(read_pid)
  info "[$INST] 等待临时域名分配 ..."
  for i in $(seq 1 30); do
    fresh=$(tail -c +"$((off + 1))" "$LOG_FILE" 2>/dev/null)
    url=$(printf '%s' "$fresh" | grep -oE 'https://[a-zA-Z0-9-]+\.trycloudflare\.com' | grep -v '//api\.' | head -1)
    if [ -n "$url" ]; then ok "[$INST] 临时访问地址: $url"; return 0; fi
    if grep -q 'status 429' <<<"$fresh"; then
      err "Cloudflare 对临时隧道的创建请求限流 (HTTP 429)：短时间内启动次数过多。"
      err "请等待 5~15 分钟后重试；若需频繁使用，建议改用固定隧道: $0 named"
      rm -f "$PID_FILE" "$META_FILE"; return 1
    fi
    if ! pid_alive "$p"; then
      err "隧道进程已退出，最近日志:"; printf '%s\n' "$fresh" | tail -n 8 >&2
      rm -f "$PID_FILE" "$META_FILE"; return 1
    fi
    sleep 1
  done
  warn "暂未获取到临时域名，请稍后执行: $0 logs -t $INST"
}

start_background() {
  ensure_dirs
  find_cloudflared || die "未找到 cloudflared"
  guard_not_running || return 0
  rm -f "$PID_FILE" "$META_FILE"
  prepare_env || return 1
  build_cmd || return 1
  rotate_log
  warn_unlistened
  local off=0 pid hosts
  [ -f "$LOG_FILE" ] && off=$(wc -c <"$LOG_FILE" | tr -d ' ')
  nohup "$BASH" "$SELF" _run "$INST" >/dev/null 2>&1 &
  pid=$!
  disown "$pid" 2>/dev/null
  printf '%s\n' "$pid" >"$PID_FILE"
  write_meta; hosts=$(meta_get HOSTS)
  sleep 2
  if ! pid_alive "$pid"; then
    err "[$INST] 隧道进程启动后立即退出，最近日志:"
    tail -n 15 "$LOG_FILE" >&2 2>/dev/null
    rm -f "$PID_FILE" "$META_FILE"; return 1
  fi
  ok "[$INST] 已在后台启动 (PID $pid, 模式 $MODE)"
  info "日志: $LOG_FILE"
  [ "$MODE" = quick ] && { wait_quick_url "$off"; return $?; }
  if [ "$MODE" = cli ]; then local h; for h in $hosts; do info "访问地址: https://$h"; done; fi
  return 0
}

stop_current() {
  local p i stopped=0
  p=$(read_pid)
  if [ -n "$p" ] && pid_alive "$p"; then
    info "[$INST] 停止后台隧道 (PID $p) ..."
    kill -TERM "$p" 2>/dev/null
    for i in 1 2 3 4 5 6 7 8 9 10; do pid_alive "$p" || break; sleep 1; done
    if pid_alive "$p"; then warn "10 秒内未退出，强制终止"; kill -KILL "$p" 2>/dev/null; sleep 1; fi
    ok "[$INST] 已停止"; stopped=1
  elif [ -n "$p" ]; then
    warn "[$INST] PID $p 已不存在，清理过期状态"
  fi
  rm -f "$PID_FILE" "$META_FILE"
  if service_active; then
    info "[$INST] 停止自启服务 ..."; svc_stop "$(installed_scope)" && ok "[$INST] 服务已停止"; stopped=1
  fi
  [ "$stopped" = 0 ] && info "[$INST] 当前没有运行中的隧道"
  return 0
}

inst_state() { if is_running; then echo 运行中; elif service_active; then echo 服务运行中; else echo 已停止; fi; }
inst_label() { # 本地实例名; 与远端隧道名不同时同时标注
  if [ "$MODE" = cli ] && [ -n "$TUNNEL_NAME" ] && [ "$TUNNEL_NAME" != "$INST" ]; then printf '%s (远端: %s)' "$INST" "$TUNNEL_NAME"; else printf '%s' "$INST"; fi
}
inst_lines() { # 域名/端口映射明细, 每条一行, 缩进对齐
  local pad="      " h s ho p hh nt u
  case "$MODE" in
    quick)
      svc_load 1 2>/dev/null; u=""
      [ "$(inst_state)" != 已停止 ] && u=$(quick_url)
      printf '%s%s%s' "$pad" "$(target_url)" "${HOST_HEADER:+  Host:$HOST_HEADER}"
      if [ -n "$u" ]; then printf '  =>  %s' "$u"; elif [ "$(inst_state)" != 已停止 ]; then printf '  =>  (等待分配临时域名)'; fi
      echo ;;
    cli)
      if [ "$(svc_count)" = 0 ]; then echo "${pad}(暂无服务)"; return 0; fi
      while IFS='|' read -r h s ho p hh nt; do
        [ -n "$s" ] || continue
        printf '%s%-30s -> %s://%s:%s%s%s\n' "$pad" "$h" "$s" "$ho" "$p" "${hh:+  Host:$hh}" "$([ "$nt" = 1 ] && echo '  [跳过TLS校验]')"
      done <"$SERVICES_FILE" ;;
    token)
      if [ -n "$NOTE_HOSTNAME" ]; then
        for u in ${NOTE_HOSTNAME//,/ }; do printf '%s%-30s [控制台托管]\n' "$pad" "$u"; done
      else
        echo "${pad}[Zero Trust 控制台路由 - 可编辑添加域名备注]"
      fi ;;
  esac
}
list_header() { printf '%-3s %-28s %-6s %s\n' "#" "名称" "模式" "状态"; }
list_row() {
  local tag=""; pending_restart && tag="  [待重启生效]"
  printf '%-3s %-28s %-6s %s%s\n' "${1:--}" "$(inst_label)" "$MODE" "$(inst_state)" "$tag"
  inst_lines
}

cmd_list() {
  parse_opts "$@"; resolve_targets
  if [ ${#TARGETS[@]} -eq 0 ]; then info "尚未创建任何隧道。使用 quick / named 新建"; return 0; fi
  list_header
  local n i=0
  for n in "${TARGETS[@]}"; do i=$((i + 1)); ( use_instance "$n"; load_profile; list_row "$i" ); done
}

show_status() {
  local p; p=$(read_pid)
  echo "------------------------------------------------------------"
  printf '隧道名称 : %s   (模式: %s)\n' "$INST" "$MODE"
  if [ -n "$p" ] && pid_alive "$p"; then
    printf '后台进程 : %s运行中%s  PID=%s  启动于 %s\n' "$C_G" "$C_0" "$p" "$(meta_get STARTED)"
  else
    [ -n "$p" ] && { warn "发现过期 PID 文件 ($p)，已清理"; rm -f "$PID_FILE" "$META_FILE"; }
    printf '后台进程 : %s已停止%s\n' "$C_Y" "$C_0"
  fi
  case "$MODE" in
    cli)   echo "转发服务 :"; svc_show ;;
    quick) svc_load 1 2>/dev/null; printf '转发目标 : %s\n' "$(target_url)"
           if [ "$(inst_state)" != 已停止 ]; then local u; u=$(quick_url); [ -n "$u" ] && printf '临时域名 : %s\n' "$u"; fi ;;
    token) echo "转发服务 : 由 Zero Trust 控制台 Public Hostname 管理"; inst_lines ;;
  esac
  pending_restart && printf '配置状态 : %s[待重启生效]%s 配置已变更，执行 restart -t %s 使其生效\n' "$C_Y" "$C_0" "$INST"
  local s; s=$(installed_scope)
  if [ -n "$s" ]; then
    printf '自启服务 : 已安装(%s级)  开机自启=%s  当前%s\n' "$s" "$(svc_enabled "$s" && echo 已启用 || echo 未启用)" "$(svc_is_active "$s" && echo 运行中 || echo 未运行)"
  else
    printf '自启服务 : 未安装\n'
  fi
  printf '日志文件 : %s\n' "$LOG_FILE"
  echo "------------------------------------------------------------"
}

cmd_logs() {
  [ -f "$LOG_FILE" ] || { info "[$INST] 日志文件尚未生成 ($LOG_FILE)，请先启动隧道"; return 0; }
  if [ "$FOLLOW" = 1 ]; then tail -n "$LINES_N" -f "$LOG_FILE"; else tail -n "$LINES_N" "$LOG_FILE"; fi
}

delete_current() {
  if [ "$YES" != 1 ] && ! confirm "确认删除隧道 $INST？(将停止进程、移除自启与本地配置)" N; then info "已取消"; return 1; fi
  stop_current
  autostart_disable
  if [ "$MODE" = cli ] && find_cloudflared; then
    if [ "$YES" != 1 ] && confirm "同时删除 Cloudflare 上的隧道 $TUNNEL_NAME ？(DNS 记录需另行在控制台删除)" N; then
      "$CFD" tunnel delete -f "$TUNNEL_NAME" && ok "已删除远端隧道 $TUNNEL_NAME"
    fi
  fi
  rm -rf "$INST_DIR"
  ok "隧道 $INST 已删除"
}

autostart_enable() { # 针对当前隧道实例
  local scope=${SCOPE:-user} f tmp
  detect_platform
  case "$OS" in
    linux|darwin) ;;
    *) die "Windows 环境不支持 systemd/launchd 自启。可用后台模式 ($0 start)，或通过「任务计划程序」在登录时运行: bash \"$SELF\" start" ;;
  esac
  find_cloudflared || die "未找到 cloudflared，请先执行 $0 install"
  case "$MODE" in
    token) [ -f "$TOKEN_FILE" ] || die "[$INST] 自启需要已持久化的 Token，请重新运行 $0 named --mode token -t $INST 并选择保存" ;;
    cli)   [ "$(svc_count)" -gt 0 ] || die "[$INST] 尚无服务，请先添加域名/服务" ;;
    quick)
      warn "[$INST] 临时域名隧道：每次重启域名都会变化，不适合长期自启。建议使用固定隧道。"
      if [ "$YES" != 1 ] && ! confirm "仍然要为临时隧道配置自启？" N; then info "已取消"; return 0; fi ;;
  esac
  if [ "$scope" = system ] && ! is_root && ! have sudo; then die "系统级自启需要 root 或 sudo"; fi

  if is_running; then info "[$INST] 检测到手动后台实例，先停止以避免与服务冲突"; stop_current; fi
  install_self_copy; save_profile
  f=$(svc_file "$scope"); tmp=$(mktemp)

  if [ "$OS" = linux ]; then
    if ! sd_available; then
      rm -f "$tmp"
      warn "当前环境未启用 systemd (容器或未开启 systemd 的 WSL)。"
      [ "$IS_WSL" = 1 ] && warn "WSL 可在 /etc/wsl.conf 中加入 [boot] systemd=true 后执行 wsl --shutdown 重启。"
      warn "降级方案: 使用 $0 start 后台运行；或用 cron: @reboot bash \"$CF_HOME/cf-tunnel.sh\" start"
      return 1
    fi
    if [ "$scope" = user ] && ! systemctl --user show-environment >/dev/null 2>&1; then
      rm -f "$tmp"; die "用户级 systemd 不可用 (缺少用户会话总线)。请改用 --system，或在完整登录会话中重试"
    fi
    gen_systemd_unit "$scope" >"$tmp"
    priv "$scope" mkdir -p "$(dirname "$f")" && priv "$scope" cp "$tmp" "$f" && priv "$scope" chmod 644 "$f" || { rm -f "$tmp"; die "写入 $f 失败"; }
    rm -f "$tmp"
    sd_ctl "$scope" daemon-reload && sd_ctl "$scope" enable --now "$SERVICE_NAME" || die "启用服务失败，查看: journalctl $( [ "$scope" = user ] && echo --user ) -u $SERVICE_NAME"
    ok "[$INST] systemd ${scope}级服务已启用并启动: $f"
    if [ "$scope" = user ] && have loginctl && ! loginctl show-user "$(id -un)" -p Linger 2>/dev/null | grep -q yes; then
      warn "用户级服务默认仅在登录后运行。如需开机即运行(无需登录): sudo loginctl enable-linger $(id -un)"
    fi
  else
    gen_launchd_plist "$scope" >"$tmp"
    priv "$scope" mkdir -p "$(dirname "$f")" && priv "$scope" cp "$tmp" "$f" && priv "$scope" chmod 644 "$f" || { rm -f "$tmp"; die "写入 $f 失败"; }
    [ "$scope" = system ] && as_root chown root:wheel "$f"
    rm -f "$tmp"
    svc_stop "$scope" >/dev/null 2>&1
    svc_start "$scope" || die "launchctl 加载失败"
    ok "[$INST] launchd ${scope}级服务已加载: $f"
    [ "$scope" = user ] && info "LaunchAgent 在用户登录后拉起；如需开机即运行请使用 --system"
  fi
  info "查看状态: $0 status -t $INST    查看日志: $0 logs -f -t $INST"
}

autostart_disable() {
  detect_platform
  local s removed=0 f
  for s in user system; do
    case "$OS" in linux|darwin) ;; *) break ;; esac
    f=$(svc_file "$s")
    [ -f "$f" ] || continue
    info "[$INST] 移除 ${s}级自启服务: $f"
    if [ "$OS" = linux ]; then
      sd_available && { sd_ctl "$s" disable --now "$SERVICE_NAME" 2>/dev/null; }
      priv "$s" rm -f "$f"
      sd_available && sd_ctl "$s" daemon-reload 2>/dev/null
    else
      svc_stop "$s" >/dev/null 2>&1
      priv "$s" rm -f "$f"
    fi
    removed=1
  done
  if [ "$removed" = 1 ]; then ok "[$INST] 自启已禁用，服务定义已清理"; else info "[$INST] 未发现已安装的自启服务"; fi
  return 0
}

autostart_status() {
  detect_platform
  local s; s=$(installed_scope)
  if [ -z "$s" ]; then info "[$INST] 开机自启: 未配置"; return 0; fi
  echo "[$INST] 服务文件 : $(svc_file "$s")  (${s}级)"
  echo "[$INST] 开机自启 : $(svc_enabled "$s" && echo 已启用 || echo 未启用)"
  echo "[$INST] 当前状态 : $(svc_is_active "$s" && echo 运行中 || echo 未运行)"
}
autostart_start() { local s; s=$(installed_scope); [ -n "$s" ] || { warn "[$INST] 未配置自启"; return 1; }; svc_start "$s" && ok "[$INST] 服务已启动"; }
autostart_stop()  { local s; s=$(installed_scope); [ -n "$s" ] || { warn "[$INST] 未配置自启"; return 1; }; svc_stop "$s" && ok "[$INST] 服务已停止"; }

cmd_autostart() {
  local sub=${1:-status}; [ $# -gt 0 ] && shift
  parse_opts "$@"
  detect_platform
  case "$sub" in
    enable)  each_target autostart_enable ;;
    disable) each_target autostart_disable ;;
    status)  each_target autostart_status ;;
    start)   each_target autostart_start ;;
    stop)    each_target autostart_stop ;;
    *) die "用法: $0 autostart {enable|disable|status|start|stop} [-t 隧道] [--user|--system]" ;;
  esac
}

# ----------------------------------------------------------------------------
# 高层命令
# ----------------------------------------------------------------------------
resolve_background() {
  if [ -z "$BACKGROUND" ]; then
    if confirm "是否转入后台运行？(否=前台运行, Ctrl+C 停止)" N; then BACKGROUND=1; else BACKGROUND=0; fi
  fi
}
launch() {
  if [ "$BACKGROUND" = 1 ]; then
    if is_running || service_active; then maybe_restart; return 0; fi
    start_background
  else
    run_foreground
  fi
}

ask_instance_name() { # $1=默认名称 -> stdout
  local d=$1 v ex
  if [ -n "$FLAG_TUNNEL" ]; then printf '%s' "$FLAG_TUNNEL"; return 0; fi
  if [ "$INTERACTIVE" = 1 ]; then
    ex=$(list_instances | tr '\n' ' ')
    [ -n "$ex" ] && info "已有隧道: $ex (输入已有名称即为修改该隧道)" >&2
    while :; do
      read -r -p "隧道名称 [$d]: " v; v=${v:-$d}
      if valid_tname "$v"; then printf '%s' "$v"; return 0; fi
      warn "名称只能包含字母、数字、. _ -" >&2
    done
  fi
  printf '%s' "$d"
}

cmd_quick() { # 新建/修改一个临时隧道实例 (一个实例只转发一个本地服务)
  parse_opts "$@"
  ensure_cfd
  reset_target
  if [ -n "$FLAG_TUNNEL" ]; then
    open_instance "$FLAG_TUNNEL"
    [ "$INST_NEW" = 0 ] && [ "$MODE" != quick ] && die "隧道 $INST 已存在且为 $MODE 模式"
    svc_load 1 2>/dev/null
  fi
  configure_target
  if [ -z "$FLAG_TUNNEL" ]; then
    open_instance "quick-$PORT"
    [ "$INST_NEW" = 0 ] && [ "$MODE" != quick ] && die "隧道 $INST 已存在且为 $MODE 模式"
    info "隧道名称: $INST"
  fi
  MODE=quick; TUNNEL_HOSTNAME=""
  svc_put 1 "$(svc_line)"; save_profile
  resolve_background
  launch
}

cmd_named() { # 新建/修改固定隧道
  parse_opts "$@"
  local m=$FLAG_MODE
  case "$m" in 2A|2a) m=token ;; 2B|2b) m=cli ;; esac
  if [ -z "$m" ]; then
    if [ "$INTERACTIVE" = 1 ]; then
      echo "固定隧道子模式:"
      echo "  1) Token 托管模式 (2A) - 粘贴 Zero Trust 控制台生成的 Token"
      echo "  2) 本地 CLI 模式  (2B) - 脚本自动创建隧道/绑定域名，支持多域名多服务"
      local c; read -r -p "请选择 [2]: " c
      case "${c:-2}" in 1) m=token ;; *) m=cli ;; esac
    else
      m=cli
    fi
  fi
  case "$m" in token|cli) ;; *) die "--mode 仅支持 token 或 cli" ;; esac
  ensure_cfd

  if [ "$m" = token ]; then
    open_instance "$(ask_instance_name token)"
    [ "$INST_NEW" = 0 ] && [ "$MODE" != token ] && die "隧道 $INST 已存在且为 $MODE 模式"
    MODE=token
    configure_token
    [ -n "$FLAG_TUNNEL_HOSTNAME" ] && FLAG_NOTE_HOSTNAME=$FLAG_TUNNEL_HOSTNAME
    token_note_edit
  else
    ensure_cert
    open_instance "$(ask_instance_name "cf-tunnel-$(hostname 2>/dev/null | cut -d. -f1)")"
    [ "$INST_NEW" = 0 ] && [ "$MODE" != cli ] && die "隧道 $INST 已存在且为 $MODE 模式"
    MODE=cli; TUNNEL_NAME=$INST
    ensure_remote_tunnel
    save_profile
    if [ -n "$FLAG_TUNNEL_HOSTNAME" ] || [ "$(svc_count)" = 0 ]; then
      cli_add_service || die "服务配置失败"
    elif [ "$INTERACTIVE" = 1 ]; then
      echo "当前服务:"; svc_show
    fi
    if [ "$INTERACTIVE" = 1 ]; then
      while confirm "是否继续添加其他域名/服务？" N; do clear_service_flags; cli_add_service; done
    fi
    write_config_yml || die "生成配置失败"
  fi
  resolve_background
  launch
}

cmd_service() { # service <list|add|edit|rm>
  local sub=${1:-list}; [ $# -gt 0 ] && shift
  parse_opts "$@"
  single_target
  case "$sub" in
    list|ls) echo "隧道 $INST (模式 $MODE):"; case "$MODE" in token) echo "  路由由 Zero Trust 控制台管理 (备注域名仅用于本地展示)"; inst_lines ;; *) svc_show ;; esac ;;
    add)
      [ "$MODE" = cli ] || die "仅固定隧道(cli 模式)支持多域名。临时隧道只能转发一个服务，请用 quick 新建另一个临时隧道；token 模式请在 Zero Trust 控制台管理路由"
      ensure_cfd; ensure_cert
      cli_add_service && maybe_restart ;;
    edit)
      if [ "$MODE" = token ]; then
        info "token 模式的路由在 Zero Trust 控制台管理；此处仅编辑本地「备注公网域名」(更换 Token 请用: $0 named --mode token -t $INST)"
        [ -n "$FLAG_TUNNEL_HOSTNAME" ] && FLAG_NOTE_HOSTNAME=$FLAG_TUNNEL_HOSTNAME
        token_note_edit; exit 0
      fi
      ensure_cfd
      choose_service || exit 0
      service_edit "$SEL_IDX" ;;
    rm|remove|del)
      [ "$MODE" = cli ] || die "仅固定隧道(cli 模式)支持删除单个服务；删除整个隧道请用: $0 delete -t $INST"
      choose_service || exit 0
      service_remove "$SEL_IDX" ;;
    *) die "用法: $0 service {list|add|edit|rm} -t 隧道 [--service 编号|域名] [--hostname H] [-p 端口] ..." ;;
  esac
}

cmd_start()   { parse_opts "$@"; each_target start_background; }
cmd_stop()    { parse_opts "$@"; each_target stop_current; }
cmd_restart() { parse_opts "$@"; each_target restart_one; }
restart_one() { stop_current; start_background; }
cmd_status()  { parse_opts "$@"; each_target show_status; }
cmd_logs_cli() { parse_opts "$@"; single_target; cmd_logs; }
cmd_delete()  {
  parse_opts "$@"
  [ -n "$FLAG_TUNNEL" ] || die "请用 -t 指定要删除的隧道 (list 查看)"
  resolve_targets; use_instance "$FLAG_TUNNEL"; load_profile
  delete_current
}

# ----------------------------------------------------------------------------
# doctor 自检 (FR-01)
# ----------------------------------------------------------------------------
DOC_ERR=0 DOC_WARN=0
d_ok()   { ok "$*"; }
d_warn() { warn "$*"; DOC_WARN=$((DOC_WARN + 1)); }
d_err()  { err "$*"; DOC_ERR=$((DOC_ERR + 1)); }
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1" 2>/dev/null; }
mask_url() { printf '%s' "$1" | sed -E 's#(://)[^/@]*@#\1***@#'; }
net_check() { # 名称 URL
  have curl || { d_warn "缺少 curl，跳过 $1 检查"; return 0; }
  local code; code=$(curl -s -o /dev/null -m 8 -w '%{http_code}' "$2" 2>/dev/null)
  case "$code" in ''|000) d_err "$1 不可达: $2 (检查网络或代理 HTTPS_PROXY)" ;; *) d_ok "$1 可达 (HTTP $code)" ;; esac
}

doctor_instance() {
  local h s ho p hh nt m
  info "-- 隧道 $INST (模式 $MODE, $(inst_state)) --"
  m=$(file_mode "$INST_DIR"); [ "$m" = 700 ] && d_ok "目录权限 700" || d_warn "目录权限为 ${m:-?}，建议 chmod 700 $INST_DIR"
  case "$MODE" in
    token)
      if [ -f "$TOKEN_FILE" ]; then
        m=$(file_mode "$TOKEN_FILE"); [ "$m" = 600 ] && d_ok "token.env 权限 600" || d_err "token.env 权限为 ${m:-?}，应为 600: chmod 600 $TOKEN_FILE"
      else d_warn "未保存 Token，后台重启/自启将无法使用"; fi
      [ -n "$NOTE_HOSTNAME" ] && info "备注公网域名: $NOTE_HOSTNAME [控制台托管]" ;;
    cli)
      [ -n "$TUNNEL_ID" ] || TUNNEL_ID=$(tunnel_id_by_name "$TUNNEL_NAME" 2>/dev/null)
      if [ -z "$TUNNEL_ID" ]; then d_warn "无法解析 Tunnel ID (远端隧道 $TUNNEL_NAME 不存在或 cloudflared 未授权)"
      elif [ -f "$CFD_DIR/$TUNNEL_ID.json" ]; then d_ok "隧道凭据 $TUNNEL_ID.json 存在"
      else d_err "缺少隧道凭据 $CFD_DIR/$TUNNEL_ID.json (隧道可能创建于其他机器)"; fi
      [ -f "$CFG_FILE" ] && d_ok "config.yml 存在" || d_warn "config.yml 尚未生成 (启动时自动生成)" ;;
  esac
  case "$MODE" in quick|cli)
    [ "$(svc_count)" = 0 ] && d_warn "尚无服务"
    if [ -f "$SERVICES_FILE" ]; then
      while IFS='|' read -r h s ho p hh nt; do
        [ -n "$s" ] || continue
        if port_listening "$ho" "$p"; then d_ok "本地 $ho:$p 正在监听${h:+ ($h)}"
        else d_warn "本地 $ho:$p 暂无监听${h:+ ($h)}"; fi
      done <"$SERVICES_FILE"
    fi ;;
  esac
  pending_restart && d_warn "配置已变更 [待重启生效]"
  return 0
}

cmd_doctor() {
  parse_opts "$@"
  DOC_ERR=0; DOC_WARN=0
  info "== 平台 =="
  d_ok "$OS/$ARCH$([ "$IS_WSL" = 1 ] && echo ' (WSL)')  bash ${BASH_VERSION}"
  [ "$OS" = linux ] && { sd_available && d_ok "systemd 可用" || d_warn "systemd 不可用 (容器/未启用 systemd 的 WSL): 开机自启将降级"; }
  [ "$OS" = darwin ] && { have launchctl && d_ok "launchctl 可用" || d_warn "launchctl 不可用"; }

  info "== cloudflared =="
  if find_cloudflared && "$CFD" --version >/dev/null 2>&1; then d_ok "$("$CFD" --version 2>&1 | head -1)  ($CFD)"
  else d_err "未找到可用的 cloudflared，请执行: $0 install"; fi

  info "== 代理环境变量 =="
  local v any=0
  for v in HTTPS_PROXY https_proxy HTTP_PROXY http_proxy ALL_PROXY all_proxy NO_PROXY no_proxy; do
    if [ -n "${!v:-}" ]; then info "$v=$(mask_url "${!v}")"; any=1; fi
  done
  [ "$any" = 0 ] && info "未设置代理"

  info "== 外网连通性 =="
  net_check "Cloudflare API" https://api.cloudflare.com
  net_check "GitHub Releases" https://github.com/cloudflare/cloudflared/releases
  if have timeout; then
    if timeout 6 bash -c 'exec 3<>/dev/tcp/region1.v2.argotunnel.com/7844' 2>/dev/null; then d_ok "Cloudflare 边缘 TCP 7844 可达 (http2 回退可用)"
    else d_warn "Cloudflare 边缘 TCP 7844 不可达，隧道可能无法建立"; fi
  fi

  info "== 授权与凭据 =="
  if [ -f "$CFD_DIR/cert.pem" ]; then d_ok "cert.pem 存在"; else d_warn "未找到 $CFD_DIR/cert.pem (仅 cli 固定隧道需要，首次 named --mode cli 时自动授权)"; fi

  resolve_targets
  if [ ${#TARGETS[@]} -eq 0 ]; then info "尚未创建任何隧道"
  else
    local n
    for n in "${TARGETS[@]}"; do use_instance "$n"; load_profile; doctor_instance; done
  fi
  echo
  if [ "$DOC_ERR" -gt 0 ]; then err "自检完成: $DOC_ERR 个错误, $DOC_WARN 个警告"; return 1; fi
  ok "自检完成: 无错误, $DOC_WARN 个警告"
}

# ----------------------------------------------------------------------------
# 交互菜单
# ----------------------------------------------------------------------------
choose_instance() { # 列表选择 -> use_instance + load_profile ; 取消返回 1
  local names=() n i=0 c
  while read -r n; do [ -n "$n" ] && names+=("$n"); done <<<"$(list_instances)"
  if [ ${#names[@]} -eq 0 ]; then info "尚未创建任何隧道"; return 1; fi
  list_header
  for n in "${names[@]}"; do i=$((i + 1)); ( use_instance "$n"; load_profile; list_row "$i" ); done
  while :; do
    read -r -p "输入编号选择隧道 (0 返回): " c || return 1
    [ "$c" = 0 ] && return 1
    case "$c" in ''|*[!0-9]*) warn "无效编号"; continue ;; esac
    if [ "$c" -ge 1 ] && [ "$c" -le ${#names[@]} ]; then
      use_instance "${names[$((c - 1))]}"; load_profile; return 0
    fi
    warn "无效编号"
  done
}

instance_menu() {
  local c
  while :; do
    echo; load_profile; show_status
    echo " s) 启动(后台)  t) 停止  r) 重启  l) 查看日志  y) 开机自启  z) 删除隧道  0) 返回"
    case "$MODE" in
      cli)   echo " a) 添加域名/服务  e) 编辑某个服务  d) 删除某个服务" ;;
      quick) echo " e) 编辑转发目标" ;;
      token) echo " e) 更换 Token   n) 编辑备注公网域名" ;;
    esac
    read -r -p "请选择: " c || return 0
    reset_flags
    case "$c" in
      s) ( start_background ) ;;
      t) ( stop_current ) ;;
      r) ( restart_one ) ;;
      l) ( trap - INT; FOLLOW=1 cmd_logs ) ;;
      y) ( autostart_menu ) ;;
      z) ( delete_current ) && [ ! -d "$INST_DIR" ] && return 0 ;;
      a) [ "$MODE" = cli ] && ( ensure_cfd; ensure_cert; cli_add_service && maybe_restart ) ;;
      e) case "$MODE" in
           token) ( configure_token force; save_profile; maybe_restart ) ;;
           *)     ( ensure_cfd; choose_service && service_edit "$SEL_IDX" ) ;;
         esac ;;
      d) [ "$MODE" = cli ] && ( choose_service && service_remove "$SEL_IDX" ) ;;
      n) [ "$MODE" = token ] && ( token_note_edit ) ;;
      0|q|Q) return 0 ;;
      *) warn "无效选项" ;;
    esac
  done
}

manage_menu() { while choose_instance; do instance_menu; done; }

autostart_menu() {
  local c s
  echo " a) 启用自启   b) 禁用自启   c) 查看自启状态   d) 启动服务   e) 停止服务"
  read -r -p "请选择: " c
  case "$c" in
    a) read -r -p "作用域 1) 用户级(默认, 无需sudo) 2) 系统级(开机即运行): " s
       if [ "$s" = 2 ]; then SCOPE=system; else SCOPE=user; fi
       autostart_enable ;;
    b) autostart_disable ;;
    c) autostart_status ;;
    d) autostart_start ;;
    e) autostart_stop ;;
  esac
}

menu() {
  local c
  trap ':' INT   # 菜单中 Ctrl+C 只中断子任务，不退出菜单
  while :; do
    echo
    echo "================ cf-tunnel v$VERSION ================"
    echo " 1) 安装 / 检查 cloudflared"
    echo " 2) 新建/修改 临时域名隧道 (Quick Tunnel)"
    echo " 3) 新建/修改 固定隧道 (Token / CLI, 支持多域名)"
    echo " 4) 隧道管理 (列表 / 编辑服务 / 启停 / 日志 / 自启 / 删除)"
    echo " 5) 全部隧道状态"
    echo " 6) 启动全部 (后台)      7) 停止全部      8) 环境自检 (doctor)"
    echo " 0) 退出"
    read -r -p "请选择: " c || return 0
    reset_flags
    case "$c" in
      1) ( ensure_cfd ) ;;
      2) ( cmd_quick ) ;;
      3) ( cmd_named ) ;;
      4) manage_menu ;;
      5) cmd_list; each_target show_status ;;
      6) each_target start_background ;;
      7) each_target stop_current ;;
      8) ( cmd_doctor ) ;;
      0|q|Q) return 0 ;;
      *) warn "无效选项" ;;
    esac
  done
}

# ----------------------------------------------------------------------------
usage() {
cat <<EOF2
cf-tunnel.sh v$VERSION — Cloudflare Tunnel 内网穿透管理脚本

用法: $(basename "$0") <命令> [选项]
      (无命令时在终端中进入交互菜单)

隧道模型: 每个隧道是一个独立实例(独立 PID/日志/自启)。
  临时隧道: 一个实例转发一个本地服务，可创建多个实例(默认名 quick-<端口>)
  固定隧道: cli 模式一个实例可挂多个域名->服务；token 模式路由在控制台管理

命令:
  install [--sha256 HASH]       检测并自动安装 cloudflared (可选校验下载文件 SHA256, 或环境变量 CF_TUNNEL_SHA256)
  doctor  [-t 隧道]             环境自检: cloudflared/代理/连通性/cert.pem/凭据/本地端口监听
  quick   [选项]                新建/修改临时域名隧道 (免账号)
  named   [选项]                新建/修改固定隧道: --mode token(2A) | cli(2B)
  list                          列出所有隧道及完整的 域名 -> 本地服务 映射、运行状态、[待重启生效]
  service <list|add|edit|rm>    管理固定隧道内的服务(域名->本地端口), 可单独编辑
  start | stop | restart | status   不带 -t 时作用于全部隧道
  logs    [-f] [-n 行数]        查看日志 (多隧道时需 -t)
  delete  -t 隧道               删除隧道
  autostart <enable|disable|status|start|stop> [-t 隧道] [--user|--system]
  manage                        进入隧道管理菜单
  version | help

通用选项:
  -t, --tunnel NAME     指定隧道实例 (固定隧道 cli 模式下即 Cloudflare 隧道名)
  -p, --port N          本地端口 (默认 8080)      --host H   本地地址 (默认 127.0.0.1)
      --scheme http|https                          --host-header H   自定义 Host 头
      --no-tls-verify   本地 https 自签证书时跳过校验
  -d, --background      后台运行   --foreground 前台运行   -y, --yes 非交互
named/service 选项:
      --mode token|cli   --token TOKEN (或环境变量 CF_TUNNEL_TOKEN)   --no-save-token
      --hostname a.example.com     --service <编号|域名>
      --note-host a.com,b.com      Token 隧道的「备注公网域名」(仅本地展示, 也可用 --hostname)

示例:
  $0 quick -p 3000 -d                  # 隧道 quick-3000
  $0 quick -p 5173 -t vite -d          # 再开一个临时隧道 vite
  $0 named --mode cli -t dev --hostname a.example.com -p 8080 -d
  $0 service add  -t dev --hostname b.example.com -p 9090 -y
  $0 service edit -t dev --service b.example.com -p 9191 -y   # 仅修改这一个服务
  $0 service rm   -t dev --service 1 -y
  $0 service edit -t tk --hostname app.example.com -y         # Token 隧道: 编辑备注域名
  $0 doctor
  $0 list ; $0 status ; $0 logs -t dev -f
  $0 autostart enable -t dev --user

环境变量: CF_TUNNEL_HOME (数据目录, 默认 ~/.cf-tunnel)  HTTPS_PROXY/NO_PROXY (代理)
EOF2
}

main() {
  local cmd=${1:-}
  [ $# -gt 0 ] && shift
  case "$cmd" in
    help|-h|--help) usage; return 0 ;;
    version|-v|--version) echo "cf-tunnel.sh $VERSION"; return 0 ;;
  esac
  detect_platform
  migrate_legacy
  case "$cmd" in
    "") if [ "$INTERACTIVE" = 1 ]; then menu; else usage; fi ;;
    install) parse_opts "$@"; if find_cloudflared; then ensure_cfd; else install_cloudflared; fi ;;
    quick) cmd_quick "$@" ;;
    named|fixed) cmd_named "$@" ;;
    list|ls) cmd_list "$@" ;;
    doctor) cmd_doctor "$@" ;;
    service|svc) cmd_service "$@" ;;
    start) cmd_start "$@" ;;
    stop) cmd_stop "$@" ;;
    restart) cmd_restart "$@" ;;
    status) cmd_status "$@" ;;
    logs) cmd_logs_cli "$@" ;;
    delete|rm) cmd_delete "$@" ;;
    manage) manage_menu ;;
    autostart) cmd_autostart "$@" ;;
    enable-autostart) cmd_autostart enable "$@" ;;
    disable-autostart) cmd_autostart disable "$@" ;;
    autostart-status) cmd_autostart status "$@" ;;
    _run) cmd_run_internal "$@" ;;
    *) err "未知命令: $cmd"; usage; return 1 ;;
  esac
}

if [ -z "${BASH_SOURCE[0]:-}" ] || [ "${BASH_SOURCE[0]}" = "$0" ]; then
  main "$@"
fi
