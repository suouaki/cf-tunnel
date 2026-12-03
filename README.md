# cf-tunnel.sh v1.3

跨平台 Cloudflare Tunnel 内网穿透管理脚本（对应《需求报告 v1.1》与《重写需求清单 v1.3》：多隧道/多服务、doctor 自检、域名完整展示）。单文件、仅依赖 `curl`，兼容 Bash 3.2+。

## 隧道模型

每个隧道是一个**独立实例**（独立 PID、日志、自启服务），数据在 `~/.cf-tunnel/tunnels/<名称>/`。

| 类型 | 一个实例能转发 | 多配置方式 |
|---|---|---|
| 临时隧道 `quick` | **1 个**本地服务（Quick Tunnel 的限制，域名随机） | 创建多个实例，默认名 `quick-<端口>` |
| 固定隧道 CLI(2B) | **多个域名 → 多个本地服务** | `service add/edit/rm` 单独增删改 |
| 固定隧道 Token(2A) | 由 Zero Trust 控制台 Public Hostname 决定 | 多个 Token 即多个实例；`named --mode token` 可更换 Token |

## v1.3 新增

- **`doctor` 自检**：`./cf-tunnel.sh doctor [-t 隧道]` 检查平台/systemd·launchd、cloudflared 版本、代理变量(凭据脱敏)、Cloudflare API/GitHub/TCP 7844 连通性、`cert.pem`、各隧道 `<tunnel-id>.json`、目录与 `token.env` 权限、本地端口监听状态；有错误时退出码为 1。
- **列表完整展示域名**（`list` 与 `manage` 选择列表一致）：序号、本地实例名（与远端隧道名不同时标注 `名称 (远端: xxx)`）、模式、状态，下方逐条缩进展示映射：
  - cli：`公网域名 -> 协议://主机:端口`（含 Host 头/跳过 TLS 标记），多条逐行对齐
  - token：备注域名 + `[控制台托管]`；未填写时提示 `[Zero Trust 控制台路由 - 可编辑添加域名备注]`
  - quick：本地目标；运行中追加 `=> https://xxx.trycloudflare.com`（仅取本次启动后的域名）
  - 配置指纹与运行期指纹不一致时标注 `[待重启生效]`（列表与 `status` 详情均有；systemd/launchd 托管的实例同样支持）
- **Token 备注公网域名**：仅本地展示，不影响控制台路由。`named --mode token -t X --hostname a.com`、`service edit -t X --hostname a.com,b.com`（`-` 清除）、管理菜单 `n)`。不参与配置指纹，修改不会触发“待重启”。
- **本地端口预警**：启动前目标端口无监听时输出 `[WARN]`，不阻断启动。
- **配置备份**：`service add/edit/rm` 前自动备份 `services.conf` / `config.yml` 到实例目录 `backups/`（各保留 10 份，目录权限 700）。
- **可选 SHA256**：`install --sha256 <哈希>` 或环境变量 `CF_TUNNEL_SHA256`，校验下载的二进制/压缩包，不匹配即中止安装。

## 兼容性保证

目录布局、`profile.conf`/`services.conf`/`token.env`/`config.yml`/`run/tunnel.{pid,meta}`/日志格式、`cf-tunnel-<名>.service` 与 `com.user.cf-tunnel.<名>` 命名、`_run <名>` 入口、既有子命令与参数签名均保持不变；`profile.conf` 仅新增可选键 `NOTE_HOSTNAME`（旧版脚本读取无影响）。v1.2 已运行/已自启的隧道无需重装；指纹算法对旧数据保持一致，不会误报“待重启”。回归测试覆盖旧布局只读命令不改动任何文件。

## 快速开始
 1. 下载到当前目录开始
```bash
curl -fsSL https://raw.githubusercontent.com/suouaki/cf-tunnel/refs/heads/main/cf-tunnel.sh -o cf-tunnel.sh && chmod +x cf-tunnel.sh && ./cf-tunnel.sh
```
 2. 安装到用户目录 ~/.local/bin/cf-tunnel，后续可在任意目录直接输入 cf-tunnel 使用
```bash
mkdir -p ~/.local/bin && curl -fsSL https://raw.githubusercontent.com/suouaki/cf-tunnel/refs/heads/main/cf-tunnel.sh -o ~/.local/bin/cf-tunnel && chmod +x ~/.local/bin/cf-tunnel && cf-tunnel
```
3. 一键启动临时隧道(设置端口快速开始)
```bash
curl -fsSL https://raw.githubusercontent.com/suouaki/cf-tunnel/refs/heads/main/cf-tunnel.sh | bash -s -- quick -p 3000 -d -y
```

```bash
chmod +x cf-tunnel.sh
./cf-tunnel.sh                         # 交互菜单 (含「隧道管理」)

# 多个临时隧道
./cf-tunnel.sh quick -p 3000 -d        # 隧道 quick-3000
./cf-tunnel.sh quick -p 5173 -t vite --host-header localhost -d

# 固定隧道：多域名
./cf-tunnel.sh named --mode cli -t dev --hostname a.example.com -p 8080 -d
./cf-tunnel.sh service add  -t dev --hostname b.example.com -p 9090 -y
./cf-tunnel.sh service edit -t dev --service b.example.com -p 9191 -y   # 只改这一个服务
./cf-tunnel.sh service rm   -t dev --service 1 -y
./cf-tunnel.sh service list -t dev

./cf-tunnel.sh list                    # 所有隧道一览
./cf-tunnel.sh status | stop | start   # 不带 -t 作用于全部隧道
./cf-tunnel.sh logs -t dev -f
./cf-tunnel.sh autostart enable -t dev --user
./cf-tunnel.sh delete -t vite
```

## 交互菜单

主菜单 → **4) 隧道管理**：列出所有隧道 → 选择一个 → 查看状态与服务列表，并可：启动/停止/重启、查看日志、开机自启、删除隧道；固定隧道可「添加域名/服务、编辑某个服务、删除某个服务」；临时隧道可「编辑转发目标」；Token 隧道可「更换 Token」。修改正在运行的隧道后会询问是否重启生效（cloudflared 不会热加载本地配置）。

## 命令一览

`install` · `doctor` · `quick` · `named` · `list` · `service <list|add|edit|rm>` · `start|stop|restart|status` · `logs` · `delete` · `autostart <enable|disable|status|start|stop>` · `manage` · `help`

通用选项：`-t 隧道名`、`-p 端口`、`--host`、`--scheme`、`--host-header`、`--no-tls-verify`、`-d/--foreground`、`-y`；固定隧道：`--hostname`、`--service <编号|域名>`、`--mode token|cli`、`--token`、`--no-save-token`。

## 行为说明

- **多隧道目标选择**：`start/stop/restart/status/autostart` 不带 `-t` 时作用于全部隧道；`logs`、`service`、`delete` 需 `-t`（交互终端下会列表选择）。
- **配置位置变化**：固定隧道的 ingress 配置生成在各实例目录 `config.yml`（由 `services.conf` 渲染，每次启动前自动同步），不再占用全局 `~/.cloudflared/config.yml`，因此多个固定隧道互不覆盖，也与 Quick Tunnel 不冲突。授权证书 `cert.pem` 与隧道凭据 `<ID>.json` 仍在 `~/.cloudflared/`。
- **自启按隧道独立**：systemd 单元 `cf-tunnel-<名称>.service` / launchd 标签 `com.user.cf-tunnel.<名称>`；默认用户级，`--system` 为系统级。
- **幂等**：同名隧道重复 `quick/named` 视为修改；配置无变化不重启；DNS 已存在视为已绑定；同域名重复添加视为更新。
- **删除/改域名的边界**：脚本无法通过 cloudflared 删除 DNS 记录，删除服务或改域名时会提示到 Cloudflare DNS 控制台手动清理。
- **Token 安全**：环境变量 `TUNNEL_TOKEN` 传入，不出现在命令行；文件权限 600；可直接粘贴整行 `cloudflared service install eyJ...`。
- **429 限流**：临时隧道短时间内频繁创建会被 Cloudflare 限流，脚本会识别并提示等待。
- **从 v1.1 升级**：首次运行自动把旧配置迁移为隧道 `default`（旧 systemd/launchd 服务需 `autostart enable -t default` 重新生成）。

## 测试

```bash
bash tests/smoke.sh   # 假的 cloudflared 桩程序; 54 项: 多隧道生命周期、多域名增删改、Token/备注域名、列表展示、待重启、端口预警、备份、doctor、SHA256、v1.1/v1.2 数据兼容
```

## 已知限制

- **真机验收未完成**：清单要求的 Linux(systemd)、macOS(launchd + Bash 3.2) 真机验收需在目标机器执行；代码仅使用 Bash 3.2 可用语法，但未在 3.2 上实跑。
- systemd / launchd / winget / brew 分支未在真机验证，首次使用请用 `autostart status`、`journalctl -u cf-tunnel-<名称>` 或 `launchctl print` 复核。
- 下载的二进制只校验可运行与版本号，未做 SHA256 校验。
- Windows 不提供 systemd/launchd 自启；`stop` 依赖 MSYS 的 `kill`。
