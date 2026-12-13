# mihomo-proxy

一个面向 Linux VPS 的 **Go 单二进制 / 单容器** 纯 IP 代理网关与节点管理控制台。内置守护并自动管理 `mihomo` 内核进程，代理端口与 Web 管理端口彻底分离：

- **Web 管理控制台（默认 `:17890`，根路径 `/`）**：Google Material Design 3 风格控制台、账户登录、用户管理与可选 **TOTP 两步验证（2FA）**，默认仅绑定 `127.0.0.1:17890` 供 Nginx HTTPS 域名反向代理。
- **主代理端口（默认 `:7890`）**：纯代理数据面（HTTP / HTTPS / SOCKS5 / SOCKS4），不暴露管理页面。
- **Port-IP 独立端口段（默认 `10001-10050`）**：一个出口节点独占一个标准代理端口，供宿主机和其他 Docker 容器直接配置 `HTTP_PROXY` / `SOCKS5`。

---

## 核心特性

- **管理面与代理面隔离**：
  - Web 控制台与 REST API 运行在独立端口 `:17890`，根路径 `/` 直接进入界面（已去掉 `/dashboard`）。
  - 内置用户认证与会话管理（PBKDF2-HMAC-SHA256 密码哈希、`HttpOnly` + `SameSite=Lax` + 自动适配 Nginx `X-Forwarded-Proto: https` 的 `Secure` Cookie、防暴力破解限流）。
  - 支持多用户角色（管理员 / 操作员）与可选 **2FA（RFC 6238 TOTP + 离线生成二维码 + 8 个一次性恢复码）**。
- **三种出口模式**：
  1. **方案 1 · 自动负载均衡**：主口 `:7890` 走 Mihomo `load-balance` (`round-robin`)，支持弹窗创建/编辑自定义节点组轮询。
  2. **方案 2 · 单节点选择**：主口 `:7890` 走 Mihomo `select` 显式固定出口，支持单节点独立测速与一键选用。
  3. **方案 3 · Port-IP 独立端口绑定**：每个节点绑定一个独立端口（如 `:10001` → 节点 A），支持按节点来源分类查找固定出口节点：
     - 宿主机 / 跨容器经网桥：`HTTP_PROXY=http://172.17.0.1:10001`
     - 同 Docker 网络内容器直连：`HTTP_PROXY=http://mihomo-proxy:10001`
     - SOCKS5：`socks5h://172.17.0.1:10001`
- **三种节点来源**：
  1. 机场订阅（Clash YAML / URI 列表 / Base64，支持中文名称、增删与一键刷新）；
  2. 免费节点抓取（`ConfigForge-V2Ray`，自动地域均衡 / 指定国家，支持 `vless/vmess/trojan/ss/hysteria2/anytls`）；
  3. 手工 HTTP / HTTPS / SOCKS5 代理池（并发检测出口 IP + 延迟，自动同步为 Mihomo file provider）。

---

## Linux VPS 部署

完整生产部署步骤（`/home/docker/mihomo-proxy` 目录规划、Docker Hub 镜像拉取、Nginx HTTPS 反代、防爆破限流、2FA 初始化与应急恢复）见：**[docs/DEPLOY.md](docs/DEPLOY.md)**；Port-IP 端口段扩容（50 ~ 300 端口及 300+ 共享网络零开销方案）见：**[docs/PORT-SCALING.md](docs/PORT-SCALING.md)**。

### 方式 1：单容器 Docker Compose + Nginx（推荐）

```bash
mkdir -p /home/docker/mihomo-proxy/data /home/docker/mihomo-proxy/mihomo
chmod 700 /home/docker/mihomo-proxy/data /home/docker/mihomo-proxy/mihomo
cp .env.example .env
docker compose up -d
```

默认端口映射：

- `127.0.0.1:17890` → Web 管理控制台（仅宿主机回环，配合 [deploy/nginx.conf.example](deploy/nginx.conf.example) 绑定 HTTPS 域名）
- `172.17.0.1:7890` → 主代理端口（宿主机与 Docker 容器访问）
- `172.17.0.1:10001-10050` → Port-IP 独立端口段

首次打开 `https://你的域名/`（或本地 `http://127.0.0.1:17890/`）会引导创建管理员账号，登录后可在 **「用户与安全」** 中按需开启 2FA 两步验证或新增操作员账号。

### 方式 2：宿主机原生 Go 二进制 + systemd（零 Docker）

```bash
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags="-s -w" -o mihomo-proxy ./cmd/mihomo-proxy
cp deploy/mihomo-proxy.service /etc/systemd/system/
systemctl daemon-reload
systemctl enable --now mihomo-proxy
```

---

## 环境变量

| 变量                                      | 默认值                    | 说明                                                                                      |
| ----------------------------------------- | ------------------------- | ----------------------------------------------------------------------------------------- |
| `WEB_LISTEN_HOST` / `WEB_LISTEN_PORT` | `127.0.0.1` / `17890` | Web 管理控制台与 API 监听地址（Compose 默认宿主机 `127.0.0.1:17890`）                   |
| `LISTEN_HOST` / `LISTEN_PORT`         | `127.0.0.1` / `7890`  | 纯代理端口监听地址                                                                        |
| `PORT_BIND_MIN` / `PORT_BIND_MAX`     | `10001` / `10050`     | Port-IP 独立端口范围                                                                      |
| `ADMIN_USER` / `ADMIN_PASS`           | 空                        | 可选：无用户时自动初始化首个管理员；留空则首次访问网页向导创建                            |
| `TOTP_ISSUER`                           | `mihomo-proxy`          | 2FA 验证器中显示的签发者名称                                                              |
| `TRUST_PROXY`                           | `true`                  | 信任 Nginx 传入的 `X-Real-IP`、`X-Forwarded-For`、`X-Forwarded-Proto`               |
| `ADMIN_TOKEN`                           | 空                        | 可选：供自动化脚本免登录调用 `/api/*`（`X-Admin-Token` 或 `Authorization: Bearer`） |
| `MIHOMO_BIN`                            | `mihomo`                | Mihomo 二进制路径；设为 `none` 关闭子进程托管                                           |
| `MIHOMO_INTERNAL_PORT`                  | `27890`                 | Mihomo 内部主 `mixed-port`                                                              |
| `MIHOMO_API_PORT`                       | `19090`                 | Mihomo 内部控制 API 端口                                                                  |
| `DATA_DIR`                              | `./data`                | 认证数据（`auth.json`）与手工代理池目录                                                 |

---

## 本地测试

```bash
go test -v ./...
```
