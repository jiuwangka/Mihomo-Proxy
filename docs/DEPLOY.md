# Mihomo-Proxy Linux VPS 生产部署文档

本文档面向 **Linux `amd64` (x86_64) VPS**，采用 Docker Hub 预构建单容器镜像 `jiuwangka/mihomo-proxy:latest`，部署目录统一放在 **`/home/docker/mihomo-proxy`**，并通过宿主机 **Nginx HTTPS 反向代理** 绑定域名访问 Web 控制台。

---

## 1. 架构与端口规划

| 端口                  | 宿主机监听地址             | 用途                                                                 | 公网可达性                                    |
| --------------------- | -------------------------- | -------------------------------------------------------------------- | --------------------------------------------- |
| `17890`             | `127.0.0.1:17890`        | Web 管理控制台（根路径 `/`）与 REST API                            | **仅本机回环**，经 Nginx HTTPS 反代对外 |
| `7890`              | `172.17.0.1:7890`        | 主代理端口（HTTP / HTTPS / SOCKS5，方案 1 负载均衡 / 方案 2 单节点） | **仅 Docker 网桥内网**，不监听公网 IP   |
| `10001-10050`       | `172.17.0.1:10001-10050` | Port-IP 独立绑定端口段（默认 50 个，扩容见 [PORT-SCALING.md](PORT-SCALING.md)） | **仅 Docker 网桥内网**，不监听公网 IP   |
| `27890` / `19090` | 容器内 `127.0.0.1`       | Mihomo 内部 `mixed-port` 与控制 API（启动自动生成 32 位随机密钥）  | **容器内部不可见**                      |

---

## 2. 创建部署目录与配置文件

登录 Linux VPS，创建目录并收紧数据目录权限：

```bash
mkdir -p /home/docker/mihomo-proxy/data /home/docker/mihomo-proxy/mihomo
chmod 700 /home/docker/mihomo-proxy/data /home/docker/mihomo-proxy/mihomo
cd /home/docker/mihomo-proxy
```

写入生产用 `docker-compose.yml`（直接拉取 Docker Hub 镜像，无需在 VPS 上编译）：

```bash
cat > /home/docker/mihomo-proxy/docker-compose.yml <<'EOF'
services:
  mihomo-proxy:
    image: jiuwangka/mihomo-proxy:latest
    container_name: mihomo-proxy
    restart: unless-stopped
    dns:
      - 1.1.1.1
      - 223.5.5.5
      - 8.8.8.8
    ports:
      - "127.0.0.1:17890:17890"
      - "172.17.0.1:7890:7890"
      - "172.17.0.1:10001-10050:10001-10050"
    volumes:
      - ./data:/app/data
      - ./mihomo:/app/mihomo
    environment:
      - LISTEN_HOST=0.0.0.0
      - LISTEN_PORT=7890
      - WEB_LISTEN_HOST=0.0.0.0
      - WEB_LISTEN_PORT=17890
      - PUBLIC_PROXY_HOST=172.17.0.1
      - PUBLIC_PROXY_PORT=7890
      - PORT_BIND_MIN=10001
      - PORT_BIND_MAX=10050
      - MIHOMO_BIN=/mihomo
      - MIHOMO_CONFIG_DIR=/app/mihomo
      - MIHOMO_INTERNAL_HOST=127.0.0.1
      - MIHOMO_INTERNAL_PORT=27890
      - MIHOMO_API_PORT=19090
      - TOTP_ISSUER=Mihomo-Proxy
      - TRUST_PROXY=true
      - CORS_ALLOW_ORIGINS=
      - FREE_NODES_MAX=50
      - LOG_LEVEL=INFO
EOF
```

---

## 3. 启动服务与端口核对

```bash
cd /home/docker/mihomo-proxy
docker compose pull
docker compose up -d
docker compose logs --tail 20 mihomo-proxy
```

确认日志出现 `mihomo-proxy gateway online` 后，执行端口检查：

```bash
ss -tulnp | grep -E ':(7890|17890|10001)\b'
```

预期输出中所有监听地址均应为 `127.0.0.1` 或 `172.17.0.1`（**严禁出现 `0.0.0.0` 或 `*`**）。

本地快速探活：

```bash
# 管理口健康检查（预期返回 200 JSON）
curl -s http://127.0.0.1:17890/health

# 代理口隔离检查（直接访问根路径应返回 400，不暴露 Web 界面）
curl -i http://172.17.0.1:7890/
```

---

## 4. 配置 Nginx HTTPS 反向代理

将下方配置写入 `/etc/nginx/conf.d/mihomo-proxy.conf`（替换 `proxy.example.com` 与证书路径）：

```nginx
limit_req_zone $binary_remote_addr zone=mihomo_auth_limit:10m rate=5r/m;

server {
    listen 80;
    server_name proxy.example.com;
    server_tokens off;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl http2;
    server_name proxy.example.com;
    server_tokens off;

    ssl_certificate     /etc/letsencrypt/live/proxy.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/proxy.example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers on;

    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;
    client_max_body_size 4m;

    # 可选：如具备固定出口 IP 或 VPN，可取消注释进一步限制访问来源
    # allow 203.0.113.10;
    # deny all;

    # 仅对登录/2FA 提交接口严格限流（不要限流 /api/auth/status）
    location ~ ^/api/auth/(login|login/2fa|setup)$ {
        limit_req zone=mihomo_auth_limit burst=10 nodelay;
        limit_req_status 429;

        proxy_pass http://127.0.0.1:17890;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host  $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 60s;
    }

    location / {
        proxy_pass http://127.0.0.1:17890;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Host  $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_read_timeout 120s;
    }
}
```

校验并重载 Nginx：

```bash
nginx -t && systemctl reload nginx
```

---

## 5. 可选：无云防火墙时的宿主机 `DOCKER-USER` 兜底规则

即使默认配置已经只绑 `127.0.0.1` 和 `172.17.0.1`，在没有云安全组的 VPS 上建议额外加 3 条 `iptables` 兜底规则，防止日后误改配置导致代理口暴露公网：

```bash
PUB_IF=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')

iptables -I DOCKER-USER -i "$PUB_IF" -p tcp --dport 7890 -j DROP
iptables -I DOCKER-USER -i "$PUB_IF" -p tcp --dport 17890 -j DROP
iptables -I DOCKER-USER -i "$PUB_IF" -p tcp --dport 10001:10050 -j DROP
```

持久化（Debian/Ubuntu）：

```bash
apt-get update && apt-get install -y iptables-persistent
netfilter-persistent save
```

---

## 6. 首次登录与安全初始化

1. 浏览器访问 `https://proxy.example.com/`（根路径 `/` 直接进入，无 `/dashboard`）。
2. 按向导创建管理员账号与强密码。
3. 登录后进入左侧 **「用户与安全」**：
   - 确认右上角显示绿色 **`HTTPS 已启用（Nginx 反代）`**；
   - 点击 **「开启两步验证」**，用 Google Authenticator / Apple 密码 / 1Password 扫码绑定；
   - **离线保存好 8 个一次性恢复码**（仅展示一次），开启后左侧菜单会出现绿色 `2FA` 徽章。

---

## 7. 其他容器与宿主机接入代理方式

```bash
# 1. 主代理端口（方案 1 负载均衡 / 方案 2 单节点）
curl -x http://172.17.0.1:7890 https://api.ipify.org
curl -x socks5h://172.17.0.1:7890 https://api.ipify.org

# 2. Port-IP 独立绑定端口（方案 3：一个端口对应一个固定出口节点）
curl -x http://172.17.0.1:10001 https://api.ipify.org
curl -x socks5h://172.17.0.1:10002 https://api.ipify.org
```

其他 Docker 容器直接配置环境变量即可（跨 compose 项目通过宿主机网桥 `172.17.0.1`，同 Docker 网络也可直接用容器名 `mihomo-proxy`）：

```yaml
environment:
  - HTTP_PROXY=http://172.17.0.1:10001
  - HTTPS_PROXY=http://172.17.0.1:10001
```

---

## 8. 日常运维与应急恢复

### 一键升级镜像

```bash
cd /home/docker/mihomo-proxy
docker compose pull && docker compose up -d
```

### 备份配置与账号数据

```bash
tar -czf /home/docker/mihomo-proxy-backup-$(date +%F).tar.gz \
  -C /home/docker/mihomo-proxy docker-compose.yml data mihomo
```

### 应急重置管理员密码 / 丢失 2FA 手机

如果忘记管理员密码且恢复码遗失，在宿主机删除认证文件并重启容器即可重新进入首次初始化向导（**不会丢失任何订阅、节点组与 Port-IP 绑定**）：

```bash
rm -f /home/docker/mihomo-proxy/data/auth.json
cd /home/docker/mihomo-proxy && docker compose restart mihomo-proxy
```
