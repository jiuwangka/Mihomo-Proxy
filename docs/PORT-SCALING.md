# Mihomo-Proxy Port-IP 端口扩容文档

Mihomo-Proxy 的 Port-IP 绑定默认开放 **`10001-10050`**（50 个独立代理端口），实际代码支持 **`1024 ~ 65535`** 任意合法端口区间（自动避开保留端口 `7890`、`17890`、`27890`、`19090`）。

按你实际需要的独立出口端口数量，选择下面两种方案之一即可。

---

## 方案一：中小规模扩容（50 ~ 300 个端口，推荐）

直接扩大 `/home/docker/mihomo-proxy/docker-compose.yml` 中的端口映射段，**宿主机脚本和任意其他容器无需改网络**，继续直连 `http://172.17.0.1:<端口>`。

### 1. 修改 `docker-compose.yml`

以扩容到 **200 个端口（`10001-10200`）** 为例，修改以下 3 处：

```yaml
services:
  mihomo-proxy:
    image: jiuwangka/mihomo-proxy:latest
    container_name: mihomo-proxy
    restart: unless-stopped
    ports:
      - "127.0.0.1:17890:17890"
      - "172.17.0.1:7890:7890"
      - "172.17.0.1:10001-10200:10001-10200"   # ① 宿主机与容器端口段同步改大
    volumes:
      - ./data:/app/data
      - ./mihomo:/app/mihomo
    environment:
      - PORT_BIND_MIN=10001                    # ② 起始端口
      - PORT_BIND_MAX=10200                    # ③ 结束端口
      # 其余环境变量保持不变...
```

### 2. 重建容器生效

```bash
cd /home/docker/mihomo-proxy
docker compose up -d
```

> 所有现有订阅、节点组、账号/2FA 与已有 Port-IP 绑定全部保存在 `./data` 和 `./mihomo` 挂载卷中，重建容器**不会丢失数据**。

### 3. 验证端口段与安全边界

1. 刷新 Web 控制台 → **「Port-IP 绑定」**，右上角徽章应更新为 `可用端口段 10001–10200`。
2. 宿主机核对监听地址均为 `172.17.0.1`（绝无 `0.0.0.0`）：
   ```bash
   ss -tulnp | grep -E ':(10001|10200)\b'
   ```
3. 如果你此前配置了 `DOCKER-USER` 防火墙兜底规则，记得同步放宽拦截区间：
   ```bash
   PUB_IF=$(ip route get 1.1.1.1 | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')
   iptables -I DOCKER-USER -i "$PUB_IF" -p tcp --dport 10001:10200 -j DROP
   netfilter-persistent save
   ```

---

## 方案二：大规模扩容（300 ~ 数千个端口，零映射开销）

> **为什么不用 `ports:` 映射上千个端口？**
> Docker 每映射 1 个端口都会创建独立的 `docker-proxy` 进程和 `iptables` DNAT 规则；映射上千个端口会导致 `docker compose up` 卡顿几十秒并消耗数百 MB 内存。

如果需要 **300 个以上**独立 Port-IP 端口，推荐改走 **共享 Docker 自定义网络**，业务容器直接通过容器名访问 `http://mihomo-proxy:<端口>`，完全不需要在 `ports:` 里做宿主机端口段映射。

### 1. 创建共享网络（只需执行一次）

```bash
docker network create proxy-net
```

### 2. 修改 `/home/docker/mihomo-proxy/docker-compose.yml`

删掉 `ports:` 中的 `10001-10050` 行，挂载 `proxy-net`，并将 `PORT_BIND_MAX` 调大（例如 `12000`，即 2000 个端口）：

```yaml
services:
  mihomo-proxy:
    image: jiuwangka/mihomo-proxy:latest
    container_name: mihomo-proxy
    restart: unless-stopped
    networks:
      - proxy-net
    dns:
      - 1.1.1.1
      - 223.5.5.5
      - 8.8.8.8
    ports:
      - "127.0.0.1:17890:17890"
      - "172.17.0.1:7890:7890"
      # 大规模场景无需映射 Port-IP 端口段，同网络容器直连 mihomo-proxy:<port>
    volumes:
      - ./data:/app/data
      - ./mihomo:/app/mihomo
    environment:
      - LISTEN_HOST=0.0.0.0
      - LISTEN_PORT=7890
      - WEB_LISTEN_HOST=0.0.0.0
      - WEB_LISTEN_PORT=17890
      - PUBLIC_PROXY_HOST=mihomo-proxy
      - PUBLIC_PROXY_PORT=7890
      - PORT_BIND_MIN=10001
      - PORT_BIND_MAX=12000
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

networks:
  proxy-net:
    external: true
```

重启生效：

```bash
cd /home/docker/mihomo-proxy
docker compose up -d
```

### 3. 其他业务容器接入方式

在需要走固定代理 IP 的业务容器 `docker-compose.yml` 中加入同一个 `proxy-net` 网络，直接配置标准代理环境变量即可：

```yaml
services:
  worker-a:
    image: your-app:latest
    networks:
      - proxy-net
    environment:
      - HTTP_PROXY=http://mihomo-proxy:10001
      - HTTPS_PROXY=http://mihomo-proxy:10001
      # SOCKS5 示例：socks5h://mihomo-proxy:10001

networks:
  proxy-net:
    external: true
```

> **混合用法**：如果既需要几百个容器内直连端口，又想保留少量端口给宿主机脚本直接 `curl`，可以同时挂载 `proxy-net` 并在 `ports:` 里只映射一小段（如 `172.17.0.1:10001-10050:10001-10050`），两者互不冲突。

---

## 常见问题与避坑

1. **避免端口冲突**：不要让 `PORT_BIND_MIN ~ PORT_BIND_MAX` 覆盖宿主机其他服务正在占用的端口（如 `7890`、`17890`、`27890`、`19090` 或数据库/面板端口）。
2. **文件描述符上限**：如果同时启用数百个端口且高并发连接，可在 `docker-compose.yml` 的 `mihomo-proxy` 服务下补充：
   ```yaml
   ulimits:
     nofile:
       soft: 65536
       hard: 65536
   ```
3. **缩小端口段时**：先在 Web 控制台删除超出新范围的绑定记录，再调小 `PORT_BIND_MAX` 并重启容器。
