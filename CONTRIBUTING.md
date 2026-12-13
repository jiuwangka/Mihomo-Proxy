# 贡献指南

## 开发环境

- Go 1.24+
- Docker Engine / Docker Desktop（含 Docker Compose v2）

## 本地检查

```bash
go vet ./...
go test -v ./...
docker compose config --quiet
```

## 架构边界

本项目是纯 Go 单二进制 / 单容器 IP 代理网关（内置托管 Mihomo 内核）。修改节点来源、路由模式或认证逻辑时，请同步覆盖：

- Mihomo 配置生成与状态持久化（`internal/panel/`）；
- 认证、会话与 2FA（`internal/auth/`）；
- REST API 与安全中间件（`internal/api/`）；
- 内嵌控制台界面（`web/dashboard.html`）；
- 对应单元测试（`internal/*/*_test.go`）。

## 安全提醒

严禁提交 `.env`、`data/auth.json`、订阅 URL、代理账号密码、`MIHOMO_SECRET` 或运行期生成的 `mihomo/config.yaml`。Web 管理端口默认绑定 `127.0.0.1:17890`（走 Nginx HTTPS 反代），代理端口默认绑定 `172.17.0.1:7890` 与 `10001-10050`。
