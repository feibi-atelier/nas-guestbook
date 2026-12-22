# 访客簿 NasGuestbook

谁访问过我的 NAS？访客簿给你一本账。

给单台 NAS 用的入站访客历史记录：抓 NAS 自己网卡的流量，按 IP、国家、服务端口聚合存档，网页随时回查昨天、上个月谁来过、从哪个国家来、敲了哪个端口。带只读 MCP 接口，AI agent 可以直接查。

## 为什么做这个

NAS 流量工具大多盯着“哪个应用在偷偷上传”，网站统计盯着网页日志，企业流分析假设你有网关路由器导出 NetFlow。如果你的 NAS 有公网 IPv6、直接暴露在外网，你真正想知道的是：**哪些公网 IP 访问过我、来自哪个国家、碰了哪些管理端口、历史上来过几次**。访客簿只做这一件事。

## 功能

- **公网 + 内网流量统计**：公网上传/下载（含 qB 做种拆分）、内网上传/下载分开算，曲线同图对比
- **入站访客历史**：IPv4 + IPv6，TCP + UDP，只解析包头。区分真访客、qBittorrent 做种对端、NAS 主动外联、疑似扫描
- **国家整理**：离线 ip2region 库查国家/省/市/运营商，按国家排 IP 数和流量。访客 IP 不发给任何第三方；离线库每 12 小时自动热更新，不用重启
- **长保留**：分钟级明细 7 天、小时级与天级各滚动保留最近 365 天，一年数据控制在 1GB 以内（可调，带容量上限自动清理）
- **服务端口**：443、SSH、SMB、MySQL、qB 等分开统计，管理端口被尝试单独标出；可选挂载 docker.sock 后，Docker 容器端口自动显示容器名（如 `3000(new-api)`），不用自己记端口对应关系。host 网络容器只列真正在监听的端口（镜像声明但没监听的不列）；qBittorrent 的 BT 端口从容器环境变量 `TORRENTING_PORT` 自动识别，不用手动填
- **Webhook 通知**：管理端口被公网访问、新国家访客首次出现、每日公网上传超阈值时 POST JSON 到你配置的地址（同类同 IP/国家 1 小时冷却），可接 AstrBot 插件转 QQ 通知，内容不含 NAS 公网地址
- **单 IP 详情**：归属地、总流量、访问过的端口、首次/最近出现；搜索、CSV 导出
- **MCP 只读接口**：`overview`、`top_countries`、`top_ips`、`ip_history`、`visitors_by_service`、`upload_daily`、`current_connections`
- **精简**：Go 单二进制内嵌网页，无前端构建链，无 AI、无桌面端、无门户。SQLite 单文件，备份拷文件夹

明确不做：防火墙拦截（第一版只记录）、HTTP 路径日志（HTTPS 本来就看不到）、全家设备监控（只看部署它的这台 NAS）。

## 部署（Docker）

需要 host 网络 + 抓包权限，因为它要看 NAS 物理网卡的流量：

```yaml
services:
  nas-guestbook:
    image: ghcr.io/feibi-atelier/nas-guestbook:latest   
    container_name: nas-guestbook
    restart: unless-stopped
    network_mode: host
    privileged: true   # 极空间不认 cap_add，抓包需要特权模式（实测）
    cap_add:
      - NET_RAW
      - NET_ADMIN
    environment:
      ADDR: "192.168.1.100:18088"        # 换成 NAS 的局域网 IP，只在家里打开
      PASSWORD: "change-me-strong-password"
      MCP_TOKEN: "change-me-random-token"
      # QB_PORTS: "57777"                 # 可选补充；挂 docker.sock 后从 qB 容器环境变量自动识别
      # NOTIFY_WEBHOOK_URL: "http://127.0.0.1:18089/notify"  # 通知 Webhook（如 AstrBot 插件）
      # NOTIFY_TOKEN: "改成随机串"
      # NOTIFY_UPLOAD_MB: "10240"         # 每日公网上传通知阈值 MB
      TZ: "Asia/Shanghai"
    volumes:
      - ./data:/data
      # 可选：挂 docker.sock 后面板能把端口对应到容器名（如 3000 显示为 new-api）。
      # 程序只读容器列表，不做任何写操作；不想给就删掉这一行，端口只显示数字。
      - /var/run/docker.sock:/var/run/docker.sock:ro
```

权限说明：标准 Docker 里 `cap_add: NET_RAW` 就够抓包、不用 privileged，但极空间实测不认 cap_add（面板会显示 `socket failed: operation not permitted`、数据全 0），所以示例里开了 privileged。docker.sock 的 `:ro` 只是文件只读，挡不住 Docker 接口本身的写权限，靠的是程序只发两个读请求（容器列表、容器详情）、没有任何写 Docker 的代码路径；介意的话删掉 sock 那一行，改用 `SERVICE_PORTS` 手动给端口起名。

打开 `http://<NAS 局域网 IP>:18088`，用户名任意、密码填 `PASSWORD`。

> ⚠️ 面板能看到你 NAS 的全部访客记录，**不要把 18088 暴露到公网**。`ADDR` 绑局域网 IP 并设强密码；外网访问请走 VPN。

## 自己构建镜像

把本仓库推到你的 GitHub，Actions 会自动构建 amd64 + arm64 并推到 GHCR（镜像名自动转小写）。也可以本地构建：

```bash
docker build -t nas-guestbook .
```

## 配置

| 环境变量 | 默认 | 说明 |
|---|---|---|
| `ADDR` | `0.0.0.0:18088` | 面板监听地址，建议绑 NAS 局域网 IP |
| `PASSWORD` | 空 | 面板登录密码，强烈建议设置 |
| `MCP_TOKEN` | 空 | MCP 接口 token，不设则 MCP 关闭 |
| `IFACE` | 自动 | 抓包网卡，留空选默认路由网卡 |
| `QB_PORTS` | 空 | qBittorrent BT 监听端口补充，逗号分隔；挂 docker.sock 时自动从容器 `TORRENTING_PORT` 环境变量识别 |
| `NOTIFY_WEBHOOK_URL` | 空 | 通知 Webhook 地址，不设则不发通知 |
| `NOTIFY_TOKEN` | 空 | Webhook 的 Bearer token |
| `NOTIFY_UPLOAD_MB` | `10240` | 每日公网上传通知阈值（MB） |
| `SERVICE_PORTS` | 内置常用端口 | 自定义端口名，如 `8443=酒馆,3000=New API` |
| `MGMT_PORTS` | `21,22,445,3306,5432,6379` | 管理端口尝试统计范围 |
| `RETENTION_MINUTE_DAYS` | `7` | 分钟级明细保留天数 |
| `RETENTION_HOUR_DAYS` | `365` | 小时级汇总保留天数 |
| `RETENTION_DAY_DAYS` | `365` | 天级汇总保留天数 |
| `MAX_DB_MB` | `1024` | 数据库容量上限（MB），超了先删最旧分钟数据，不够再删最旧小时数据 |
| `DATA_DIR` | `/data` | 数据目录（SQLite + 国家库） |
| `DOCKER_SOCK` | `/var/run/docker.sock` | Docker socket 路径，挂了才自动认容器名；文件不存在时该功能自动关闭 |

国家库文件在数据目录的 `ip2region_v4.xdb` / `ip2region_v6.xdb`，程序每 12 小时自动从 [ip2region](https://github.com/lionsoul2014/ip2region) 官方仓库检查并热更新（校验通过才替换，失败保留旧库），不用重启；面板概览显示库更新时间。

## MCP 接口

Streamable HTTP，地址 `http://<NAS 局域网 IP>:18088/mcp`，请求头带 `Authorization: Bearer <MCP_TOKEN>`。只读，无任何写操作。

## 工作原理

容器以 host 网络运行，用 AF_PACKET 抓 NAS 物理网卡的帧，只解析以太网/IP/TCP/UDP 头（不看载荷），按“分钟 × 对端 IP × 本地端口 × 协议 × 类型”聚合进 SQLite，再滚动汇总到小时和天。TCP 用 SYN 方向判断谁主动连入；本地端口命中 qB BT 端口（容器环境变量自动识别或 `QB_PORTS` 手动补充）的算做种对端。

## 许可

MIT。国家数据来自 [ip2region](https://github.com/lionsoul2014/ip2region)（Apache-2.0）。
