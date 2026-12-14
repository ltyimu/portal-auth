# 外置 Portal 认证系统（RADIUS + Portal + 用户管理 + 会话管理）

一套部署在 Linux 上的外置认证系统，同时承担 **RADIUS Server** 与 **Portal Server** 两个角色，
对接华为无线控制器（AC），实现终端接入认证、计费、强制下线、用户管理与会话可视化。

## 一、系统架构

```
                        ┌─────────────────────────────────────────┐
                        │   认证服务器 192.168.4.6                │
   HTTP 重定向          │  ┌───────────────────────────────────┐  │
终端 ────────────────> AC│  │ Web 门户 (Nginx:80 → FastAPI:8000) │  │
   <──────────────────   │  │ Portal V2.0 (发往AC:2000 / 本机:50100)│ │
                        │  │ RADIUS Server                       │  │
                        │  │   认证 UDP 1812 / 计费 UDP 1813     │  │
                        │  │   CoA/Disconnect UDP 3799           │  │
                        │  │ SQLite: 用户 / 会话 / 计费 / 日志    │  │
                        │  └───────────────────────────────────┘  │
                        └─────────────────────────────────────────┘
                              ↑ RADIUS ↑        ↑ Portal V2.0 ↑
                              └────── AC ───────┘
```

**两条认证链路：**
1. **Portal 链路**：用户在门户页输入账号密码 → 本地校验 → Portal V2.0 协议通知 AC 放行
2. **RADIUS 链路**：AC 作为 RADIUS Client 发起 Access-Request → 本系统 Access-Accept/Reject →
   AC 放行后发送 Accounting Start/Interim/Stop → 本系统记录会话与流量

## 二、核心功能

| 模块 | 说明 |
|---|---|
| RADIUS 认证 | Access-Request/Accept/Reject，PAP 密码解密，Authenticator 校验 |
| RADIUS 计费 | Accounting Start / Interim-Update / Stop，记录时长与上下行流量 |
| CoA 强制下线 | Disconnect-Request/ACK（RFC 3579），管理后台一键下线 |
| Portal 认证 | 华为 Portal V2.0 CHAP 挑战-响应，Web 门户重定向 |
| 用户管理 | 增删改查、有效期、并发数限制、限速标记 |
| 会话管理 | 在线终端、认证方式、在线时长、流量统计、强制下线 |
| 认证日志 | Portal/RADIUS/计费/CoA 全量记录，可按动作筛选 |

## 三、部署信息

| 项目 | 值 |
|---|---|
| 服务器 | 192.168.4.6 (Ubuntu 24.04) |
| 应用目录 | /opt/portal-auth |
| 门户地址 | http://192.168.4.6/ |
| 管理后台 | http://192.168.4.6/admin |
| 管理员账号 | admin / admin123 |
| 演示账号 | demo / demo123 |
| systemd 服务 | portal-auth（已设开机自启） |
| RADIUS 端口 | 认证 1812 / 计费 1813 / CoA 3799 (UDP) |

## 四、接入真实华为 AC（必做）

编辑 `/opt/portal-auth/config.ini`：

```ini
[ac]
ip = <AC管理IP>          # 华为 AC 的管理 IP
port = 2000              # AC 上 Portal 协议监听端口（web-auth-server listening-port）
local_port = 50100       # 本系统监听端口，必须等于 AC 侧 web-auth-server 模板下的 port
secret = <Portal密钥>    # 与 AC 侧 Portal 共享密钥一致

[radius]
enabled = True
secret = <RADIUS密钥>    # 与 AC 侧 RADIUS 模板密钥一致
auth_port = 1812
acct_port = 1813
coa_port = 3799
```

改完执行：`systemctl restart portal-auth`

### 华为 AC 侧参考配置（VRP）

```
# RADIUS 认证/计费模板
radius-server template portal_radius
 radius-server authentication <服务器IP> 1812
 radius-server accounting <服务器IP> 1813
 radius-server shared-key cipher <RADIUS密钥>
 radius-server retransmit 2
#
aaa
 authentication-scheme portal_auth
  authentication-mode radius
 accounting-scheme portal_acct
  accounting-mode radius
  accounting realtime 5        # 每5分钟 Interim 更新
 domain default
  authentication-scheme portal_auth
  accounting-scheme portal_acct
  radius-server portal_radius
#
# Portal 配置（外置 Portal，注意 50100 是 AC 向服务器发包的端口）
url-template portal_url
 url http://192.168.4.6/
#
web-auth-server portal
 server-ip 192.168.4.6
 port 50100
 shared-key cipher <Portal密钥>
 source-ip <AC管理IP>
 url-template portal_url
#
portal-access-profile <名称>
 web-auth-server portal direct
#
authentication-profile <名称>
 portal-access-profile <名称>
 authentication-scheme portal_auth
 radius-server portal_radius
 free-rule-template <免认证模板>    # 放行 DNS/DHCP/服务器，否则弹不出页面
```

> 未认证用户的 HTTP 请求重定向到 `http://192.168.4.6/`。若重定向 URL 未携带 `wlanuserip`，
> 服务端会用 Nginx 的 `X-Real-IP` / `X-Forwarded-For` 自动推断终端 IP。

## 五、自测模式（无真实 AC 时）

config.ini 中 `[mock_ac] enabled=True`、`[ac] ip=127.0.0.1`，用 `demo/demo123` 走通 Portal 认证。
RADIUS 可用任意 RADIUS 客户端工具（如 radtest）向 1812 端口发测试请求：
```bash
radtest demo demo123 127.0.0.1 0 radius@2026
```
**生产环境务必关闭模拟 AC**。

## 六、运维命令

```bash
systemctl status portal-auth          # 状态
systemctl restart portal-auth         # 重启
journalctl -u portal-auth -f          # 实时日志
curl http://127.0.0.1/health          # 健康检查（含 radius 状态）
ss -unlp | grep -E '1812|1813|3799|2000|50100'  # 检查 UDP 端口
```

## 七、安全说明

- 管理后台默认密码硬编码在 `app/main.py` 的 `ADMIN_USER`/`ADMIN_PASS`，首次部署后尽快修改
- RADIUS/Portal 共享密钥请使用强随机字符串，与 AC 侧严格一致
- 生产环境建议配置 HTTPS（Nginx + 证书）
- 用户密码以 SHA256+salt 存储

## 八、真实 AC 对接排障记录

本次对接中依次排除了三个问题，现象与根因如下，供后续复用：

| 现象 | 根因 | 修复 |
|---|---|---|
| Portal 页面能弹出，但 `REQ_CHALLENGE` 一直超时 | 服务端监听 UDP 2001，而 AC 配置 `web-auth-server portal / port 50100`，AC 只向 50100 发包，源端口不匹配被静默丢弃 | `local_port = 50100`（发往 AC 仍为 `listening-port` 2000） |
| `REQ_AUTH` 返回 `ErrCode=4` | `ChapPassWord` 属性多带了 1 字节 ChapID（发了 17 字节）。华为 V2.0 规定该属性值仅 **16 字节** MD5 摘要，ChapID 取 **ReqID 低 8 位**由 AC 自行还原 | `ATTR_CHAPPASSWORD` 只发 16 字节摘要 |
| RADIUS 已 `Access-Accept`，Portal 仍 `ErrCode=4`，且 ACK_AUTH 的 TextInfo 显示 "Authentication successful" | Access-Accept 下发了 `Filter-Id = portal-user`，但 AC 上不存在该 ACL，授权阶段失败 | 移除 Filter-Id；需要 ACL 时先在 AC 创建同名 ACL |

验证时的抓包命令：

```bash
tcpdump -i any -nn -s0 -w /tmp/portal.pcap 'udp port 2000 or udp port 50100 or udp port 1812 or udp port 1813'
tcpdump -nn -XX -r /tmp/portal.pcap | head -120
```

正常的成功时序应为：
`REQ_CHALLENGE → ACK_CHALLENGE → REQ_AUTH → (AC 发 RADIUS Access-Request → Access-Accept) → ACK_AUTH(ErrCode=0) → AFF_ACK_AUTH → Accounting Start`

### 自定义跳转按钮

登录页与认证成功页支持后台可配置的自定义按钮（替代原「返回门户」）：
- 后台「系统配置」页填写「自定义按钮名称」和「自定义按钮链接」并保存
- 链接留空则不显示按钮；配置后认证成功会自动跳转到该链接
- 对应 ini 项：`[portal] custom_link_name` / `custom_link_url`

### 认证成功但 10 秒后被踢下线 / 会话列表为空（已修复）

现象：认证成功、RADIUS 计费 Start 连续重传 5 次，10 秒后 AC 发 NTF_LOGOUT + 计费 Stop
（Acct-Terminate-Cause = 10 / NAS Request）把用户踢下线，后台在线数始终为 0。

根因：**Accounting-Response 的验证字算错了**。RFC 2866 规定：

```
Response Authenticator = MD5(Code + ID + Length + RequestAuthenticator + Attributes + Secret)
```

其中 `RequestAuthenticator` 必须是**对应 Accounting-Request 报文头里的 16 字节验证字**，
不能用 16 字节全零。原实现写死全零，AC 校验响应失败 → 丢弃 → 重传 → 10 秒超时判定计费失败 → 主动下线。

修复：
- `radius_protocol.py` 新增 `accounting_response_authenticator(..., request_auth, secret)`
- `radius_server.py` 应答时传入 `pkt["authenticator"]`
- 用真实 AC 报文重放验证：服务端返回值与 RFC 2866 期望完全一致

另：Portal 的 `NTF_LOGOUT` 不再直接把会话标记下线（华为 AC 认证成功后会发同步通知，
用户实际仍在线），会话终态以 RADIUS 计费 Stop 为准。

统计口径：
- `Portal 在线` = 在线且由 Portal 页面登录创建的会话（`auth_method='portal'`）
- `RADIUS 在线` = 在线且已有 AC 计费会话（`acct_session_id` 非空）
- `upsert_accounting` 不再把 Portal 会话覆盖成 radius，否则「Portal 在线」永远为 0

若仍出现被踢，请检查 AC 认证模板是否同时绑定了 `mac-access-profile` 与 `portal-access-profile`。

### 强制下线（会话管理按钮）

双通道：Portal `REQ_LOGOUT`（UDP 2000）+ RADIUS `Disconnect-Request`（UDP 3799）。

- **Portal 通道**：AC 默认即响应，通常瞬时完成（实测 0.04s），单独即可让用户下线。
- **CoA 通道**：华为 AC **默认不接收/响应 RADIUS 授权报文**，需先在 AC 开启，否则 3799 一直超时。

AC 侧开启 CoA/DM（系统视图）：

```
system-view
radius-server authorization server-source ip-address 192.168.3.1
radius-server authorization 192.168.4.6 shared-key cipher <RADIUS密钥>
radius-server authorization port 3799
```

> `server-source` 是 AC 接收授权报文的地址；`authorization` 后面的 IP 是**授权服务器（本机 192.168.4.6）**，
> 不是 AC 自己。密钥需与 `config.ini` 的 `[radius] secret` 一致。

服务端已做的健壮性处理：
- `admin_kick` 的同步 UDP 收发放 `asyncio.to_thread` 执行，不再阻塞事件循环
- Portal 成功后 CoA 转为**后台静默尝试**，接口立即返回（实测 0.03~0.17s）
- 纯 `method=coa` 时 CoA 超时缩短到 2s，并有 4s 兜底
- 前端加 15s AbortController 与失败提示，不会再出现浏览器 timeout
- 本地会话一律立即下线，后台状态与操作保持一致

#### 「点了强制下线但用户还在」排查与修复（2026-12-10）

现象：管理后台点强制下线后，会话列表里用户很快又出现 / 感觉没被踢掉。

从日志取证：每次 kick **实际都成功** —— Portal 回 `ACK_LOGOUT errcode=0`，
AC 在 16ms 后主动发来 `Accounting-Stop (cause=1 User Request)`，
`sessions.status` 也已置 0。因此 **Portal 下线通道本身没有问题**。

真正原因是会话被后续计费报文「复活」：`upsert_accounting` 按 `status=1` 查在线会话，
查不到就 `INSERT` 一条新的在线记录。AC 停止计费有延迟、重传旧 Start/Interim、
或本地重放脚本持续发 Start，都会把刚被踢掉的用户重新插回在线列表，看起来就像「没踢掉」。

修复：

- 新增 `kicked_sessions` 抑制表。管理员强制下线时登记该会话的 `Acct-Session-Id`
  （无则退化为 用户名+IP），有效期 600 秒。
- 携带被踢会话 ID 的 Start 重传 / Interim 一律忽略，不再重建在线记录。
- 只有出现**全新 `Acct-Session-Id` 的 Start** 才判定用户真正重新上线，自动解除抑制；
  用户手动重连不受影响。
- AC 发来 `Accounting-Stop` 时清除抑制记录，逻辑闭合。

端到端验证：上线 → kick → 僵尸 Interim → 旧 Start 重传，均保持离线（0）；
全新 Start 重新上线（1）。

同时修正了 AC 侧用户定位字段：

- Portal `REQ_LOGOUT` 增加 MAC 属性（0x0B），取自 RADIUS `Calling-Station-Id`。
- RADIUS `Disconnect-Request` 的 `Calling-Station-Id` 之前**错填了用户 IP**，
  现改为终端 MAC；并补上 `Acct-Session-Id`（AC 定位用户最可靠的键）。
- `sessions` 表新增 `mac` 列；计费报文未带 MAC 时保留旧值，不被空值覆盖。

> 若终端设备物理上仍不断网（列表已消失但终端还能上网），属于 AC 侧行为，
> 请按上文开启 CoA/DM 授权服务器，并确认 AC 未开启「下线后自动重认证」。

## 门户外观定制（管理后台）

管理后台新增「**门户外观**」页签，终端登录页 `/` 与认证成功页 `/success` 的外观全部可在后台修改，
保存后**立即生效**，无需重启服务。右侧提供手机尺寸的真实预览
（`/?preview=1` 为预览模式，表单不会真正提交认证）。

### 可自定义项

| 分组 | 字段 | 说明 |
|---|---|---|
| 文字内容 | `portal_title` | 门户主标题，同时作为浏览器标题 |
| | `portal_subtitle` | 副标题 / 欢迎语，留空不显示 |
| | `portal_org` | 机构名称，显示在标题下方的胶囊标签 |
| | `portal_notice` | 登录公告，留空不显示 |
| | `portal_footer` | 卡片底部页脚文字 |
| 主题配色 | `portal_theme` | `blue` / `indigo` / `teal` / `purple` / `sunset`，决定渐变与按钮色 |
| 页面图片 | `portal_logo` | Logo 图片，留空显示默认 Wi-Fi 图标 |
| | `portal_bg` | 全屏背景图，留空使用主题渐变 |
| 自定义按钮 | `custom_link_name` / `custom_link_url` | 登录页与成功页的链接按钮，URL 留空则不显示 |

### 图片上传

后台点「上传 Logo / 上传背景图」即可选择本地图片，也可在输入框里直接填写外链 URL。

- 支持 PNG / JPG / WebP / GIF，单张 ≤ 5MB
- 采用 base64 JSON 上传（`POST /admin/api/upload`），**无需 python-multipart 依赖**
- 服务端校验 MIME 与文件头、随机文件名，禁止脚本文件与路径穿越
- 文件落在 `app/static/uploads/`，由匿名路由 `GET /media/<name>` 提供，
  不依赖 Nginx 是否放行 `/static`；同类图片最多保留 8 张
- 点「移除」只清空配置引用，不删除已上传文件

### 对应 `config.ini`

```ini
[portal]
title = WLAN 认证门户
subtitle = 安全、便捷的无线网络接入服务
org = 网络服务中心
notice =
footer = 认证由外置 Portal 系统提供 · 账号安全受保护
theme = blue
logo =
bg =
custom_link_name = 自定义链接
custom_link_url =
```

> 页面采用移动端优先的玻璃拟态设计：输入框字号 16px 避免 iOS 自动缩放，
> 背景图带暗色遮罩保证文字对比度，小屏自动收窄内边距。

## Docker 一键部署（推荐）

把整个项目目录拷到目标 Ubuntu 服务器，用 root 执行：

```bash
cd portal-auth-docker
sudo bash install.sh
```

脚本自动完成：检测/安装 Docker → 内网自动配置镜像加速器 → 迁移旧配置与数据 →
构建镜像 → 启动容器 → 健康检查并输出访问地址。首次部署约 1~2 分钟。

> **切换现有部署时**：默认 `STOP_LEGACY=1` 会停止并禁用旧的 `portal-auth.service`，
> 并在宿主机只有一个 Nginx 站点时停止 Nginx，由容器直接提供 80 端口。
> 若 Nginx 上配置了多个站点，脚本会拒绝自动停止并提示改用 `HTTP_PORT=8080`。
> 设置 `STOP_LEGACY=0` 则不触碰任何现有服务，可配合备用端口做并行验证。

### 端口

| 宿主机 | 容器 | 协议 | 用途 |
|---|---|---|---|
| 80 | 8000 | TCP | 门户与后台 |
| 1812 | 1812 | UDP | RADIUS 认证 |
| 1813 | 1813 | UDP | RADIUS 计费 |
| 3799 | 3799 | UDP | CoA / Disconnect |
| 50100 | 50100 | UDP | Portal 协议（须与 AC 侧 web-auth-server port 一致） |

可用 `HTTP_PORT` / `RADIUS_AUTH_PORT` / `RADIUS_ACCT_PORT` / `RADIUS_COA_PORT` /
`PORTAL_UDP_PORT` 修改宿主机端口（容器内端口固定）。

### 数据卷

默认 `/opt/portal-auth-data/`（容器内 `/data`）：

```
config.ini     AC 参数、密钥、门户外观
portal.db      用户 / 会话 / 日志（SQLite）
uploads/       后台上传的 Logo 与背景图
```

容器重建或镜像升级都不丢数据。`install.sh` 首次部署会优先从 `/opt/portal-auth`
迁移旧 `config.ini`、`data/portal.db` 和已上传图片。改完配置执行
`docker restart portal-auth` 生效。

### 常用命令

```bash
docker logs -f portal-auth
docker restart portal-auth
docker stop portal-auth
docker exec portal-auth cat /data/config.ini
docker rm -f portal-auth && sudo bash install.sh   # 重装
```

### 可选：docker compose

```bash
cp .env.example .env
# 按需编辑 .env
docker compose up -d --build
docker compose logs -f
```

### 环境变量

| 变量 | 默认值 | 说明 |
|---|---|---|
| `PORTAL_ADMIN_USER` / `PORTAL_ADMIN_PASS` | `admin` / `admin123` | 管理后台账号 |
| `DATA_DIR` | `/opt/portal-auth-data` | 数据卷目录 |
| `HTTP_PORT` | `80` | 宿主机 HTTP 端口 |
| `STOP_LEGACY` | `1` | 是否停止旧 systemd 服务与单站点 Nginx |
| `SKIP_BUILD` | `0` | 设为 1 时跳过构建，使用 `docker load` 导入的镜像 |
| `BASE_IMAGE` | `python:3.12-slim` | 基础镜像，可指向内网仓库 |
| `PIP_INDEX_URL` | 阿里云 PyPI | pip 源 |
| `REGISTRY_MIRRORS` | daocloud / 1ms.run | 直连 Docker Hub 失败时自动写入的加速器 |

### 内网 / 离线部署

- 基础镜像默认从 Docker Hub 拉取；不通时 `install.sh` 自动配置国内加速器并重试。
- pip 依赖默认走阿里云 PyPI 镜像，无需访问 pypi.org。
- 完全离线时，在有网机器构建后导出镜像：

```bash
docker save portal-auth:latest -o portal-auth-image.tar
# 目标机器：
docker load -i portal-auth-image.tar
SKIP_BUILD=1 sudo bash install.sh
```

### 镜像特性

- `python:3.12-slim`，依赖单独分层便于缓存；以非 root（uid 1000）运行，所有端口 >1024
- 内置 HEALTHCHECK 探测 `/health`，日志限制 10MB×3 轮转
- `config.ini` / `portal.db` / 上传图片都在数据卷，镜像本身不含密钥
- 原有 systemd 部署方式（`deploy.sh`）继续保留，两种互不冲突但不要同时占用同一端口
