# 微连 ChatP2P — Rust + GPUI 仿微信混合架构聊天与 P2P 打洞传文件应用

一个纯 Rust 实现的仿微信桌面聊天应用：
- **普通文字聊天 & 好友业务** 走中心服务器（**标准 TLS 1.3 加密二进制 TCP**：`rustls` + Ed25519 X.509 证书 + 紧凑二进制编码/按需 Deflate 压缩 + SQLite 持久化 + 离线消息）；
- **文件等高流量资源传输** 自动执行 **STUN 外网地址探测 + UDP 同时打洞 + QUIC (TLS 1.3) 端到端直连**，**零文件字节经过服务器**；
- **严格降级策略**：双方可互相直连时允许高速 P2P 传文件；若处于对称型 NAT / 防火墙阻断或对方离线导致无法直连，则拒绝通过服务器中转文件，仅保留服务器普通聊天消息功能。

---

## 架构概览

```text
                    +------------------------------------------+
                    |              chat-server                 |
                    |  - 加密 TCP (:9000): 注册/登录/好友/文字聊天 |
                    |  - SQLite: 账号/好友关系/离线与历史消息     |
                    |  - P2P 信令转发 (仅交换候选地址与证书指纹)   |
                    |  - UDP STUN (:9001/9002): 外网映射与NAT探测 |
                    +------------+----------------+------------+
                                 |                |
             加密二进制TCP/信令   |                | 加密二进制TCP/信令
              + UDP STUN 探测     |                | + UDP STUN 探测
                                 v                v
          +-------------------------+          +-------------------------+
          |     chat-client (A)     |          |     chat-client (B)     |
          |  GPUI 仿微信桌面端        |          |  GPUI 仿微信桌面端        |
          |  MuxUdpSocket (单UDP口)  |<========>|  MuxUdpSocket (单UDP口)  |
          +-------------------------+          +-------------------------+
                          1. 同时发送 UDP PunchPing / PunchPong 打洞
                          2. 复用同一 UDP 端口建立 QUIC (quinn) + Ed25519 证书指纹固定
                          3. 64KB 分块直连传输文件 + SHA-256 校验（失败则中止，不走服务器）
```

### Workspace 模块划分

| Crate | 职责 |
|---|---|
| `crates/chat-protocol` | 共享领域模型、紧凑二进制协议 (`binary`)、标准 TLS 1.3 加密 TCP 通道 (`secure_tcp`: `tokio-rustls` + 持久化 Ed25519 X.509 证书 + 按需 Deflate 压缩)、UDP STUN/打洞控制帧编解码 |
| `crates/chat-p2p` | 核心 P2P 引擎：`MuxUdpSocket`（单 UDP 端口复用 STUN/打洞与 QUIC）、自签名 Ed25519 X.509 证书与指纹校验器、STUN 候选地址收集、三阶段渐进式 UDP 打洞状态机、QUIC 流式文件传输与单遍 SHA-256 校验 |
| `crates/chat-server` | 原生加密二进制 TCP 聊天与好友服务器、持久化 Ed25519 服务端身份密钥、SQLite 数据持久化、在线状态广播、P2P 信令协调、双端口 UDP STUN 反射服务 |
| `crates/chat-client` | 基于 GPUI (`gpui-kit`) 的仿微信三栏桌面客户端（登录/注册、深灰侧栏、会话/通讯录列表、微信绿/白消息气泡、文件传输卡片与实时进度、原生文件选择器、模拟 NAT 阻断测试开关） |

---

## 核心功能（仿微信业务）

1. **账号与在线状态**
   - 注册新账号（微信号、昵称、PBKDF2-HMAC-SHA256 加盐密码）与登录；
   - 实时同步好友上线 / 离线状态。
2. **微信式好友系统**
   - 按微信号或昵称搜索用户（留空可列出最近注册用户）；
   - 发送带验证附言的好友申请；
   - 「新的朋友」红点提醒，支持「接受 / 拒绝」；
   - 成为好友后自动创建会话并发送欢迎提示。
3. **普通文字聊天（走 TLS 1.3 加密二进制 TCP 服务器）**
   - 标准 TLS 1.3 加密隧道 + 紧凑二进制实时收发、未读红点提醒、SQLite 离线存储与历史记录加载；
   - 客户端连接地址默认 `127.0.0.1:9000`（可选 `host:port#<64位证书指纹>` 锁定服务器身份，也向下兼容识别 `tls://` / `tcp://` / `ws://.../ws` 输入格式）；
   - 支持中文输入法（IME）、`Enter` 发送、`Shift + Enter` 换行。
4. **自动 P2P 打洞传文件（不经过服务器）**
   - 点击聊天工具栏「发送文件 (自动P2P打洞)」选择本地文件，自动通过服务器交换 STUN 外网候选地址、局域网地址及临时 Ed25519 TLS 证书指纹；
   - 双方在同一个 `MuxUdpSocket` 上并发执行 UDP 打洞，成功后直接复用该 NAT 映射建立端到端加密 QUIC 连接；
   - 接收方聊天窗口弹出微信风格文件卡片，显示直连地址与延迟，可点击「接收文件」或「拒绝」；传输完毕自动校验 SHA-256 并支持「打开目录」；
   - 若打洞失败或对方离线，卡片与系统提示明确告知「无法直连，文件传输已中止」，不会回退到服务器中转，普通文字消息继续正常收发。

---

## 快速启动与本地双开测试

### 1. 启动中心服务器（聊天 + 信令 + STUN）

```bash
cargo run -p chat-server
# 默认监听：
#   加密二进制 TCP:   0.0.0.0:9000
#   UDP STUN 主/副:   0.0.0.0:9001 / 9002
#   SQLite 数据文件:  data/chat_server.db
#   服务端身份私钥:   data/chat_server.identity.pkcs8

# 防恶意注册示例：
# 1) 固定邀请口令 + 自定义 IP 限流（默认每 IP 每小时 3 个、每天 8 个，单连接仅允许注册 1 次）
./chat-server --invite-code MY-SECRET-2026 --reg-limit-hour 2 --reg-limit-day 5

# 2) 生成一次性邀请码（用完即失效），并仅允许凭库内一次性邀请码注册
./chat-server --gen-invite 5 --db data/chat_server.db
./chat-server --list-invites --db data/chat_server.db
./chat-server --require-invite --db data/chat_server.db

# 3) 成员全部注册完毕后彻底关闭新注册（老账号仍正常登录）
./chat-server --disable-register --db data/chat_server.db
```

### 2. 双开两个 GPUI 客户端模拟两个好友

终端 1（用户 A）：
```bash
cargo run -p chat-client -- --title "微连 - Alice" --user alice --downloads /tmp/chatp2p_alice
```

终端 2（用户 B）：
```bash
cargo run -p chat-client -- --title "微连 - Bob" --user bob --downloads /tmp/chatp2p_bob
```

### 3. 完整体验步骤

1. 在两个窗口分别切换到 **「注册新账号」**，注册 `alice` 和 `bob` 并登录。
2. 在 Alice 窗口点击列表栏右上角 **`+`**（或切换到通讯录 -> 添加朋友），搜索 `bob` 并点击 **「加为好友」**。
3. 在 Bob 窗口点击左侧 **通讯录**（可见红点）-> **「新的朋友」** -> 点击 **「接受」**。
4. 回到 **聊天** 标签互相发送普通文字消息（走服务器实时送达）。
5. **测试 P2P 打洞直连传文件**：点击聊天输入框上方 **「发送文件 (自动P2P打洞)」** 选择任意文件 -> 自动打洞成功后，Bob 端卡片点击 **「接收文件」** -> 观察直连进度、速率与 SHA-256 校验通过，点击 **「打开目录」** 查看文件。
6. **测试无法直连时的降级行为**：点击任一窗口左下角 **「P2P / 禁直连」** 按钮开启模拟对称型 NAT 阻断（图标变为橙色「禁直连」）-> 再次尝试发送文件或点击「探测直连」，系统会在打洞超时后明确中止文件传输（不经过服务器）；此时继续发送普通文字消息，依然通过服务器正常收发。

---

## 运行自动化测试

```bash
cargo test --workspace -- --nocapture
```

测试覆盖：
- UDP STUN / 打洞控制帧二进制编解码（确保永不与 QUIC 报文首字节 `0x40` 固定位冲突）；
- 纯 Rust 自签名 Ed25519 X.509 证书与 QUIC TLS 1.3 指纹固定校验（正确指纹通过、伪造指纹拒绝）；
- 双节点 `P2pEngine` 同时 UDP 打洞 + 512 KB QUIC 直连文件传输 + SHA-256 完整性校验 + 模拟 NAT 阻断拒绝；
- 端到端全链路测试：真实 `chat-server`（SQLite + 加密二进制 TCP + UDP STUN）+ 好友添加 + 普通聊天 + P2P 打洞直连传文件 + 阻断后仅文字消息可用。

---

## GitHub Actions 跨平台自动打包与发布

工作流配置位于 `.github/workflows/release.yml`：

- **服务器端（Linux）**：`chat-server-linux-x86_64.tar.gz`（Ubuntu 22.04 容器构建，GLIBC ≤ 2.35，静态内嵌 SQLite）
- **客户端（Linux / Windows / macOS 三端自动构建）**：
  - `chat-client-linux-x86_64.tar.gz`（Ubuntu 22.04 容器构建，GLIBC ≤ 2.35，含图标与桌面安装脚本）
  - `chat-client-windows-x86_64.zip`（静态 CRT，免装 VC++ 运行库，内嵌图标）
  - `chat-client-macos-arm64.dmg`（Apple Silicon M 系列芯片，内含 `ChatP2P.app` 与图标；本地亦可用 `./scripts/package-macos.sh` 一键打包）
- **校验文件**：`SHA256SUMS.txt`

### 触发方式
1. **推送版本标签自动全平台发布 Release（`Build & Release`）**：
   ```bash
   git tag v0.1.0
   git push origin v0.1.0
   ```
2. **手动单独构建某一端**：在 GitHub 仓库 **Actions** 左侧栏分别点击并运行：
   - **Build Server (Linux)**（`.github/workflows/build-server-linux.yml`）
   - **Build Client (Linux)**（`.github/workflows/build-client-linux.yml`）
   - **Build Client (Windows)**（`.github/workflows/build-client-windows.yml`）
   - **Build Client (macOS)**（`.github/workflows/build-client-macos.yml`）
3. **手动全量构建**：运行 **Build & Release**，完成后直接下载四端 Artifacts。
