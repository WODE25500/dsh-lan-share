# dsh-lan-share

DeepSeek Harness 的**局域网文件共享**插件 —— 把工作区通过 HTTP 共享到同一局域网：手机 / 平板 / 其他电脑用**浏览器**直接浏览、下载、上传文件，**不需要登录 DSH**。默认使用零依赖 TypeScript 回退实现，也可显式 opt-in 到独立的 Rust HTTP core。

> **和现有方案的区别**：
> - `dsh-lan-gate` / `dsh-plugin-remote-access`：代理整个 DSH **网页**（要登录/批准设备）；
> - `dsh-ssh`：**远程服务器**上的执行与 SFTP；
> - `dsh-webfile`：**S3/FTP** 等远程存储；
> - 本插件：**本机工作区文件的纯局域网 HTTP 共享**——临时传个文件给手机、让同事浏览器拉取产物，开箱即用。

## 注册工具

| 工具 | 功能 |
| --- | --- |
| `lan_share_start` | 启动共享服务器（可指定端口/token/只读模式/子目录），返回访问地址 |
| `lan_share_status` | 查看共享状态（运行中/根目录/只读/URL/token/文件统计） |
| `lan_share_stop` | 停止共享 |

## 快速开始

```
lan_share_start → {
  "ok": true,
  "running": true,
  "port": 3980,
  "root": "F:/work",
  "readOnly": false,
  "urls": ["http://192.168.1.5:3980/?token=9f2c...", "..."],
  "token": "9f2c..."
}
```

手机/其他电脑浏览器打开 `http://192.168.1.5:3980/?token=9f2c...` 即可：

- 📂 浏览目录树（面包屑导航）
- 📄 点击文件名下载
- ✏️ 读写模式：拖拽/点击上传到当前目录、删除文件
- 🛡️ 只读模式：仅浏览 + 下载

## 安全模型

- **token 门禁**：启动时生成随机 token；访问需带 `?token=` 或 `X-Token` 头；无 token 访问首页显示输入框；
- **路径边界**：所有路径解析后必须位于共享根内，`../` 与绝对路径越界拒绝（HTTP 400）；
- **只读模式**：`readOnly: true` 时上传/删除/移动全部拒绝；
- **限流**：每 IP 每分钟默认 120 请求，超限 429；
- **Rust opt-in 上传上限与原子替换**：默认单次 100 MiB；先写同目录临时文件并校验，再原子替换目标，中断/超限不破坏已有文件；
- **敏感文件隐藏**：默认隐藏 `.env`、凭据类（`credentials.yaml`、`.netrc`）、密钥（`*.pem/*.key/*.pfx`）、`node_modules`、`.git` 等；
- **Rust opt-in 内存库保护**：默认隐藏 `.dsh-mem.db` 及其 `-wal`、`-shm`、`-journal` sidecar；
- **监听地址可收紧**：settings 里 `host: 127.0.0.1` 可只让本机代理接入。

### 访问控制（口令 / 到期 / 权限）

除了启动时生成的随机 token（长期 + 最高权限），可额外设置**固定口令**，每个口令独立控制：

| 字段 | 说明 |
| --- | --- |
| `password` | 口令，允许弱口令（不做强度校验） |
| `role` | `read`（仅浏览/下载）或 `write`（最高：可上传/删除/移动） |
| `expiresIn` | 到期：`8h` / `3d` / `2mo` / `long`（缺省=长期） |

在 `lan_share_start` 传入 `passwords`，或用 settings `lan-share.passwords` 预设：

```
lan_share_start → { passwords: [
  { password: "family", role: "read",  expiresIn: "3d" },
  { password: "admin",  role: "write", expiresIn: "long" },
] }
```

浏览器访问时输入对应口令即可（`?password=` 或 `X-Password` 头）。

**免口令全开（明确授权）**：`allowOpenAccess: true`（或 `lan_share_start` 的 `open: true`）时豁免口令门禁——局域网内任何设备免口令访问。默认关闭，仅在明确授权时开启。

## 安装

```yaml
# cordis.yml / dsh.profile 引用
plugins:
  - id: tool-lan-share
    name: 'dsh-lan-share'
```

或本地路径：

```yaml
plugins:
  ./src/index.ts: {}
```

## settings（可选）

命名空间 `lan-share`：

```yaml
lan-share:
  backend: typescript    # typescript（默认回退）| rust（显式 opt-in）
  port: 3980            # 监听端口
  host: 0.0.0.0         # 0.0.0.0=全局域网；127.0.0.1=仅本机
  readOnly: false       # 默认只读模式
  rateLimitPerMin: 120  # 每 IP 限流
  maxUploadBytes: 104857600 # Rust backend 的单次上传上限（字节）
  hideSensitive: true   # 隐藏敏感文件
```

## Opt-in Rust core

Rust backend 将 HTTP 服务、路径 containment、凭据/到期/角色、限流、临时文件、大小限制和原子替换放进
独立的 `dsh-lan-share-core` 可执行文件；TypeScript 只保留参数校验、进程启停、状态和错误转发。
它**不是默认后端**，现有安装仍走 TypeScript fallback。

Rust backend 另外增加了 fail-closed 到期解析、大小写不敏感的隐藏文件策略、`.dsh-mem.db` sidecar
隐藏、100 MiB 默认上传上限、有界流式写入与原子替换。TypeScript 回退的行为保持不变，便于回滚。

```sh
npm run build:rust   # rust-core/target/release/dsh-lan-share-core(.exe)
```

```yaml
lan-share:
  backend: rust
```

也可在单次 `lan_share_start` 调用中传 `backend: "rust"`。安装包默认不携带预编译二进制；若二进制不在
包内 `rust-core/target/release`，用 `DSH_LAN_SHARE_RUST_BIN` 指向它。Rust 进程通过 stdin/stdout
JSON 行协议启动、查询状态和优雅关闭，不监听额外控制端口，也不把口令放在命令行参数中。

完整边界、错误/端口返回约定、二进制定位、回滚步骤及切默认前的 parity gate 见
[docs/rust-core.md](docs/rust-core.md)。

## 开发

```sh
npm install
npm run check   # typecheck + test + build
npm run check:rust  # cargo fmt --check + clippy -D warnings + Rust tests
npm run test:rust-e2e # release build + real JS -> Rust process tests
npm run check:all   # 全部检查
```

- Node 要求：`^22.19.0 || >=24.0.0`。
- Opt-in Rust 需要 Rust 1.85+；默认 TypeScript backend 不需要 Rust 工具链。
- 核心在 `src/lan-share-core.ts`（纯函数 + HTTP 处理，可单测），插件入口 `src/index.ts`。
- Rust core 在 `rust-core/`；进程适配器在 `src/rust-share-process.ts`。
- 测试覆盖：路径越界、token/口令/角色/到期、敏感文件与 sidecar、列表/下载/上传/删除/移动、只读模式、超限 413、中断清理、原子替换、软链/junction 与跨盘路径。

## 许可

MIT
