# 依赖漏洞整改报告（2026-12-06）

分支：`chore/deps-security-p0`（基于 `origin/main` 97e8c47），PR：[SaharaLabsAI/x-function#3](https://github.com/SaharaLabsAI/x-function/pull/3)。

## 1. 范围

| 子项目 | 类型 | 锁文件 | 本次处理 |
|---|---|---|---|
| `serverless/frontend` | npm（yarn 4.1.1，`packageManager` 字段 + Dockerfile 均使用 yarn） | `yarn.lock`（实际使用）、`pnpm-lock.yaml`（过时，见 §5） | 修复 |
| `verifiable` | Cargo 工作区（hypervisor / cli / attest / tests） | `Cargo.lock`（已提交） | 修复 |
| `verifiable/binaries/apps/examples/hello` | 独立 crate（wasm32-wasip2） | `Cargo.lock`（已提交） | 扫描 0 漏洞，未改 |
| `policy` | Cargo 工作区（hypervisor / attest） | **未提交**（`.gitignore` 忽略了 `Cargo.lock`） | 现场解析后扫描，见 §4 |
| `serverless/backend` | Maven（Spring Boot） | — | 不在本次 npm / Rust 范围，未扫描 |

工具：`yarn npm audit --all --recursive`（`--environment production` / `development` 分开），`cargo audit` 0.23.0（RustSec 库，2026-12-06）。
Rust 的严重级别按公告里的 CVSS 计算（≥9 严重，≥7 高危）；RustSec 有不少公告不带 CVSS，单列为"未评级"。
Rust 的生产 / 开发划分：从 hypervisor、cli、attest 出发沿 normal + build 依赖能到达的算生产，其余（`tests` crate、dev-dependencies）算开发。
npm 计数口径是"包版本 × 公告"，不含 deprecation 提示。

## 2. 前后对比

### npm（serverless/frontend）

| | 严重 | 高危 | 中危 | 低危 | 合计 |
|---|---|---|---|---|---|
| 生产 修复前 | 6 | 101 | 113 | 9 | 229 |
| 生产 修复后 | **0** | **21** | 11 | 0 | 32 |
| 开发 修复前 | 1 | 31 | 14 | 0 | 46 |
| 开发 修复后 | **0** | **0** | 2 | 0 | 2 |
| 其中直接依赖（生产）修复前 | 4 | 28 | | | |
| 其中直接依赖（生产）修复后 | **0** | **0** | | | |

### Rust

| | 严重 | 高危 | 中危 | 低危 | 未评级 | 合计 |
|---|---|---|---|---|---|---|
| verifiable 生产 修复前 | 7 | 11 | 22 | 12 | 46 | 98 |
| verifiable 生产 修复后 | **0** | **0** | 1 | 1 | 12 | 14 |
| verifiable 开发 修复前 | 0 | 0 | 1 | 0 | 3 | 4 |
| verifiable 开发 修复后 | 0 | 0 | 0 | 0 | 1 | 1 |
| policy（现场解析，未改） | 0 | 0 | 0 | 0 | 1 | 1 |
| hello example | 0 | 0 | 0 | 0 | 0 | 0 |

另外 `cargo audit` 的 unsound 警告从 22 条降到 6 条，yanked 的 `keccak 0.1.5` 已换掉。

## 3. 改了什么

### npm（`package.json`、`yarn.lock`）

直接依赖：

| 包 | 修复前 | 修复后 | 说明 |
|---|---|---|---|
| `next` | 15.5.3 | 15.5.29 | 同一小版本线，修掉 4 个严重（含 RSC/Image Optimization RCE）和 14 个高危 |
| `eslint-config-next`（dev） | 15.5.3 | 15.5.29 | 与 next 保持一致 |
| `axios` | ^1.13.2 → 1.13.2 | ^1.20.0 → 1.22.0 | 1.x 小版本，13 个高危 |
| `lodash` | ^4.17.21 → 4.17.21 | ^4.17.23 → 4.18.1 | `_.template` 代码注入 |

传递依赖（`yarn up -R`，都在上游声明的版本范围内）：brace-expansion、cross-spawn（7.1.x）、defu、fast-uri、form-data、glob、h3、hono、ip-address、js-yaml、minimatch、nanoid、picomatch、preact、sharp（0.35，next 15.5.29 已允许）、socket.io-parser、source-map-js、tar（7.5.24）、ws（7.x / 8.x）、zod 4.x、flatted、ajv、bn.js、@humanfs/node。

`resolutions`（上游把版本写死，只能覆盖）：

| 覆盖 | 原因 | 风险评估 |
|---|---|---|
| `postcss@npm:8.4.31` → `^8.5.18` | next 15.5.29 写死 postcss 8.4.31 | 同大版本，仅构建期使用；构建通过 |
| `ws@npm:~8.17.1` / `8.18.0` / `8.18.3` → `^8.23.0` | engine.io-client、viem 写死 ws 版本 | 同大版本；浏览器端用原生 WebSocket，ws 只在 Node 下生效 |
| `js-cookie@npm:^2.2.1` → `^3.0.6` | react-use 依赖 js-cookie 2.x，没有 2.x 修复版 | 跨大版本，但 `src/` 里没有引用 react-use（见 §5），get/set/remove API 在 v3 兼容 |

### Rust（`verifiable/Cargo.toml`、`verifiable/Cargo.lock`）

| crate | 修复前 | 修复后 | 说明 |
|---|---|---|---|
| `wasmtime` / `wasmtime-wasi` | 38.0.4 | **36.0.24（LTS）** | 修掉全部 6 个严重 + 6 个高危（含多个沙箱逃逸）。见下方说明 |
| `quick-xml` | 0.38.4 | 0.41.0 | 2 个高危（DoS），能修复的最小版本 |
| `cap-primitives` 等 cap-* | 3.4.5 | 3.4.6 | 随 wasmtime 36.0.24，严重级沙箱逃逸 |
| `quinn-proto` | 0.11.13 | 0.11.19 | 3 个高危；连带 portable-atomic、fastbloom、rustls-platform-verifier 0.7 |
| `rustls` | 0.23.35 | 0.23.48 | |
| `rustls-webpki` | 0.103.8 | 0.103.17 | |
| `openssl` | 0.10.75 | 0.10.82 | 8 条内存安全公告 |
| `time` / `url` / `bytes` / `h2`(0.4) / `cookie` / `crossbeam-epoch` / `quinn-udp` / `rkyv`(0.7.46) / `ruint` / `webpki-roots`(1.x) / `webpki-root-certs` / `zstd*` | — | patch / minor | 都在原有 semver 范围内（`cargo update -p` 定向更新） |
| `anyhow` / `rustix` / `event-listener` / `rand` 0.8 / 0.9 / `keccak` / `pin-project-lite` | — | patch | 处理 unsound / yanked 警告 |

**为什么 wasmtime 用 36 而不是更新的版本**：`rust-toolchain` 固定在 Rust 1.91.1。所有公告都有修复的版本线只有 36.0.24+（LTS）、48.0.11+（LTS）、50.0.4+ 和 51.0.1+。48 及以上需要 Rust ≥ 1.95；在 1.91 下 cargo 能解析到的最高版本是 43.0.2，修不全。36.0.24 不需要改工具链，代码也一行没动就编译通过。hypervisor 的 `/execute/wasm` 接口执行用户提交的 wasm，所以这批沙箱逃逸公告和这个服务直接相关，优先修。

没有用整体 `cargo update`，git 依赖（x402-rs、rig、dcap-rs、a2a-rs）也没有拉新提交。

## 4. 还剩什么，为什么

### npm 生产（剩 21 个高危，0 个严重）

| 包 | 数量 | 来源 | 为什么没修 |
|---|---|---|---|
| `tar` 7.5.24 | 19 高危 + 1 中危 | yarn 给带 `binding.gyp` 的包（bufferutil、utf-8-validate、keccak）自动加的 `node-gyp`，只在安装时编译原生模块 | 修复版只有 tar 8，要求 Node ≥ 22；Dockerfile 用 `node:20.12.0`。最新的 node-gyp 13.1.0 自己也还依赖 tar ^7。不进入前端产物 |
| `zod` 3.22.4 / 3.25.76 | 1 高危 | `x402-fetch` 0.7、`@reown/appkit-wallet`（写死 3.22.4） | 3.x 没有修复版，要等 x402-fetch 1.x / reown 升级（跨大版本） |
| `decode-uri-component` 0.2.2 | 1 高危 + 1 中危 | `@walletconnect/utils` → `query-string` 7.1.3（写死） | 修复版 0.5.x 只提供 ESM，query-string 7 用 CommonJS 的 `require`，强制覆盖会坏。要等 WalletConnect / RainbowKit 升级 |

剩余中危：glob 10 / minimatch 9（cacache，需要大版本）、i18next（需 26.x，大版本）、stream-json（jayson）、uuid 8 / 9（MetaMask SDK）、ajv 8（commitlint）。

### Rust verifiable（0 严重 / 0 高危；剩 1 中危、1 低危、13 未评级）

全部来自老依赖链，修复需要上游先升级：

| 公告 | 来源链 |
|---|---|
| `curve25519-dalek` 3.2 / 4.1、`ed25519-dalek` 1.0 | `solana-client` 2.3 ← `x402-reqwest` / `x402-rs`（SeaSailors fork，`chore-compile` 分支） |
| `rustls` 0.21、`rustls-webpki` 0.101、`webpki-roots` 0.24 / 0.25、`h2` 0.3 | `reqwest` 0.11 / `tungstenite` 0.20 ← `a2a-rs`（rev b2d8dbf）和 `solana-pubsub-client` |
| `crypto-bigint` 0.5.5 | `k256` 0.13（需要 0.14，大版本，alloy 也依赖） |
| `rkyv` 0.7.46 | 需要 0.8（大版本），由间接依赖引入 |

其中 rustls-webpki 0.101 那几条（名称约束、不可信中间证书）虽然没有 CVSS，但实际值得关注。

### policy 工作区

`Cargo.lock` 被 `.gitignore` 忽略、没有提交，所以每次构建都会解析到当时最新的兼容版本。今天现场解析只剩 `crypto-bigint` 0.5.5（同上）。本次没有改 policy 的任何文件。

## 5. 需要人来决定的事

1. **wasmtime 长期方案**：现在用 36.0.24 LTS（Wasmtime 的 LTS 版本支持 24 个月，36 预计维护到 2027 年 8 月左右）。另一个方案是把 `rust-toolchain` 从 1.91.1 升到 ≥ 1.95，然后用 48 LTS（维护期更长）。38 → 48 的 API 变化需要另做评估。
2. **删除 `serverless/frontend/pnpm-lock.yaml`**：项目实际只用 yarn（`packageManager: yarn@4.1.1`，Dockerfile 只复制 `yarn.lock`，Corepack 下 pnpm 会拒绝运行），这个文件停在 next 15.5.3 / axios 1.13.2，会让扫描器一直报已经修掉的漏洞。删除单独放在一个 commit 里，不同意可以直接丢掉这个 commit。
3. **前端 Docker 基础镜像 `node:20.12.0`**：Node 20 已于 2026-04 停止维护，也挡住了 tar 8。建议升到 Node 22 / 24 LTS。另外 `next.config.ts` 设置了 `output: "export"`，而 Dockerfile 的 `CMD ["yarn", "start"]`（`next start`）在这个配置下不能工作。这一点是从配置推断的，没有实际构建镜像验证，请确认线上实际怎么部署。
4. **跨大版本升级**（剩余高危都卡在这里）：x402-fetch 0.7 → 1.x（去掉 zod 3），wagmi 2 → 3 + RainbowKit / WalletConnect（去掉 query-string 7 / decode-uri-component），i18next 24 → 26+。
5. **Rust 的 fork 依赖**：`SeaSailors/x402-rs`（solana-client 2.3）和 `emillindfors/a2a-rs`（reqwest 0.11）需要上游或 fork 维护者升级，剩下的 Rust 公告才能清掉。
6. **`react-use` 似乎没用到**：`src/` 里没有任何引用。如果确认不需要，删掉它就可以去掉 js-cookie 的 resolution。
7. **policy 是否提交 `Cargo.lock`**：二进制项目一般建议提交，以保证可复现构建和可审计。
8. **Maven 后端**（`serverless/backend`）不在本次范围，还没有扫描。

## 6. 验证

| 子项目 | 检查 | 修复前 | 修复后 |
|---|---|---|---|
| frontend | `yarn install --immutable` | 通过 | 通过 |
| frontend | `yarn lint` | 0 错误 / 2 警告 | 0 错误 / 2 警告（相同） |
| frontend | `tsc --noEmit` | 通过 | 通过 |
| frontend | `yarn build`（静态导出） | 通过 | 通过；两条 `indexedDB is not defined` 是 WalletConnect 在预渲染时的已有输出，修复前就有 |
| frontend | 浏览器冒烟（本地静态服务 `out/`） | — | 首页渲染正常，"Connect Wallet" 弹窗正常，控制台无报错 |
| verifiable | `cargo build --workspace --all-targets` | 通过，0 警告 | 通过，0 警告，**无代码改动** |
| verifiable | `cargo test --workspace --no-fail-fast` | 5 通过 / 4 失败 | 5 通过 / 4 失败（同样 4 个） |

4 个失败都是环境依赖，修复前后一致：两个 arxiv agent 测试需要 LLM 服务，Python policy 测试需要本地 Python 运行环境，`tests/x402_execute_wasm` 需要本地 3000 端口有服务。关键的 `test_api_execute_wasm`（用 wasmtime 实际执行 hello.wasm 并校验输出）在 36.0.24 上通过。

quick-xml 0.38 → 0.41：arxiv 解析没有离线测试，我临时写了一个测试，在新旧两个版本上用同一段 Atom XML 跑过，结果完全一致。这个测试没有提交。

## 7. 版本落后最多的依赖（没有已知漏洞，本次不改，只列出）

| # | 依赖 | 当前 | 最新 |
|---|---|---|---|
| 1 | `wasmtime` / `wasmtime-wasi`（Rust） | 36.0.24 | 51.0.1 |
| 2 | `@types/node`（npm dev） | 20.19.24 | 26.6.11 |
| 3 | `i18next`（npm） | 24.2.3 | 27.2.11（另有 1 个中危，需 ≥ 26.3.4） |
| 4 | `react-i18next`（npm） | 15.7.4 | 18.0.3 |
| 5 | `framer-motion`（npm） | 12.23.24 | 15.0.1 |
| 6 | `axum-test`（Rust dev） | 18.x | 21.1.0 |
| 7 | `typescript`（npm dev） | 5.9.3 | 7.0.2 |
| 8 | `alloy`（Rust） | 1.1.1 | 2.7.0 |
| 9 | `x402-fetch`（npm） | 0.7.0 | 1.2.0 |
| 10 | `wagmi`（npm） | 2.19.2 | 3.7.12 |

另外落后一个大版本的还有：next 16、eslint 10、lucide-react 1.x、react-resizable-panels 4、@tsparticles/* 4、@commitlint/* 21、toml 1.x（Rust）、reqwest 0.13（Rust）、k256 0.14（Rust）。

## 8. 顺带发现的问题（与依赖无关，本次未改）

- hypervisor 执行用户提交的 wasm 时没有设置 fuel / epoch 中断和内存上限，恶意 wasm 可以长时间占用 CPU 或内存。建议加 `Config::consume_fuel` 或 epoch interruption，以及 `StoreLimits`。
- `agent/arxiv/tool.rs` 的 XML 解析遇到实体（如 `&amp;`）时，标题只保留实体后面的部分（例如 "Attention &amp; Transformers" 解析成 "Transformers"）。quick-xml 0.38 上就是这样，不是升级引入的。
