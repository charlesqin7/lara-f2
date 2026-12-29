# StatusBarLive：SpringBoard 驻留状态栏实时刷新（实验）

这是基于 `Ping-2o/lara-f2` 的 **v2.0.4-terminus** 标签（`57f0b45`）的第一阶段实现：

```text
lara-f2 App
  Run Exploit → Initialize System → Initialize RemoteCall
  → 把 StatusBarLive-<hash>.dylib / StatusBarLive.json 写入 SpringBoard 可读路径
  → 通过共享 SpringBoard RemoteCall 会话调用 dlopen()
  → 可以退出 lara

SpringBoard 进程内
  StatusBarLive-<hash>.dylib
  → 配置监视 timer（2 秒）：读取 StatusBarLive.json
  → 采样 timer（启用时 1 秒）：本地采集电池温度 / 空闲 RAM / 网络计数
  → 直接更新自己的 UIKit overlay，不需要 lara 存活
```

> ⚠️ 这是实验性代码。**已通过 GitHub Actions `macos-26-intel` 完成编译和 IPA 打包（Xcode 26.6 / iPhoneOS 26.5 SDK），但尚未在真机上运行或验证。** 本地开发环境是 Windows，没有 Apple 工具链或设备连接；下面涉及设备行为的内容仍是待验证项。

---

## 1. 当前实现状态

### 1.1 `StatusBarLive-<hash>.dylib`

- 模式：
  - `probe`：不创建 UI，启用时每秒写一行心跳到 `StatusBarLive.log`；
  - `statbar`：在状态栏**下方**显示悬浮 pill，内容为电池温度（默认 °C）+ 空闲 RAM，默认 2 秒刷新；
  - `nsbar`：在状态栏下方显示下载/上传速率，默认 1 秒刷新。
- 配置热加载：每 2 秒检查同目录 `StatusBarLive.json` 的 inode / mtime / size，变化后重新读取。
- 身份隔离：dylib 计算自身文件内容的 SHA-256，并与配置里的 `dylib` 字段比较。缺少该字段或哈希不匹配的实例一律停用（fail closed）；哈希不匹配的旧实例会隐藏 overlay 并取消采样 timer，不会与新版本争抢显示。
- 停止语义：`Stop / Hide` 把配置写成 `enabled: false`。实例隐藏 overlay、取消采样 timer、停止心跳日志；**2 秒配置监视器仍会运行**，因为卸载已加载的 Mach-O 镜像需要 respring。
- 空值安全：IOKit / `host_statistics64` / `getifaddrs` 失败时显示 `--`；所有 UIKit 操作都在主线程。
- 日志轮转：`StatusBarLive.log` 超过约 512 KB 时重开截断。
- 网络统计：只累计 `en*`（Wi-Fi）和 `pdp_ip*`（蜂窝）且 `IFF_UP` 的接口，避免 VPN 的 `utun`/`ipsec` 等虚拟层重复计数；对 32 位 `if_data` 计数器按接口做回绕安全差分，并把中段计数骤降按接口重置处理（避免虚假 GB 级尖峰）；重新进入 nsbar 时清空静态基线。该“回绕 vs 重置”判定是启发式，在高速流量且 refresh 较大时仍可能有一次偏差；默认 nsbar 1 秒刷新可降低概率。
- 场景适配：监听 scene 激活/停用/断开通知以及 `UIApplicationDidBecomeActiveNotification`，发现新的前台活跃 `UIWindowScene` 时重建窗口；窗口层级为 `UIWindowLevelStatusBar - 1`（低于系统状态栏，也低于 Alert），pill 放在状态栏下方，避免盖住时钟/电量。

### 1.2 lara 端

- `lara/classes/StatusBarLiveInstaller.{h,m}`：
  - 使用**共享** `CHRemote` SpringBoard 会话（`ch_remote_get_session()`），并校验 session 非空、未损坏、目标存活、目标名确为 `SpringBoard`；
  - 安装、停止、读取日志都包在 `ch_remote_begin_operation()` / `ch_remote_end_operation()` 里，生命周期切换 / Destroy Remotecall 会等待整个操作；
  - 三个公开入口额外用互斥锁串行化；每个 RPC/内存读写包装前都会重新确认共享 session 仍是本次校验过的 SpringBoard 对象，降低其他功能中途直接 `ch_remote_set_session()` 的风险；
  - dylib 以内容哈希命名 `StatusBarLive-<sha256>.dylib`，**不覆盖可能已被 dlopen 映射的路径**；
  - 首次安装后使用 `dlopen(path, RTLD_NOW | RTLD_NOLOAD)` 判断是否已加载；同一份二进制重复安装只原子更新配置，不重复加载；
  - 对已存在或刚写入的 dylib，会再通过 SpringBoard 读取并校验大小与 SHA-256 后才 `dlopen`；已加载镜像校验失败时拒绝覆盖并提示 respring；
  - 新/旧版本切换时，新二进制写入新路径，旧实例通过配置 `dylib` 字段自行停用；安装成功且所有候选目录都经 `realpath` 规范化时，还会把其他候选目录中已有配置改为 disabled，防止跨目录残留旧实例；
  - dylib 和配置都通过 SpringBoard 内的“临时文件 → `fsync` → `close` → `rename`”原子写入，临时文件使用 `O_CREAT | O_EXCL | O_NOFOLLOW`；
  - 候选目录为 SpringBoard 的 `TMPDIR`，以及 `/var/tmp` 回退；不再使用 `/private/var/tmp`（与 `/var/tmp` 是同一目录，经 `realpath` 去重）或 `/tmp`；
  - `dlopen` 失败时远程调用 `dlerror()` 返回实际错误；`dlerror()` / `TMPDIR` 读取失败不会被当成有效字符串；
  - 提供 `StatusBarLiveReadLogTail`，在 SpringBoard 内 `open/lseek/read` 日志尾部（最多 4096 字节）并回传，不依赖 Filza/Files 访问 SpringBoard 容器。
- `lara/views/app/StatusBarLiveSection.swift`：
  - 模式选择、`Install / Apply Mode`、`Stop / Hide StatusBarLive`、`Read Log Tail`；
  - 显示安装结果、dylib / config / log 路径；日志尾部在滚动文本区显示；
  - 记住上次选择的模式和 log 路径（`@AppStorage`），重开 lara 后仍可读取日志。
- 构建：
  - `scripts/build_statusbarlive.sh`：用 `xcrun --sdk iphoneos clang` 构建独立 arm64e dylib，ad-hoc `codesign`，并打印 `codesign --verify`、SHA-256、`otool -L`；
  - `scripts/build_ipa.sh`：构建 dylib 并复制到 `Payload/lara.app/Frameworks/StatusBarLive.dylib`（与上游其他嵌入 dylib 的目录一致，便于侧载工具递归重签）；
  - `.github/workflows/statusbarlive.yml`：`macos-26-intel` runner；向 `statusbar-live-v2.0.4` 分支推送时自动触发，也支持手动 `workflow_dispatch`，上传 IPA、dylib、构建日志。

### 1.3 尚未实现 / 仍有限制

- 完整的 StatBar / NSBar / NiceBar Lite 设置页和全部布局参数；
- NiceBar Lite 多 slot 实时数据（目前是 StatBar / NSBar 两个简化 pill）；
- 息屏/锁屏期间暂停采样 timer（启用状态下数据 timer 仍会运行，可能影响少量电量）；
- 在切换 App、锁屏/解锁、Control Center、通知等场景下 pill 是否始终可见，需要 iOS 27 真机验证；
- AMFI / 代码签名绕过（PoC 必须先验证）；
- 真正卸载已加载的 dylib（当前只能隐藏/停止，respring 后镜像消失）。

---

## 2. 构建

需要 macOS + Xcode（带 iOS SDK，上游使用 Xcode latest-stable / macOS 26 runner）+ `ldid`（lara IPA 打包用）+ `xcpretty`。

```bash
cd lara-f2-terminus-2.0.4
./scripts/build_ipa.sh
```

产物：

- `build/lara.ipa`（内含 `Payload/lara.app/Frameworks/StatusBarLive.dylib`）
- `build/StatusBarLive.dylib`（用于检查/单独调试）

也可以使用 GitHub Actions 的 **statusbarlive-build** workflow（runner 为 `macos-26-intel`）。向 `statusbar-live-v2.0.4` 分支推送会自动触发，也可以手动 `workflow_dispatch`。上传：

- `lara-StatusBarLive.ipa`
- `StatusBarLive.dylib`
- `xcodebuild.log`

### 2.1 先单独验证 dylib

在完整 IPA 构建前，建议先运行：

```bash
./scripts/build_statusbarlive.sh
file build/StatusBarLive.dylib
otool -L build/StatusBarLive.dylib
codesign -dv --verbose=4 build/StatusBarLive.dylib
codesign --verify --strict --verbose=2 build/StatusBarLive.dylib
```

确认架构包含 arm64e、依赖只有系统框架、签名状态符合预期。

### 2.2 签名说明（重要）

`build_statusbarlive.sh` 默认对 dylib 做 ad-hoc 签名（`codesign --sign -`）。也可以用环境变量指定身份：

```bash
STATUSBARLIVE_SIGN_IDENTITY="Apple Development: ..." ./scripts/build_ipa.sh
```

注意：

- `build_ipa.sh` 产出的是未最终签名的 IPA，`ldid` 只签 lara 主程序，不负责重签 `Frameworks/StatusBarLive.dylib`；
- 已把 dylib 放进 `Frameworks/`，但 AltStore / SideStore / Sideloadly 等工具是否递归重签其中的 flat dylib，仍取决于工具版本和配置；
- 如果最终侧载产物里的 dylib 仍是 ad-hoc 签名，SpringBoard 的 AMFI 可能拒绝 `dlopen`；
- 在设备验证前，请检查最终安装包/安装后的签名身份，不要把“dlopen 报代码签名错误”和“RemoteCall/装载逻辑失败”混为一类。

检查打包产物：

```bash
unzip -l build/lara.ipa | grep StatusBarLive
```

若使用侧载工具重签，请在工具设置中确认会递归重签 embedded dylibs；否则需要手动把 dylib 纳入重签流程。

---

## 3. 真机测试（PoC-0，最先做）

1. 安装构建/重签后的 IPA。
2. 打开 lara，完成：
   - **Run Exploit**
   - **Initialize System**（按上游流程）
   - **Initialize RemoteCall** → SpringBoard，确认 `rcready`。
3. 滚动到 **StatusBarLive (experimental)**。
4. 先选 **Probe (dlopen + 1 Hz heartbeat)**，点 **Install / Apply Mode**。
5. 检查结果：
   - 成功：`OK: StatusBarLive loaded in SpringBoard (probe)`，并给出 `dylib:`、`config:`、`log:` 路径；
   - 失败：复制完整 `ERR:` 文本，尤其是 `dlopen:` 后面的 `dlerror`。
6. 等 3–5 秒，点 **Read Log Tail**，应能看到：
   ```text
   [2026-12-29 18:00:01] [SBL] loaded pid=... hash=... config=...
   [2026-12-29 18:00:01] [SBL] config mode=probe enabled=1 refresh=1.0 celsius=1 identityMatch=1
   [2026-12-29 18:00:02] [probe] tick=1
   [2026-12-29 18:00:03] [probe] tick=2
   ```
7. 离开 lara（回桌面/切到别的 App），等 30–60 秒后回来，再次点 **Read Log Tail**，确认日志继续增长。
8. 在 App Switcher 中划掉 lara，重新打开（如需要重新执行 Run Exploit / RemoteCall），再次读取日志。若仍在增长，说明 **SpringBoard 驻留定时器成立**（但视觉 overlay 是否跨 App 可见仍需单独验证）。
9. 再测试：
   - 同一二进制重复 Install：应返回 `OK: StatusBarLive was already loaded; config updated (...)`，不重复 dlopen；
   - `StatBar`：应显示类似 `35.2°C · 2.15GB` 的 pill；
   - `NSBar`：应显示类似 `D:1.20M/s U:0.20M/s` 的 pill；
   - 切换 App、锁屏再解锁、旋转屏幕，观察 pill 是否仍可见、数字是否更新；
   - `Stop / Hide`：overlay 消失，日志不再有新的 probe tick（配置监视器仍保留）；
   - respring 后：dylib/overlay 消失；文件仍在，可重新安装。

建议先只装 Probe，**不要一上来就装 live 模式**：Probe 的失败只影响日志，live 模式失败可能影响 SpringBoard UI。

---

## 4. 日志、路径与配置

安装器依次尝试：

1. SpringBoard 进程的 `TMPDIR`
2. `/var/tmp`

`/private/var/tmp` 与 `/var/tmp` 是同一目录，安装器会用 SpringBoard 内的 `realpath` 规范化并去重，不会把同一文件当两个候选重复处理。

成功目录中会放置：

- `StatusBarLive-<sha256>.dylib`
- `StatusBarLive.json`
- `StatusBarLive.log`（dylib 启动后创建/轮转）

`StatusBarLive.json` 示例：

```json
{
  "enabled": true,
  "mode": "statbar",
  "refresh": 2.0,
  "celsius": true,
  "dylib": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
}
```

- `dylib`：dylib 自身文件内容的 SHA-256（必填）；缺失或不匹配的实例会停用自己。
- `mode`：`probe`、`statbar`、`nsbar`。
- `refresh` 限制在 1.0–30.0 秒，数据 timer 固定 1 秒，采样按 `round(refresh)` 个 tick 执行。
- 配置监视器每 2 秒读一次；配置变化最多约 2 秒生效（不需要重新 dlopen）。
- 安装器先 dlopen，再原子写配置；首次加载的 dylib 会先处于 disabled，配置写入后自动启用。
- 旧版本的 dylib 文件会保留在目录中（不删除、不覆盖）；配置里的 `dylib` 字段只允许当前哈希的实例活动，旧实例会自动停用。安装成功后还会尝试禁用其他候选目录中的旧配置（要求所有候选目录均成功 `realpath`）。respring 后旧镜像不再加载。

`Read Log Tail` 只读取 `StatusBarLive.log` 最后 4096 字节；日志按约 512 KB 轮转。

---

## 5. 失败排查

| 现象 | 含义 / 下一步 |
|---|---|
| `ERR: RemoteCall session is not initialized` | 先完成 Run Exploit → Initialize System → Initialize RemoteCall |
| `ERR: RemoteCall session is broken` / `target is not alive` / `targets ... not SpringBoard` | 会话已损坏或目标不是 SpringBoard；respring 后重新初始化 |
| `ERR: RemoteCall is draining or suspended` | lara 正在后台切换/清理；回到前台稳定后再点 |
| `ERR: StatusBarLive.dylib is not bundled in this build` | 构建时没运行 `scripts/build_statusbarlive.sh`，或 IPA 没打包进 dylib；重跑 `scripts/build_ipa.sh` |
| `... dlopen: ... code signature ...` / AMFI 相关 | **关键门槛失败**：SpringBoard 不接受这个 dylib 的签名。先确认最终侧载产物里的 dylib 已被重签；仍失败则需要另行研究签名/trustcache/TweakCore 注入，不要先调 UI |
| `...dlopen: ...` / 结果里出现 `size mismatch`、`content hash mismatch`、`verify ...` | 同名文件损坏或被替换。未加载的路径会被原子重写并重新校验；若提示 `already-loaded dylib failed verification`，说明已加载镜像与磁盘内容不一致，需 respring 后再安装 |
| `OK` 但 `Read Log Tail` 为空 | 再等 2–3 秒；首次加载在配置写入后最多约 2 秒才启用；检查日志是否有 `config file missing` / `parse failed` / `identityMatch=0` |
| 日志有 `[probe] tick` 但 live pill 不可见 | timer 正常；问题在 UIWindow/UIWindowScene/WindowLevel。记录场景切换、锁屏、Control Center 下的行为，先不要宣称跨 App 可见 |
| 结果 `OK` 但没有 `[statbar]`/`[nsbar]` tick | 检查日志 `[SBL] config ... identityMatch=...` 和 `mode`；确认写入 config 的哈希与 dylib 文件一致 |
| 安装后立即 respring/崩溃 | 停止在该模式继续测试；respring 后 dylib 消失。保留 `xcodebuild.log`、应用日志与该 dylib 的哈希/签名信息 |

---

## 6. 代码结构

新增/修改文件：

```text
StatusBarLive/StatusBarLive.m                     # 独立 arm64e dylib 源码
scripts/build_statusbarlive.sh                    # 构建 + 签名 + 验证 dylib
scripts/build_ipa.sh                             # 构建 dylib 并打包进 lara.app
lara/classes/StatusBarLiveInstaller.h/.m          # 共享会话 + 原子 staging + dlopen + 日志回读
lara/views/app/StatusBarLiveSection.swift         # 安装/停止/读日志 UI
lara/views/app/ContentView.swift                  # 加入 StatusBarLiveSection()
lara/lara-Bridging-Header.h                       # 引入 StatusBarLiveInstaller.h
.github/workflows/statusbarlive.yml               # macos-26-intel CI 构建 IPA + dylib
STATUSBARLIVE.md                                  # 本文件
```

实现参考：

- lara-f2 现有状态栏数据采集与布局思路：`lara/classes/cyanide_status/statbar.m`、`nsbar.m`、`nicebarlite.m`；
- 共享会话与操作门控：`lara/classes/cyanide_home/CHRemote.h` / `CHRemote.m`；
- 现有 RemoteCall API：`lara/kexploit/TaskRop/RemoteCall.h`；
- 上游生命周期（说明为什么刷新必须移到 SpringBoard）：`lara/classes/laramgr.swift` 的 `suspendForBackground` 会 `cy_stop_all_status_overlays()` 并销毁 RemoteCall。

---

## 7. 已知风险

- **AMFI/代码签名**：最大未知，必须先验证。
- **SpringBoard 场景/窗口**：UIWindow 绑定到创建时的 `UIWindowScene`。代码会在检测到新的前台活跃场景时重建窗口，但 SpringBoard 自身的 scene 生命周期、跨 App 合成、锁屏/解锁在 iOS 27.0.1 上尚未验证；pill 仍可能在某些场景不可见。
- **UI 遮挡**：pill 位于状态栏下方的左上区域，层级 `UIWindowLevelStatusBar - 1`。它不盖住状态栏窗口，但可能遮挡部分 App 导航栏内容；`userInteractionEnabled = NO` 只避免触摸拦截。
- **PAC/MTE**：dylib 使用 dyld 正常加载 + Objective-C/UIKit；不要引入裸 shellcode 或伪造 IMP 的改动。
- **SpringBoard 稳定性**：dylib 崩溃就是 SpringBoard 崩溃。当前代码尽量保守（主线程 UI、timer 队列采样、空值跳过、原子配置、失败时停用采样），但仍是实验性。
- **没有息屏暂停**：启用状态下数据 timer 仍每秒运行，会增加少量耗电。
- **不能卸载**：Stop 仅停用 overlay/采样，配置监视器仍需运行，直到 respring；respring 后 dylib 消失。
- **构建产物签名**：ad-hoc dylib 和最终侧载重签是两件事；未验证最终 IPA 中 dylib 的签名身份。
- **共享目录回退**：优先使用 SpringBoard 的 TMPDIR；回退到 `/var/tmp` 时文件位于共享可写目录。文件名含 SHA-256，临时文件用 `O_EXCL|O_NOFOLLOW`、最终以原子 rename 发布，并在 dlopen 前通过 SpringBoard 回读校验大小与 SHA-256。回读校验到 dlopen 之间仍存在理论上的 TOCTOU 窗口，需在设备上确认目录权限模型。
- **文档/上游变化**：基于 `v2.0.4-terminus`（`57f0b45`，terminus-only 预发布分支，非 main）。上游后续版本可能改变 RemoteCall/生命周期 API，合入前请重新检查。

---

## 8. 独立审查与修复状态

独立第三方 review agent 只读审查了 `lara-f2-terminus-2.0.4` 中 `57f0b45..HEAD` 的全部本地改动（10 个唯一文件）、构建脚本、workflow、文档和导出补丁。第一轮结论为“不通过，不能直接进入设备验证”，第二轮确认没有剩余 Blocker；第三轮又发现并修复了 session latch 的 High 问题。最终复核结论为：**没有剩余确定性 Blocker 或 High 新问题**，可以进入真实 Xcode 构建阶段，但仍保留下面的 M-1 Medium 和外部/真机验证项。各轮均未代跑真实 Apple Clang/Xcode/真机。

### 第一轮发现及当前状态

| 项目 | 状态 | 说明 |
|---|---|---|
| Blocker：`SBLReadNetBytes` 形参与局部变量重名 | 已修 | 重写为 `SBLReadNetRates`，不再有同名变量；tree-sitter 之外的 C 规则由 reviewer 用最小 Clang 复现确认过旧问题是真实错误 |
| Blocker：用 `remote_call_has_local_state()`/`gCYProc` 判就绪 | 已修 | 改用共享 `CHRemote` session，校验 SpringBoard、存活、非 broken |
| High：未纳入整段 operation drain | 已修（标准 teardown） | Install/Stop/ReadLogTail 均使用 `ch_remote_begin_operation/end_operation` |
| High：重复安装覆盖已映射 dylib、旧实例竞争 | 已修 | SHA-256 文件名、`RTLD_NOLOAD`、已加载只更新配置、配置 hash 身份隔离、回读校验 |
| High：UIWindow 场景绑定 | 部分修，需真机 | 已监听 scene/应用激活并重建窗口；跨 App、锁屏可见性仍是架构级验证项 |
| Medium：配置非原子 | 已修 | temp + fsync + close + rename；读端按 inode/mtime/nsec/size |
| Medium：网络计数器回绕/虚拟接口重复计数 | 已修 | 只统计 en/pdp_ip，逐接口差分；回绕 vs 重置的启发式、nsbar 重启清空基线 |
| Medium：窗口层级过高、盖住状态栏 | 已修 | `UIWindowLevelStatusBar - 1`，pill 位于状态栏下方 |
| Medium：Stop 只隐藏但文案夸大 | 已修 | 禁用时取消采样 source、停止心跳；配置监视器仍保留并如实说明 |
| Medium：probe 日志无法回读 | 已修 | 新增远程日志尾部读取 + SwiftUI 展示 |
| Medium：共享目录/符号链接风险 | 部分修 | 去掉 `/tmp`，O_EXCL/O_NOFOLLOW，原子 rename，TMPDIR 优先，SHA-256 回读；`/var/tmp` 共享路径与校验→dlopen TOCTOU 仍需设备/权限验证 |
| Medium：签名链不完整 | 部分修 | dylib 改放 `Frameworks/`、构建脚本验证签名/SHA/依赖、文档列出最终重签检查；最终 IPA 签名仍由外部重签工具决定 |
| Low：open 返回值符号判断、远程字符串截断、fsync/close 检查、RTLD_LOCAL、日志轮转、timer 空检查、stdio、JSON fallback、mode 记忆等 | 已修 | 见相应实现和本文件更新 |

### 第二轮发现及当前状态

| 项目 | 状态 | 说明 |
|---|---|---|
| High：其他功能可在 SBL 操作中途直接换绑共享 session | 已加固，残余理论窗口 | 三个公开入口互斥串行化；每个 RPC/内存读写包装前重新校验 expected session；一旦检测到丢失，本次操作后续所有 wrapper（包括清理）永久拒绝并返回错误。其他模块在“最后一次检查”和实际 RPC 之间的极端并发换绑仍无法由本层彻底消除 |
| High：跨 App/锁屏视觉可见性 | 未关闭（需真机） | 已加通知和窗口重建；timer 继续写日志不等于 pill 可见，两者必须分开测试 |
| Medium：跨候选目录旧实例不会自动停用 | 已修（依赖 realpath 成功） | 候选目录经 SpringBoard `realpath` 规范化去重；安装成功后把其他目录的旧配置置为 disabled。若 realpath 失败则跳过并在结果中给 warning |
| Medium：共享目录 + FNV + TOCTOU | 部分关闭 | 已改 SHA-256、回读校验；`/var/tmp` 回退的 TOCTOU 与目录权限模型仍需设备确认 |
| Medium：最终 dylib 签名链 | 未关闭（流水线外） | 已把 dylib 放 `Frameworks/` 并对构建产物做 `codesign --verify`；最终侧载 IPA 中 dylib 的 Team ID/entitlements 需在 Mac/重签流程中实际检查 |
| Low：`r_last_call_ok()` 在 `r_free` 后读取 | 已修 | 先保存 access 状态再释放远程字符串 |
| Low：缺少/空 `dylib` 字段被当成匹配 | 已修 | 默认不匹配，只有字段存在且等于自身 SHA-256 才启用 |
| Low：接口重置被当成回绕、停用后静态基线未清 | 已修 | 中段骤降按重置处理；进入/重启 nsbar 时清空基线 |
| Low：Frameworks 文件存在但为空时不继续回退 | 已修 | 只有成功读到非空数据才返回，否则继续根目录/Documents 回退 |

仍需注意：本机无法运行 Xcode/Apple Clang；实际编译已由 GitHub Actions 完成，但真机尚未验证。review agent 报告中要求设备确认的项目（AMFI、场景可见性、不同重签工具行为、共享目录 TOCTOU）必须在真机上继续验证。

第三轮复核补充：`sbl_session_is_expected()` 已同时检查 latch，一旦检测到 session 换绑，本次操作的后续调用（含 cleanup）都会失败而不是在 session 恢复后继续；远程字符串分配也改为两次受检查的 RPC（malloc + 写入），不再依赖 `r_alloc_str` 内部未单独检查的写入。但检查与 RPC 之间仍不是原子的，因此这仍属于缓解措施，不是强并发安全保证。操作进行中不要同时使用其他会直接 `ch_remote_set_session()` 的功能。

### 实际 CI 构建验证（macos-26-intel）

- GitHub Actions run [52518173902](https://github.com/charlesqin7/lara-f2/actions/runs/52518173902)，runner `macos-26-intel`，Xcode 26.6 / iPhoneOS 26.5 SDK，构建成功。
- 首次构建发现 dylib 未链接 `CoreGraphics`（`CGRectZero` 未定义）；`scripts/build_statusbarlive.sh` 已补 `-framework CoreGraphics`。
- 第二次构建发现 workflow 把 `ldid xcpretty` 合并在一个 `brew install` 中，`xcpretty` 公式不存在导致 `ldid` 也未安装；已拆分为独立安装 `ldid`，`xcpretty` 已存在则跳过。
- 成功构建产物：dylib 为 `Mach-O 64-bit dynamically linked shared library arm64e`，ad-hoc `codesign --verify --strict` 通过；IPA 内 `Frameworks/StatusBarLive.dylib` 存在，且 SHA-256 与独立 dylib 一致。

---

## 9. 下一步建议

CI 构建已通过（`macos-26-intel`），下一步直接做真机 PoC-0，把 `dlopen`/签名/日志结果反馈回来：

1. **Probe tick 持续 + Read Log Tail 可读** → 继续调 StatBar/NSBar 布局、场景迁移、息屏暂停、NiceBar Lite 迁移；
2. **dlopen 被 AMFI 拒绝** → 先检查最终 IPA 中 dylib 是否被重签；仍拒绝则停止在 UI 上投入，研究 TweakCore/注入栈或 trustcache 方案，或接受降级方案（静态状态栏 / Live Activity）。
