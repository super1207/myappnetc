# MyAppNet（C 版）

MyAppNet 是一款用 C 语言编写的 Windows 原生桌面程序，可将指定应用的新建 TCP 连接转发到本机 SOCKS5 代理。界面使用原生 Win32 控件，不启动浏览器或本地 Web 服务。项目使用已签名的官方 WinDivert 驱动，不需要自行编译内核驱动。

本目录是原 Go 版 `myappnet` 的完整 C 移植：界面层、配置层、域名嗅探转发，以及原先以 Go 库形式存在的 `app-divert` 拦截引擎（WinDivert 收包、进程归属查找、NAT 改写、本地 TCP 中继）都在本项目内以纯 C 实现，行为与 Go 版保持一致。

## 功能范围

- 仅支持 Windows x64
- 按 exe 文件名或完整路径匹配应用，转发新建的 TCP 连接
- 上游代理使用本机 SOCKS5，支持无认证 CONNECT
- 可选填写域名：按 TLS SNI/HTTP Host 直接匹配，仅转发匹配的域名
- 不拦截 UDP、DNS，也不会接管已经建立的连接
- 如果进程识别、内部容量或重定向设置失败，底层引擎可能让连接直接访问目标。这是尽力转发原型，不是强制代理或流量隔离工具

官方 WinDivert `WinDivert.dll` 与 `WinDivert64.sys` 已作为资源内嵌在 `myappnet.exe` 中：启动代理时会把它们释放到 exe 所在目录，并与内嵌内容逐字节校验后使用。停止代理时会卸载驱动。

启动前请确保本机 SOCKS5 服务已运行。HTTP/HTTPS 代理（含 HTTP CONNECT）当前不支持。常见 SOCKS5 地址示例：`127.0.0.1:1080`；请根据代理客户端的实际 SOCKS5 监听端口填写。

## 构建

需要 Visual Studio 2022（带 C++ 工作负载，或至少安装 MSVC v143 与 Windows SDK）。无需 CMake，直接用脚本调用 `cl.exe`：

```powershell
# 构建到 build\myappnet.exe（同时构建测试程序）
.\build.ps1

# 构建并运行移植自 Go 测试的测试套件
.\build.ps1 -RunTests

# 仅构建主程序 / Debug 配置
.\build.ps1 -SkipTests
.\build.ps1 -Configuration Debug -RunTests
```

构建脚本会自动定位 `vcvars64.bat`。主程序以 `/SUBSYSTEM:WINDOWS`、静态 CRT（`/MT`）链接，输出单文件 `myappnet.exe`，内嵌应用清单（UAC 盾牌 + 通用控件 + 高 DPI）、图标和 WinDivert 二进制。

生成便携包（对齐官方 WinDivert 压缩包校验与驱动签名校验）：

```powershell
.\scripts\package.ps1
```

脚本会校验官方压缩包 SHA-256 和驱动签名，并把程序输出到 `dist\windows-amd64\`。直接运行 `dist\windows-amd64\myappnet.exe`（带 UAC 盾牌），在 UAC 提示中允许后即可打开中文桌面窗口；`start-admin.cmd` 仍可作为启动入口。

配置保存在 exe 同目录的 `config.json`（便携模式），整个文件夹可直接拷贝到其他电脑使用。不会读取或迁移旧版 `%APPDATA%\MyAppNet` 下的配置。exe 所在目录需要可写。C 版与 Go 版共用同一 `config.json` 格式（严格解析、未知字段拒绝、原子保存）。

## 托盘图标

程序运行时常驻通知区域：

- **最小化窗口**：普通最小化，窗口仍保留在任务栏
- **关闭主窗口（X）**：隐藏到托盘，程序继续运行
- **单击托盘图标**：恢复主窗口
- **右键菜单**：打开主窗口、启动/停止代理、退出

托盘提示文字会随代理状态（已停止、运行中、错误等）更新。只有托盘菜单中的“退出”会真正结束程序；退出时会停止代理并卸载 WinDivert 驱动。

## 配置说明

- **应用程序**每行填写一个 exe 文件名或完整路径。按名称精确匹配，不支持通配符；只填写文件名会匹配所有同名程序
- **本机 SOCKS5 地址**填写数字格式的本机回环地址和端口，代理需支持无认证 CONNECT
- **本地中继端口**留空时每次启动自动选择空闲端口，避免与其他程序/MyAppNet 实例冲突；也可指定 1-65535 的固定端口（不能与 SOCKS5 端口相同）。中继必须是 TCP
- **目标域名**每行填写一个域名，例如 `api.example.com`；`*.example.com` 仅匹配子域名。程序读取连接开头的 TLS SNI 或 HTTP Host 进行匹配，不依赖 IP 解析，因此共用 CDN IP 的域名也能区分。匹配的连接会把域名交给 SOCKS5 代理（远程解析），未匹配或无法识别域名的连接直连；留空则全部转发
- 域名匹配仅支持明文可见的 TLS SNI 或 HTTP Host：启用 ECH 的 TLS、以及非 TLS/HTTP 协议无法识别域名，会按未匹配处理。仅处理 TCP，QUIC/UDP 不受支持

运行期间保存配置只会影响下一次启动；请先停止，再重新启动代理以应用更改。停止时当前被转发的连接会关闭，相关应用可能需要重新连接。

停止代理或退出程序时，MyAppNet 会停止并删除 WinDivert 服务，从而卸载 `WinDivert64.sys` 驱动（需要管理员权限）。如果其他程序仍在使用该驱动，服务无法停止，MyAppNet 会保留驱动并在日志中说明。

## 主要文件

- `src/gui.c`：Win32 原生桌面界面（窗口、托盘、400ms 状态轮询）
- `src/manager.c`、`src/config.c`：转发生命周期、日志与配置管理（含严格 JSON 解析、原子保存）
- `src/divert*.c`：从 app-divert 移植的拦截引擎（WinDivert 动态加载、进程归属缓存、TCP 包解析、NAT 流表、SYN 决策路由、SOCKS5 默认转发、targets 目标过滤与多路由 Routes API）
- `src/domain.c`、`src/sniff.c`、`src/forward.c`：域名匹配、TLS SNI/HTTP Host 识别、SOCKS5/直连转发与半关闭中继
- `src/driver_svc.c`：停止时卸载 WinDivert 内核服务（SCM）
- `src/windivert_embed.c`、`binaries/`：内嵌并在启动时安全释放官方 WinDivert DLL/驱动
- `src/netaddr.c`：Go `net/netip` 语义的 IP/AddrPort/Prefix 解析与格式化
- `src/single_instance.c`：同会话单实例互斥体
- `myappnet.exe.manifest`：Windows 通用控件、高 DPI 支持与 `requireAdministrator` 清单
- `myappnet.rc`：图标、清单与 WinDivert 二进制的资源嵌入
- `tests/tests.c`：移植自 Go 测试的回归套件（配置、嗅探、转发、中继端口、路由决策、targets/routes、包解析、引擎生命周期等）
- `scripts/package.ps1`：校验官方 WinDivert 组件并构建 Windows x64 便携包
- `scripts/start-admin.cmd`：以管理员身份启动便携包

重新分发二进制前请阅读 `THIRD_PARTY_NOTICES.md`。WinDivert 使用 LGPLv3 许可，需按该许可保留相应源代码和版权声明。
