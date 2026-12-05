# xmu_secure_link

厦门大学 SecureLink（svpnlink.xmu.edu.cn）的第三方命令行 VPN 客户端，用 **Rust** 编写。把 **OpenVPN3 核心从源码编译**进来作为进程内库（FFI），交互方式对齐官方客户端：浏览器登录 → 粘贴回调 URL → 自动连接并按服务器下发的清单分流。

主程序使用编译进来的 OpenVPN3 原生库，无需外部 `openvpn(.exe)`；Linux 网络 helper 和运行所需的共享库随发布包提供。

---

## ✨ 特性

- **进程内 OpenVPN3 数据面**：`vendor/openvpn3`（git submodule）由 `build.rs` + CMake + vcpkg 编译成共享库，Rust 经 C ABI 驱动，单进程完成连接。
- **SSO 登录**：走统一身份认证，浏览器打开登录页 → 粘贴回调 URL → 缓存 token，下次自动刷新。
- **分流路由**：解析服务器下发的分流清单，为每个目标安装走 VPN 接口的路由，退出时清理。原理见 [`docs/split-tunnel-routing.md`](docs/split-tunnel-routing.md)。
- **Linux 最小提权**：主程序保持普通用户身份；连接时按需启动一个只负责网络配置的特权 helper。helper 创建 TUN、安装分流路由并接管 DNS，不接触 SSO token。详见 [`docs/linux-networking.md`](docs/linux-networking.md)。
- **Windows 自动提权**：可执行文件内嵌 UAC 清单，双击即申请管理员权限（创建 tun 适配器与安装路由所需）。

---

## 🗺️ 工作流程

```
登录 (SSO)            ──►  浏览器打开登录页，粘贴回调 URL，拿到并缓存 token
   │
取配置 + 生成 profile ──►  从服务器配置生成 OpenVPN3 profile / 凭据
   │
按需启动网络 helper ──►  主进程保持普通用户，仅 helper 获得网络管理权限
   │
连接 (OpenVPN3 core)  ──►  TLS 握手 → 认证 → CONNECTED，拿到 VPN IP / 接口 / 网关
   │
安装分流路由          ──►  把服务器下发的分流目标加成走 VPN 接口的主机路由
   │
   ▼
匹配的请求经隧道转发到内网；Ctrl-C 断开并清理路由
```

---

## 🚀 构建

通用构建依赖：Rust stable、CMake、**Ninja**、vcpkg、`pkg-config`。

Windows 还需要 Visual Studio / MSVC toolchain。Linux 运行时需要 `iproute2`、`/dev/net/tun`、`sudo` 或 `pkexec`；特权只授予临时网络 helper，不授予主程序。

```bash
# Windows：一次性安装 OpenVPN3 依赖
vcpkg install asio fmt jsoncpp lz4 openssl tap-windows6 xxhash pkgconf --triplet x64-windows

# Linux x86_64：一次性安装 OpenVPN3 依赖
vcpkg install asio fmt jsoncpp lz4 openssl xxhash pkgconf --triplet x64-linux-dynamic

git clone --recursive https://github.com/XMU-MoYu-Club/xmu_secure_link.git
cd xmu_secure_link

export VCPKG_ROOT=/path/to/vcpkg
cargo build --release --bins
```

`build.rs` 会自动编译并链接 OpenVPN3，并把运行所需的共享库拷到可执行文件旁边。Linux 下 `xmu_secure_link`、`xmu_secure_link_agent` 和 `libovpnffi.so` 都带有基于 `$ORIGIN` 的 RUNPATH，因此产物无需设置 `LD_LIBRARY_PATH`。产物在 `target/release/`（主程序、Linux 网络 helper + OpenVPN3 原生库及其依赖）。

---

## ▶️ 使用

```bash
./target/release/xmu_secure_link
```

Windows 下双击会弹出 UAC 申请管理员权限。Linux 下直接以普通用户运行：

```bash
./target/release/xmu_secure_link
```

完成 SSO 和 VPN 配置获取后，程序才会通过 `sudo`/`pkexec` 申请一次权限并启动 `xmu_secure_link_agent`。主进程始终以普通用户运行。Ctrl-C 会先停止 OpenVPN，再由客户端协调 helper 依次撤销 DNS、路由并关闭 TUN；主进程崩溃时 helper 也会通过 PID 监控自动清理。

如果 `/dev/net/tun` 不存在，先加载 `tun` 模块或检查容器是否暴露了该设备。运行后按提示完成浏览器登录并粘贴回调 URL，即自动连接；`Ctrl-C` 或 `SIGTERM` 断开并恢复 DNS/路由。

> debug 构建会在连接后自动探测内网资源做端到端自检；release 构建关闭。

---

## 📁 项目结构

```
src/         控制面：交互、SSO API、配置生成、OpenVPN3 FFI、特权网络 helper
native/      C++ shim：子类化 OpenVPNClient 暴露 C ABI + CMake
vendor/openvpn3   OpenVPN3 core (git submodule)
build.rs     用 cmake + vcpkg 编译 native，链接并拷贝运行库，嵌入 UAC 清单
docs/        分流路由原理与借鉴指南
```

---

## 🙏 致谢

- **[XMU-MoYu-Club/MySecureLink](https://github.com/XMU-MoYu-Club/MySecureLink)** —— 研究并攻克了 SecureLink 的加密/解密握手过程，本项目的认证协议实现基于其研究成果。
- 本仓库在此基础上实现了其余周边内容：Rust 重写、从源码编译集成 OpenVPN3 核心库、交互方式、分流路由、跨平台与打包发布。
- [OpenVPN/openvpn3](https://github.com/OpenVPN/openvpn3) —— 数据面核心库。

---

## 📄 许可证

[GNU General Public License v3.0](LICENSE)。`vendor/openvpn3` 遵循其自身许可证。
