# Linux 路由与 DNS 接管

Linux 版采用最小权限架构：

```text
普通用户主进程
  ├─ SSO / token / OpenVPN TLS / 数据面
  └─ 连接时按需启动 root helper
       ├─ 创建并配置 TUN，通过 SCM_RIGHTS 返回 fd
       ├─ 安装 SecureLink app ACL 路由
       ├─ 配置 DNS
       └─ 主进程退出或崩溃时清理
```

主程序不会以 root 运行。OpenVPN3 通过 Linux `USE_TUN_BUILDER` callback 把纯网络配置 JSON 发送给 helper；SSO token、用户资料和浏览器会话不会发送给 helper。

## 运行条件

- `sudo` 或 `pkexec`，用于按需启动网络 helper；
- `/dev/net/tun` 可访问，通常需要加载 `tun` 模块；
- `iproute2` 提供 `ip` 命令；
- DNS 接管需要可用的 `systemd-resolved`，或一个非符号链接的普通 `/etc/resolv.conf`。

程序启动时会检查 `/dev/net/tun` 和 `ip`，缺失时给出明确警告。权限申请发生在 SSO 登录和 VPN 配置下载完成之后，即真正需要建立 TUN 时。

## Helper 生命周期与权限边界

- 主程序通过 `sudo` 或 `pkexec` 启动与主程序同目录的 `xmu_secure_link_agent`；
- helper 只监听 `/var/run/xmu_secure_link_agent.sock`，并通过 `SO_PEERCRED` 同时核对调用者 UID 和主进程 PID；
- OpenVPN3 使用 `SCM_RIGHTS` 接收 helper 创建的 TUN fd，再由主进程负责 TLS 和加密数据面；
- helper 收到的是 TUN 地址、路由和 DNS 参数，不接收 SSO token、登录回调 URL 或个人配置目录；
- 客户端收到 Ctrl-C/`SIGINT` 后先停止 OpenVPN 数据面；等 `connect()` 返回后，依次撤销 DNS/路由、释放最后一个 TUN fd、关闭 helper；
- helper 与客户端共用终端前台进程组以便正常显示 `sudo` 密码提示；某些 `sudo`/终端组合只把 Ctrl-C 投递给 helper，因此 helper 在 `--watch-pid` 模式下会把 `SIGINT`/`SIGTERM` 转发给客户端 PID，由客户端统一启动有序退出；
- 主进程崩溃时由 PID 监控触发清理；helper 被 `SIGKILL` 时由下次启动的残留 DNS 恢复机制兜底；
- helper 每次连接按需启动，不安装长期 root 服务。

helper 会在 `/var/run/xmu_secure_link_agent.state` 写入当前 helper 和客户端 PID。如果前一次
helper 被 `Ctrl-Z` 暂停、被调试器停住或异常残留，新客户端会快速报告对应 PID，不会在
无响应的控制 socket 上等待一分钟。清理这类旧进程时先核对 PID，再使用定向信号；不要使用
宽泛的 `pkill -f`，以免误杀其他 VPN 会话：

```bash
ps -o pid,ppid,pgid,sid,tpgid,stat,comm \
  -C xmu_secure_link,xmu_secure_link_agent,sudo

# 将下面两个 PID 换成 state 文件/进程表中确认的旧 helper 和旧客户端 PID
sudo kill -TERM <helper_pid>
kill -TERM <client_pid>
sleep 2
sudo kill -KILL <helper_pid>
kill -KILL <client_pid>

sudo rm -f /var/run/xmu_secure_link_agent.sock
sudo rm -f /var/run/xmu_secure_link_agent.state
sudo ./target/release/xmu_secure_link_agent --recover-dns
```

如果进程被强制终止，再按名称检查并删除本次 VPN 创建的 TUN；删除接口会同时清除挂在其上的路由：

```bash
ip -br link show type tun
sudo ip link del <tun_name>
```

## 路由语义

连接成功后从 `CONNECTED` 事件提取 Linux TUN 名称和 VPN 网关，例如：

```text
on tun0/172.18.82.116/ gw=[172.18.80.1/]
```

随后执行：

```text
ip -4 route add <CIDR> via <VPN网关> dev <tun接口>
```

必要时会重试 `onlink`，以兼容点对点式网关配置。

实现遵循以下约束：

- 只删除本次进程实际新增的路由；
- 已存在但确实指向当前 VPN 接口的路由视为可用，但不接管其生命周期；
- 已存在的冲突路由不会被覆盖，并会输出错误；
- 重连时先清理上一次 CONNECTED 事件建立的网络状态，再应用新状态；
- Ctrl-C、`SIGTERM`、运行期错误和 Rust panic 都会触发现有 RAII 清理路径；
- TUN 接口会在客户端关闭最后一个 fd 时由内核删除，因此正常退出不再执行 OpenVPN3 自动生成的 `MTU=0`/interface-down 回滚动作。

helper 会监控主进程 PID。即使主进程异常退出，helper 也会清理 TUN、路由和 DNS。如果 helper 自身也被 `SIGKILL`，下次启动会在发起 HTTPS 请求前恢复残留 DNS 配置。

## DNS 接管顺序

### 1. systemd-resolved

如果 `resolvectl status` 可用，程序按链路设置服务端 DNS：

```text
resolvectl dns <tun接口> <DNS服务器...>
resolvectl domain <tun接口> ~.
```

断开时执行：

```text
resolvectl revert <tun接口>
```

这种方式不修改 `/etc/resolv.conf`，退出管理后由 resolved 恢复原有链路优先级。

### 2. 普通 resolv.conf

当 resolved 不可用且 `/etc/resolv.conf` 是普通文件时，程序在原内容前插入带标记的临时块：

```text
# BEGIN xmu_secure_link managed DNS
nameserver <VPN DNS>
# END xmu_secure_link managed DNS
<原配置>
```

写入使用临时文件、`fsync` 和原子替换，并通过 `/run/xmu_secure_link-resolv.lock` 串行化多个实例。清理只移除本程序的完整标记块：

- DHCP 或用户在此期间重写文件并移除标记时，程序不会覆盖新配置；
- 上次进程被强杀留下的标记块会在下次启动、发起 HTTPS 请求前恢复；
- `/etc/resolv.conf` 是符号链接但 resolved 不可用时，程序拒绝修改并输出可操作的错误，避免破坏目标文件。

## 诊断

查看分流路由：

```bash
ip -4 route show
```

查看 resolved 按链路配置：

```bash
resolvectl status
```

查看动态库是否可解析：

```bash
ldd ./xmu_secure_link
```

输出中不应出现 `not found`。
