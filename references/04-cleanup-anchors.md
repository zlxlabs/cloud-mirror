# 04｜本地持久标识 Diff 逐项解读与端外边界（`--snapshot / --diff`）

<!-- cloudmirror:sync:version:start -->
> 规则版本：`2027.01.1` · 核查基准：`2027-01-01`
<!-- cloudmirror:sync:version:end -->

> **用途限定**：本功能用于**隐私清理与设备迁移自查**——客观核对两次本地观察之间，本机哪些可读取标识保持不变、哪些发生了变化、哪些确认不存在、哪些因权限或不支持而不可比。
> 本工具无法判断服务端是否关联了两个账号，也**不可也不应用于规避违规封禁**；如遇误封，请通过官方申诉渠道处理。

---

## 一、`--diff` 状态码定义（严防误判）

- **`UNCHANGED`**：两次采集来源一致且本地摘要完全相同。
- **`CHANGED`**：两次采集来源一致且本地摘要已变化。
- **`CONFIRMED_REMOVED`**：旧快照中 `state == "present"`，本次确认 `state == "absent"`（确认为已不存在）。
- **`ADDED`**：旧快照中不存在，本次新增存在。
- **`INCOMPARABLE`**：任一次出现 `read_error` / `unsupported` / `missing`，或两次均为 `absent`，或采集来源发生变化——**绝不当作「已清除」或「已变化」**。

---

## 二、各锚点字段说明（明确区分「目录存在」与「内容一致」）

<!-- cloudmirror:sync:anchors:start -->
| 锚点字段 | 层级 / 易变性 | 采集来源与说明 | 常见误区提醒 |
| --- | --- | --- | --- |
| `os_machine_id` | `os_hard` / `persistent` | Linux `/etc/machine-id`、macOS `IOPlatformUUID`、Windows `MachineGuid` | **重要核查**：LiteLoaderCC 报告指出 CLI 默认未启用 OTel 硬件 machine ID 上传（除非显式开启 `OTEL_RESOURCE_INCLUDE_HOST=1`），但该标识属常见桌面/OS 级机器标识，重装应用不会改变 |
| `hardware_dmi_serial` | `hw_hard` / `persistent` | Linux DMI（`product_uuid`/`board_serial`/`product_serial`）、macOS `IOPlatformSerialNumber`、Windows `wmic` BIOS/CSProduct | 物理机重装系统不变；无 root 权限时 Linux 部分 DMI 文件可能返回 `read_error`（标记为 `INCOMPARABLE`） |
| `filesystem_uuids` | `os_hard` / `persistent` | Linux `/dev/disk/by-uuid` 列表摘要（与 DMI 硬件拆开记录） | 挂载/卸载移动盘或新分区会改变该摘要，**不代表主板硬件变化** |
| `default_gateway_router_mac` | `lan_anchor` / `ephemeral_cache` | 先查默认路由网关 IP，再查对应 ARP 邻居 MAC（对应 `Umber Finch` Win/Linux 样本字段 `85f41fd3`） | 共享网关仅说明可能同处一局域网；邻居缓存缺失是未观察到，前后可见性变化不判作清除或新增。 |
| `default_route_nic_mac` | `hw_hard` / `persistent` | 默认路由出口网卡 MAC（Linux sysfs / macOS ifconfig）；Windows v3 预留默认路由网卡来源（旧采集器不支持） | 默认路由切换或虚拟网卡重配可改变观测结果；不代表主板发生变化。 |
| `claude_json_user_id` | `app_soft` / `persistent` | `~/.claude.json`（或 `$CLAUDE_CONFIG_DIR/.claude.json`）中的本地随机 `userID` 摘要 | **CLI 实锤默认 `device_id` 来源**；仅比较 `userID` 摘要，不代表文件内其他配置全部相同 |
| `claude_desktop_state_dir` | `app_soft` / `persistent` | 仅检查 Desktop 数据目录下 `Local State`、`Cookies`、`Network` 文件是否存在 | **仅代表文件是否存在**，无法据此判断其中 `safeStorage` 令牌、账号或配置内容是否相同 |
| `hostname` | `os_hard` / `persistent` | `socket.gethostname()` 摘要 | 弱参考项；CLI 某些可信设备场景或开启 OTel 主机属性时可能涉及主机名 |
| `timezone_and_locale` | `os_hard` / `persistent` | 系统时区与安装/区域设置组合摘要 | 反映本地系统区域设定是否变动 |
<!-- cloudmirror:sync:anchors:end -->

---

## 三、脚本测不到的端外范围

以下维度不在本地脚本视野内，迁移或隐私清理时需单独核对：
1. **移动端状态**：iOS Keychain（实证含 Sift 持久标识，可能跨卸载保留）、Android 设备侧状态与 Play Integrity 判定；
2. **浏览器状态**：`claude.ai` 网页端 Cookie、站点存储与浏览器 Profile 环境；
3. **服务端业务与网络记录**：出口 IP、账号注册信息、手机号、支付方式与历史交互记录。
