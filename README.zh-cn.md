# upe

[English](README.md) | 简体中文

upe 将 GnuPG pinentry、SSH、sudo、Git 的 askpass、polkit 以及 systemd 密码提示交给用户级 `uped`。可以在前台控制终端直接运行 `upe`（或 `upe prompt`）、通过 SSH shell 钩子在提示符处自动弹出询问，或在本机及 SSH 会话的 `upe-tui` 中查看请求、确认或输入密码。uped 将每个请求广播给所有在线前端，并同时启动配置中的外部 pinentry 或审批程序。

## 安装

### Fedora RPM

将 RPM 复制到 Fedora x86_64 主机，在 RPM 所在目录安装，然后用普通用户启用套接字。

```sh
sudo dnf install ./upe-0.1.0-1.fc44.x86_64.rpm
systemctl --user daemon-reload
systemctl --user enable --now uped.socket
upe state
```

RPM 将命令安装在 `/usr/bin`，并将默认信号脚本安装在 `/usr/libexec/upe/upe-signal`。接入 GnuPG、SSH、sudo 或 Git 时，使用 `/usr/bin/upe-pinentry` 和 `/usr/bin/upe-askpass`。

### 从源码安装

在 Linux 上用 Rust 1.89 及以上版本构建，然后安装到当前用户的目录。

```sh
cargo build --release --locked
install -Dm755 target/release/upe ~/.local/bin/upe
for applet in uped upe-tui upe-pinentry upe-askpass upe-polkit-agent upe-ask-password-agent; do
    ln -s upe ~/.local/bin/"$applet"
done
install -Dm644 systemd/uped.socket ~/.config/systemd/user/uped.socket
install -Dm644 systemd/uped.service ~/.config/systemd/user/uped.service
install -Dm644 systemd/upe-polkit-agent.service ~/.config/systemd/user/upe-polkit-agent.service
systemctl --user daemon-reload
systemctl --user enable --now uped.socket
```

图形界面 `upe-gui` 是独立二进制，不属于上述构建，需要时另行构建，见“图形界面（upe-gui）”一节。

把 `~/.local/bin` 加入本机和 SSH 会话的 `PATH`，或者直接使用绝对路径。套接字位于 `$XDG_RUNTIME_DIR/upe/`。若没有导出 `XDG_RUNTIME_DIR`，upe 使用 `/run/user/<当前 UID>/upe/`。没有 systemd 用户会话时，可以将 `XDG_RUNTIME_DIR` 指向当前用户的临时目录，并在前台启动 `upe uped`。

## 试用

在一个终端打开 `upe-tui`，或通过 `ssh -t host ~/.local/bin/upe-tui` 连接到运行 uped 的主机。在同一主机上的另一个终端提交测试请求：

```sh
upe ask --kind confirm '允许这个测试请求？'
upe ask '输入测试字符串'
```

用方向键选择请求。密码请求按 `Enter` 打开掩码输入框，确认请求和消息按 `Enter` 或 `y` 确认。按 `n` 或 `d` 拒绝，`h` 查看最近 100 条结果，`q` 退出。提示到达时会发出 BEL。详情可用 Page Up 和 Page Down 滚动。底栏显示其他在线前端的数量。

不带参数直接运行 `upe` 默认等价于 `upe prompt`：在前台控制终端里逐个处理当前待决请求（要求进程持有前台控制终端，未分配 PTY 时会提示使用 `ssh -t`）。加上 `--tty`（`upe prompt --tty`）会在结束后恢复之前的终端屏幕。询问过程中按 `Enter` 输入无回显密码或批准，`n` 拒绝，`Esc` 或 `Ctrl-C` 跳过并保留请求为待处理状态；若请求被其他渠道处理或过期，当前未提交的输入草稿会被立即清零并退出或切换到下一条。

```sh
upe list
upe list --json
upe answer ID --yes
printf '%s\n' '测试字符串' | upe answer ID
upe deny ID
upe state --json
```

`ID` 可用完整 UUID 或至少 4 位的唯一十六进制前缀。`upe answer` 从 stdin 读到 EOF 并去掉一个末尾 LF 或 CRLF。`upe ask` 成功时将密码及一行换行写到 stdout，确认或消息则只用退出状态报告结果。请求期限取 `upe ask --timeout SECONDS`（或来源协议提供的期限）和守护进程上限的最小值。上限默认 1800 秒，可在 `[daemon]` 设置，也可用 `UPE_MAX_PENDING_SECS` 或 `uped --max-pending-secs` 覆盖。先到的有效答复或明确拒绝生效。`upe state --json` 的 `online_frontends` 字段记录当前有效的订阅连接数。

## 接入

在 `~/.gnupg/gpg-agent.conf` 中设置 `pinentry-program /home/YOU/.local/bin/upe-pinentry`，替换为自己的绝对路径，然后执行 `gpgconf --reload gpg-agent`。pinentry 支持密码、确认、消息以及新密码的重复输入。

```sh
export SSH_ASKPASS="$HOME/.local/bin/upe-askpass"
export SSH_ASKPASS_REQUIRE=force
export SUDO_ASKPASS="$HOME/.local/bin/upe-askpass"  # sudo -A
export GIT_ASKPASS="$HOME/.local/bin/upe-askpass"
```

`ssh-add -c` 的确认由 ssh-agent 发起。askpass 的密码须为单行，最长 1022 字节。运行 ssh-agent 的环境也需要有上述 SSH askpass 设置。

### SSH 终端直接询问

在交互式 SSH 会话中，可以通过 shell 钩子在回到提示符时自动于前台弹出 `upe prompt --tty`，不必手动常开 `upe-tui`：

```sh
# ~/.bashrc
[[ -n ${SSH_CONNECTION-} ]] && eval "$(upe shell-init bash)"

# ~/.zshrc
[[ -n ${SSH_CONNECTION-} ]] && eval "$(upe shell-init zsh)"
```

钩子仅在交互式 shell 且设置了 `SSH_CONNECTION` 时生效，会在私有 `0700` 目录 `$XDG_RUNTIME_DIR/upe/ttys/` 中登记 shell PID、启动时间、控制终端设备与 `SSH_CONNECTION`，并在退出时自动注销（保留原有 `EXIT` trap 或 `zshexit` 钩子）。若启动前已存在 `USR1`（或 bash 下的 `URG`）处理器，初始化会跳过安装并给出提示。

新请求到达时，`upe signal-ttys` 会校验进程启动时间与终端设备，向对应的控制终端写入经控制字符转义的 `upe: <source> <requester>` 提示和 BEL（`\x07`），再发送信号：

- **Zsh**：发送 `SIGUSR1`，空闲位于 ZLE 时通过 `zle -I` 与 `zle reset-prompt` 弹出询问并重绘提示符和编辑缓冲；有前台任务时推迟到任务结束后的 `precmd` 运行。
- **Bash（含 Bash 5.3）**：Bash 5.3 的 Readline 即使在没有用户 `USR1` trap 时也会在内核 `SigCgt` 中标记捕获 `SIGUSR1`（无 shell trap 时会按默认处理终止进程），且空闲时会推迟信号处理。因此 bash 钩子使用无害的 `SIGURG` 唤醒并核对 `USR1` trap 是否仍归 `upe` 所有（移除或替换 `USR1` trap 后会安全注销而不会误杀 shell）；在未设置既有 `WINCH` trap 时初始化会安装空操作 `trap ':' WINCH`，由 `upe signal-ttys` 在发完通知信号后向空闲 Bash 定向发送 `SIGWINCH` 唤醒 Readline，同时通过 `--tty` 备用屏幕保留提示符和已输入一半的命令行缓冲。若用户原本设置了 `WINCH` 处理器，钩子会原样保留；若用户显式忽略了 `WINCH`（`trap '' WINCH`），空闲状态下的自动弹出会被推迟到下一次按键或命令返回时执行。

### polkit（Niri 或其他图形会话）

`upe-polkit-agent` 在系统总线向 polkit 注册到同一用户的本地图形会话，把 PAM 对话转发给 `uped`。如果 polkit 提供了当前用户身份，agent 优先选它，否则使用首个可解析的 Unix 用户身份。每轮输入都显示认证用户、操作和 PAM 提示，并按照密码输入处理。系统需安装 polkit。agent 优先连接 `/run/polkit/agent-helper.socket`，也支持发行版安装的 setuid helper。

在 Niri 中使用 `niri-session` 或由登录管理器启动的图形会话。关闭该会话里原有的 polkit agent，包括 Niri `spawn-at-startup`、桌面 shell 内置 agent 和已启用的同类用户单元。polkit 每个会话只接受一个 agent。从图形会话内的终端执行以下命令：

```sh
systemctl --user import-environment XDG_SESSION_ID WAYLAND_DISPLAY
systemctl --user enable --now upe-polkit-agent.service
systemctl --user status upe-polkit-agent.service
```

`XDG_SESSION_ID` 应是 `loginctl` 中当前本地图形会话的 ID。若启动器未在每次登录时把两个变量传给 systemd 用户管理器，可在当前图形会话环境中依次执行导入和重启。使用 `niri-session` 启动前也可以先导入 `XDG_SESSION_ID`，由 Niri 在启动时导入 `WAYLAND_DISPLAY`。详情见 [Niri 的会话启动文档](https://github.com/niri-wm/niri/wiki/Getting-Started)。

查看注册失败原因可用 `journalctl --user -u upe-polkit-agent.service -b`。由已有 polkit 规则直接允许的操作不会弹出认证请求。请求发出进程的 PID 并非 BeginAuthentication 的独立字段，列表中的内核进程信息指向 `upe-polkit-agent`，可用操作 ID 和 polkit 提供的详情辨认请求。

### systemd 密码代理

systemd 257 起支持用户级密码请求。RPM 已安装用户单元。从源码安装时，先将用户单元复制到用户配置目录。

```sh
install -Dm644 systemd/upe-ask-password-agent.service ~/.config/systemd/user/upe-ask-password-agent.service
systemctl --user daemon-reload
systemctl --user enable --now upe-ask-password-agent.service
systemd-ask-password --user --no-tty --timeout=30 '输入测试字符串'
```

`upe-ask-password-agent` 监视 `$XDG_RUNTIME_DIR/systemd/ask-password/`，将请求作为 `ask-password` 交给 uped。答复或拒绝后，代理通过请求方的 Unix 数据报套接字返回结果。请求撤回、请求进程退出或单调时钟期限耗尽时，代理撤销待处理请求。UPE 始终把回复当作密码处理，TUI 对标记 `Silent` 的请求隐藏输入长度。

系统请求由独立的 `upe-sysagent.service` 处理。使用 RPM 安装后，以管理员身份为需要系统密码转发的机器显式启用它，并让座席用户事先启用其 `uped.socket`。

```sh
sudo systemctl enable --now upe-sysagent.service
sudo systemd-ask-password --system --no-tty --timeout=30 '输入系统测试字符串'
```

系统代理只接受 `/run/systemd/ask-password/` 内 root 控制的请求文件和回复套接字。它为 logind 的 `seat0` 活动本地非 root 会话启动已降权的子进程，再用该用户的 UID 连接 `/run/user/<UID>/upe/request.sock`。回复仍由系统代理发出，发送前会复核同一会话仍处于活动状态。暂无符合条件的会话时，请求可由原生代理处理。系统提示可能由有权限的服务触发，批准前请核对请求者和提示，测试时使用临时字符串。

从源码安装系统代理时，将 `upe` 和 `upe-sysagent` 安装在系统受保护的目录中。仓库的系统单元默认使用 `/usr/bin/upe-sysagent`，可按实际安装路径修改单元。将单元放到 `/etc/systemd/system/` 后执行 `sudo systemctl daemon-reload`，再显式启用。

## 广播、serve 和通知脚本

配置文件位于 `XDG_CONFIG_HOME/upe/config.toml`，默认是 `~/.config/upe/config.toml`。uped 启动时读取配置，修改后用 `systemctl --user restart uped.service` 重新加载。

```toml
[daemon]
max_pending_secs = 1800

[frontend]
allow_cgroups = ["session-*.scope", "app-*.scope"]
deny_cgroups = ["*agent*"]

[serve.gui]
mode = "pinentry"
command = ["/usr/bin/pinentry-qt"]

[hook]
on_request = ["sh", "-c", 'notify-send "upe · $UPE_SOURCE" "$UPE_ORIGIN_EXE ($UPE_ORIGIN_UNIT)"']
timeout_secs = 5
```

每个新请求都会发给所有在线前端，并为每个已配置的 serve 登记一次启动。最多 4 个线程并行创建启动进程。uped 接管进程组后才执行配置中的命令。稍后连接的前端会立即收到全部待处理请求。任一渠道给出有效答复或明确拒绝后，其他前端会移除请求，uped 会向相应的 serve 进程组发送 SIGTERM，并在 250 毫秒后用 SIGKILL 清理仍在组内的进程。请求到期、请求方断开或守护进程退出时也会清理进程组。

- `pinentry` 经 Assuan 向外部 pinentry 程序发送密码、确认或消息提示。若字段转义后超出 Assuan 单行长度，完整提示仍可在其他渠道查看。
- `exec` 从 stdin 接收一行请求 JSON，以退出码 0 加 stdout 第一行的裁决作答：`approve` 表示批准，密码请求在下一行给出密码（去掉一个末尾 LF 或 CRLF）；仅一行 `deny` 表示明确拒绝。非 0 退出、被信号终止、启动失败或输出不符合上述格式都不算决定，请求留给其余渠道。示例：

  ```sh
  # 确认请求
  if confirm-somehow; then echo approve; else echo deny; fi
  # 密码请求
  pass=$(fuzzel --dmenu --password) || exit 1   # 取消只退出，不作决定
  printf 'approve\n%s\n' "$pass"
  ```

serve 使用 uped 的环境，可通过各自的 `env` 表补充变量，例如 `env = { WAYLAND_DISPLAY = "wayland-1" }`。serve 和 hook 都会收到 `UPE_ID`、`UPE_KIND`、`UPE_SOURCE`、`UPE_PROMPT`、`UPE_DESC`、`UPE_ORIGIN_EXE`、`UPE_ORIGIN_UNIT`、`UPE_REQUESTER_EXE`、`UPE_REQUESTER_UNIT` 和 `UPE_POLKIT_ACTION`（对于经代理转发的 systemd 密码请求，`UPE_REQUESTER_*` 反映实际请求者，而非代理本身）。环境变量中的 NUL 会替换成 Unicode 替换字符。

若配置中省略 `[hook]`，`uped` 默认运行信号钩子：当以 `/usr/bin/upe` 运行且存在 `/usr/libexec/upe/upe-signal`（仓库内提供于 `scripts/upe-signal`）时执行该脚本，否则直接调用当前可执行文件的 `signal-ttys` 子命令（`upe signal-ttys`）。若自定义 `[hook].on_request` 且仍需通知已登记的 SSH 终端，可在脚本中先执行 `upe signal-ttys`（例如在 `notify-send` 或 `ntfy` 之前）。`[hook].on_request` 为已分发的请求异步启动通知脚本，stdin、stdout 和 stderr 均接入 `/dev/null`。它独立于审批继续运行，退出状态仅用于记录失败。超时（默认 5 秒）包括排队和启动耗时，超时或 uped 退出时会清理进程组。最多同时处理 16 个 hook，超过时跳过新的 hook 并尝试记录日志。日志由长度为 32 的队列异步写入，队列满时丢弃新的日志消息。

从旧配置迁移时，删除 `[[route]]` 和 serve 的 `when` 字段，将 `notify` serve 的命令移入 `[hook].on_request`。

## 图形界面（upe-gui）

`upe-gui` 是可选的 GTK 4 前端，独立于 `upe` 多调用二进制，没有符号链接。它提供两个页面：

- **列表页**（`upe-gui` 或 `upe-gui list`）：`upe-tui` 的图形版。左侧是带倒计时的待处理请求，右侧是选中请求的卡片，显示来源和类型、标题、描述、错误横幅，以及请求者程序、单元、PID、polkit 操作和密钥；“更多详情”展开后含 cgroup、启动者、环境提示和 polkit 详情。密码请求提供输入框，`Esc` 拒绝，`Enter` 提交或批准。页头切换待处理与历史，并显示在线前端的数量（包括本窗口）。该页面订阅 `frontend.sock`，因此与 `upe-tui` 一样受 `[frontend]` cgroup 准入约束，答复在历史和审计日志中记为 `gui` 渠道。uped 未运行时显示“Waiting for uped”页并每 2 秒重连。输入期间请求被其他渠道处理时，草稿会被丢弃并弹出提示，不会自动选中其他请求。应用 ID 为 `upe.Gui`，重复启动只会呈现已有窗口。
- **批准弹窗**（`upe-gui prompt`）：供 uped 的 `exec` serve 按需启动，每个请求一个进程。

### 构建与安装

需要 GTK 4 4.20 及以上、gtk4-layer-shell 和 gettext 的开发文件（Fedora：`gtk4-devel`、`gtk4-layer-shell-devel`、`gettext`）。工作区根目录的 `cargo build` 和 `cargo test` 默认不包含 `upe-gui`，因此不需要 GTK。`build.rs` 用 `msgfmt` 编译 `po/*.po`，没有 `msgfmt` 时构建失败。

```sh
UPE_GUI_LOCALEDIR=$HOME/.local/share/locale cargo build --release --locked -p upe-gui
install -Dm755 target/release/upe-gui ~/.local/bin/upe-gui
install -Dm644 crates/upe-gui/data/upe.Gui.desktop ~/.local/share/applications/upe.Gui.desktop
install -d ~/.local/share/locale/zh_CN/LC_MESSAGES
msgfmt -o ~/.local/share/locale/zh_CN/LC_MESSAGES/upe-gui.mo crates/upe-gui/po/zh_CN.po
```

调试构建从 `$OUT_DIR/locale` 读取翻译。发布构建读取编译期环境变量 `UPE_GUI_LOCALEDIR`（默认 `/usr/share/locale`），翻译目录须与之对应，即 `<前缀>/share/locale/zh_CN/LC_MESSAGES/upe-gui.mo`。上面的用户级安装因此在构建时设置了该变量；系统级安装可省略它并安装到 `/usr/share/locale`。RPM 提供 `upe-gui` 子包，已包含二进制、桌面文件和翻译目录。

### 批准弹窗

在 `config.toml` 中添加 `exec` serve：

```toml
[serve.gui]
mode = "exec"
command = ["/usr/bin/upe-gui", "prompt"]
# env = { WAYLAND_DISPLAY = "wayland-1" }
```

`upe-gui prompt` 从 stdin 读取一行请求 JSON（上限 1 MiB），按 `exec` 约定作答：

- 批准：输出 `approve`，密码请求在下一行写入密码，随后立即关闭 stdout 并以 0 退出。
- 拒绝：点击拒绝或按 `Esc`，输出 `deny` 并以 0 退出，等同 pinentry 取消。
- 不作决定：点击卡片右上角的 ×、关闭窗口、到达期限、stdin 无效或无法连接图形会话（例如仅有 SSH 登录）时不输出裁决、以 1 退出，请求保持待处理，交给列表页、`upe-tui`、SSH 终端等其余渠道。

其他渠道先答复时，uped 向其发送 SIGTERM 并关闭管道；弹窗在 stdout 挂断时也会退出，因此经启动器间接运行时同样会消失。uped 以自己的环境启动命令，因此 `WAYLAND_DISPLAY` 必须传给 uped：在合成器启动脚本中执行 `systemctl --user import-environment WAYLAND_DISPLAY`，或在 serve 的 `env` 表里设置。也可以用 `systemd-run --pipe` 在 systemd 用户实例中启动弹窗，让它使用会话导入的环境，stdin、stdout 和退出码都会透传：

```toml
command = ["systemd-run", "--user", "--pipe", "--quiet", "--collect", "/usr/bin/upe-gui", "prompt"]
```

弹窗在支持 wlr-layer-shell 的合成器上显示为 Overlay 层覆盖：锚定全部边缘，独占键盘，命名空间为 `upe-popup`，背景变暗，卡片居中。X11、GNOME 等没有 layer-shell 的环境回退为普通窗口（应用 ID `upe.Popup`）。弹窗出现后约 450 毫秒内忽略输入，避免本来输入给其他窗口的按键误答复。systemd 标记 `Silent=` 的请求隐藏已输入长度。密码直接从 `GtkPasswordEntry` 的安全缓冲区读入清零缓冲区，使用后清除。

在 niri 中可以按命名空间匹配该图层：

```kdl
layer-rule {
    match namespace="^upe-popup$"
    // 可选：为该覆盖层设置合成器侧效果
}
```

### 主题与语言

主题为 Catppuccin，浅色用 Latte，深色用 Mocha，跟随桌面配色方案（xdg portal 或 GtkSettings）。内置样式表是 `crates/upe-gui/data/style.css`。`$XDG_CONFIG_HOME/upe/gtk.css`（默认 `~/.config/upe/gtk.css`）以用户优先级加载，可用 CSS 自定义属性覆盖，适合配合 matugen 或 pywal：

```css
:root { --accent: #f5c2e7; --accent-2: #89dceb; }
```

可用变量有 `--accent`、`--accent-2` 以及 Catppuccin 调色板名称，如 `--base`、`--mantle`、`--crust`、`--text`、`--surface0`、`--mauve`、`--blue`。

界面语言按 `LANG`、`LC_MESSAGES`、`LANGUAGE` 选择，支持 `zh_CN` 和 `C`（英文）。gettext 域为 `upe-gui`。

### 快捷键

列表页：`Ctrl+1` 待处理，`Ctrl+2` 历史，`Ctrl+W` 或 `Ctrl+Q` 关闭，`Esc` 拒绝，`Enter` 提交或批准。弹窗：`Enter` 批准，`Esc` 拒绝（仅含“好”按钮的消息请求中 `Esc` 等同于“好”），右上角 × 关闭弹窗但不处理请求。

## 前端准入

套接字使用内核凭据校验 UID。配置 `allow_cgroups` 后，前端还须匹配至少一项，且 `deny_cgroups` 优先于允许列表。以 `/` 开头的 glob 匹配完整的 cgroup 路径，其他 glob 匹配任一层组件；位于 cgroup 命名空间根（路径为 `/`）的进程没有组件，此时按完整路径匹配，因此 `deny_cgroups = ["*"]` 同样拒绝它。匹配来自内核报告的连接进程 cgroup，适用于 TUI、`list`、`state`、`answer`、`deny` 和 `cache clear`。同 UID 进程可能把自己移入已允许的 scope。让 agent 在看不到 `$XDG_RUNTIME_DIR/upe/` 的沙箱内运行，可阻止它直接访问前端。

请求详情中的可执行文件、调用者和 cgroup 信息来自内核及 procfs，可用来判断提示来源。历史仅在内存中记录 ID、类型、来源、处理状态和渠道；配置 `[daemon].audit_log` 后，可另行写入最小化的 JSONL 审计日志。

## 密码缓存与审计日志

密码缓存默认关闭，仅在 `config.toml` 配置 `[[cache]]` 规则时按顺序首次匹配 `secret` 请求（`confirm` 和 `message` 永不缓存）。命中缓存在分发 `serve`、前端和 `[hook]` 之前直接返回，并在历史与审计日志中将 `channel` 记为 `cache`；执行 `upe cache clear`（受相同 UID 与前端 cgroup 准入限制）可立即清空缓存。

```toml
[daemon]
max_pending_secs = 1800
audit_log = "~/.local/state/upe/audit.jsonl"

[[cache]]
match = { source = "pinentry" }
key = ["source", "gpg.keygrip"]
ttl_secs = 600
max_uses = 20
```

- **规则与键隔离**：`match` 支持 `source`、`kind`、`polkit_action` 和 `unit`（后两项支持 glob）；每条规则彼此隔离，任一 `key` 字段缺失或无效时直接跳过缓存。GnuPG pinentry 必须显式发送 `OPTION allow-external-password-cache`，只接受 `SETKEYINFO` 中 `n/` 或 `s/` 开头的 40 位十六进制 keygrip（规范化大小写并区分 `n/`、`s/` 与来源），并跳过 `SETREPEAT` 事务的两个提示。polkit 额外区分认证身份（`title`）与具体 PAM 提示。普通规则还会按内核观测到的请求者可执行文件、直接调用者与来源进行隔离。
- **失效与生命周期**：收到协议错误提示（如 pinentry 的 `SETERROR` 或 polkit 的错误消息）时立即擦除匹配缓存并在该次请求跳过缓存命中；到达 `ttl_secs` 时由后台定时器主动擦除，用满 `max_uses` 或执行 `upe cache clear` 时也会立即清零。仅在成功把答复写回请求方后才存入缓存，并阻止在清空、重试或守护进程关闭期间重插。
- **锁定内存与防转储**：启用缓存时，`uped` 设置 `PR_SET_DUMPABLE=0`，将缓存密文存放在独立预分配的页对齐匿名 `mmap` 区域（上限 64 条 × 8 KiB = 512 KiB），标记 `MADV_DONTDUMP` 与 `MADV_DONTFORK` 并以 `mlock` 锁定；条目失效、清空、退出与 `munlock` 前均执行易失清零。`systemd/uped.service` 配置了 `LimitMEMLOCK=1M` 与 `LimitCORE=0`。若锁定内存初始化失败（例如 `RLIMIT_MEMLOCK` 过低），`uped` 会输出不含密文的诊断日志并停用缓存，不退回未锁定内存，常规请求分发不受影响。
- **可选审计日志**：未配置 `[daemon].audit_log` 时不写文件；配置后支持以 `~/` 展开 `$HOME`（须为绝对路径或 `~/...` 且不能指向符号链接）。每条完成请求仅记录 `id`、`source`、`result` 和 `channel` 四个字段（绝不含密码、提示或敏感上下文），通过有界通道交由独立线程异步写入并在退出时刷盘，不阻塞 `uped` 事件循环。
