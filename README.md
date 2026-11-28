# upe

upe 将 GnuPG pinentry 和 SSH、sudo、Git 的 askpass 提示交给用户级 `uped`。可以在本机终端或 SSH 会话中的 `upe-tui` 查看请求、确认或输入密码。第一版覆盖项目计划的 M0 和 M1。

## 安装

### Fedora RPM

将 RPM 复制到 Fedora x86_64 主机，在 RPM 所在目录安装，然后用普通用户启用套接字。

```sh
sudo dnf install ./upe-0.1.0-1.fc44.x86_64.rpm
systemctl --user daemon-reload
systemctl --user enable --now uped.socket
upe state
```

RPM 将命令安装在 `/usr/bin`。接入 GnuPG、SSH、sudo 或 Git 时，使用 `/usr/bin/upe-pinentry` 和 `/usr/bin/upe-askpass`。

### 从源码安装

在 Linux 上用 Rust 1.89 及以上版本构建，然后安装到当前用户的目录。

```sh
cargo build --release --locked
install -Dm755 target/release/upe ~/.local/bin/upe
for applet in uped upe-tui upe-pinentry upe-askpass upe-polkit-agent; do
    ln -s upe ~/.local/bin/"$applet"
done
install -Dm644 systemd/uped.socket ~/.config/systemd/user/uped.socket
install -Dm644 systemd/uped.service ~/.config/systemd/user/uped.service
install -Dm644 systemd/upe-polkit-agent.service ~/.config/systemd/user/upe-polkit-agent.service
systemctl --user daemon-reload
systemctl --user enable --now uped.socket
```

把 `~/.local/bin` 加入本机和 SSH 会话的 `PATH`，或者直接使用绝对路径。套接字位于 `$XDG_RUNTIME_DIR/upe/`。若没有导出 `XDG_RUNTIME_DIR`，upe 使用 `/run/user/<当前 UID>/upe/`。没有 systemd 用户会话时，可以将 `XDG_RUNTIME_DIR` 指向当前用户的临时目录，并在前台启动 `upe uped`。

## 试用

在一个终端打开 `upe-tui`，或通过 `ssh -t host ~/.local/bin/upe-tui` 连接到运行 uped 的主机。在同一主机上的另一个终端提交测试请求：

```sh
upe ask --kind confirm '允许这个测试请求？'
upe ask '输入测试字符串'
```

TUI 以方向键选择请求，`Enter` 确认或打开掩码输入框，`n` 或 `d` 拒绝，`h` 查看最近 100 条结果，`q` 退出。提示到达时会发出 BEL。详情可用 Page Up 和 Page Down 滚动。消息可以按 Enter 确认已读。

```sh
upe list
upe list --json
upe answer ID --yes
printf '%s\n' '测试字符串' | upe answer ID
upe deny ID
upe state --json
upe away on --for 600
upe away off
```

`ID` 可用完整 UUID 或至少 4 位的唯一十六进制前缀。`upe answer` 从 stdin 读到 EOF 并去掉一个末尾 LF 或 CRLF。`upe ask` 成功时将密码及一行换行写到 stdout，确认或消息则只用退出状态报告结果。默认请求期限为 1800 秒，可通过 `upe ask --timeout SECONDS` 缩短，或以 `UPE_MAX_PENDING_SECS` 设置守护进程的上限。第一版的请求由所有已连接的 TUI 共享，先到的有效回复生效。`away` 和 SSH TUI 状态可查询，供后续路由规则使用。SSH 状态以会话环境、进程祖先和 cgroup 做尽力识别。

## 接入

在 `~/.gnupg/gpg-agent.conf` 中设置 `pinentry-program /home/YOU/.local/bin/upe-pinentry`，替换为自己的绝对路径，然后执行 `gpgconf --reload gpg-agent`。pinentry 支持密码、确认、消息以及新密码的重复输入。

```sh
export SSH_ASKPASS="$HOME/.local/bin/upe-askpass"
export SSH_ASKPASS_REQUIRE=force
export SUDO_ASKPASS="$HOME/.local/bin/upe-askpass"  # sudo -A
export GIT_ASKPASS="$HOME/.local/bin/upe-askpass"
```

`ssh-add -c` 的确认由 ssh-agent 发起。askpass 的密码须为单行，最长 1022 字节。运行 ssh-agent 的环境也需要有上述 SSH askpass 设置。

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

当前前端以 Unix 套接字凭据校验 UID。同 UID 且能访问套接字的进程可以提交和回答请求。请求详情中的可执行文件、调用者和 cgroup 信息来自内核及 procfs，可用来判断提示来源。历史仅在内存中记录 ID、类型、来源、处理状态和渠道。M2 起的 serve、图形会话状态及 cgroup 准入，以及后续的 systemd-ask-password 接入，仍按原项目计划推进。
