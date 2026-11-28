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
for applet in uped upe-tui upe-pinentry upe-askpass; do
    ln -s upe ~/.local/bin/"$applet"
done
install -Dm644 systemd/uped.socket ~/.config/systemd/user/uped.socket
install -Dm644 systemd/uped.service ~/.config/systemd/user/uped.service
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

当前前端以 Unix 套接字凭据校验 UID。同 UID 且能访问套接字的进程可以提交和回答请求。请求详情中的可执行文件、调用者和 cgroup 信息来自内核及 procfs，可用来判断提示来源。历史仅在内存中记录 ID、类型、来源、处理状态和渠道。M2 起的 serve、图形会话状态及 cgroup 准入，以及后续的 polkit 和 systemd-ask-password 接入，仍按原项目计划推进。
