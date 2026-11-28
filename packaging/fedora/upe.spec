Name:           upe
Version:        0.1.0
Release:        1%{?dist}
Summary:        User-level broker for authentication prompts

# The project has not declared a license. This metadata is for local test builds.
License:        LicenseRef-Unspecified
Source0:        %{name}-%{version}.tar.gz

BuildRequires:  cargo
BuildRequires:  gcc
BuildRequires:  rust >= 1.89
BuildRequires:  systemd-rpm-macros

%description
upe forwards GnuPG pinentry, askpass, and polkit prompts to a per-user daemon.
A terminal interface and CLI can approve requests locally or over SSH.

%prep
%autosetup

%build
cargo build --release --locked --target-dir target

%install
install -Dpm 0755 target/release/upe %{buildroot}%{_bindir}/upe
for applet in uped upe-tui upe-pinentry upe-askpass upe-polkit-agent; do
    ln -s upe %{buildroot}%{_bindir}/"$applet"
done

install -Dpm 0644 systemd/uped.socket %{buildroot}%{_userunitdir}/uped.socket
install -pm 0644 systemd/uped.service %{buildroot}%{_userunitdir}/uped.service
sed -i 's|^ExecStart=.*|ExecStart=%{_bindir}/uped|' %{buildroot}%{_userunitdir}/uped.service
install -pm 0644 systemd/upe-polkit-agent.service %{buildroot}%{_userunitdir}/upe-polkit-agent.service
sed -i 's|^ExecStart=.*|ExecStart=%{_bindir}/upe-polkit-agent|' %{buildroot}%{_userunitdir}/upe-polkit-agent.service

%check
cargo test --locked --target-dir target

%post
%systemd_user_post uped.socket

%preun
%systemd_user_preun uped.socket uped.service upe-polkit-agent.service

%files
%doc README.md
%{_bindir}/upe
%{_bindir}/uped
%{_bindir}/upe-tui
%{_bindir}/upe-pinentry
%{_bindir}/upe-askpass
%{_bindir}/upe-polkit-agent
%{_userunitdir}/uped.service
%{_userunitdir}/uped.socket
%{_userunitdir}/upe-polkit-agent.service

%changelog
* Sat Nov 28 2026 Local build - 0.1.0-1
- Package the initial release and its systemd user units.
