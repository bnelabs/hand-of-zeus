%define _build_id_links none
%define debug_package %{nil}
%define __os_install_post %{nil}

Name:           hand-of-zeus
Version:        %{_version}
Release:        1%{?dist}
Summary:        Reverse-engineering workstation, typed SSA decompiler, and MCP server
License:        LicenseRef-MITNC-1.1
URL:            https://github.com/bnelabs/hand-of-zeus
BuildArch:      %{_arch}
AutoReqProv:    no
Requires:       gtk3
Requires:       libxkbcommon
Requires:       mesa-libGL
Requires:       wayland-client

%description
Hand of Zeus (HoZ) — Written in shadow; read in the light.
Reverse-engineering workstation, typed Value+Memory SSA decompiler,
firmware and protocol analysis, C11 rehosting, and a 43-tool MCP server.

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}
cp -a %{_stagedir}/* %{buildroot}/

%files
/usr/bin/zeus
/usr/bin/zeus-headless
/usr/bin/zeus-stub
/usr/bin/zeus-sync
/usr/share/applications/hand-of-zeus.desktop
/usr/share/icons/hicolor/*/apps/hand-of-zeus.png
/usr/share/doc/hand-of-zeus/LICENSE
/usr/share/doc/hand-of-zeus/CREDITS.md
/usr/share/doc/hand-of-zeus/README.md
