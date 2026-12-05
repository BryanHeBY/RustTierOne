Name:           rusttier-one
Version:        %{rusttier_version}
Release:        3%{?dist}
Summary:        RustTier One overlay networking client
License:        Apache-2.0 AND MPL-2.0
URL:            https://github.com/BryanHeBY/RustTierOne
ExclusiveArch:  x86_64 aarch64
Requires:       iproute
Requires:       systemd
%global debug_package %{nil}

%description
RustTier One provides a ZeroTier-compatible daemon, management CLI and
identity utility.

%package -n rusttier-desktop
Summary:        Desktop interface for RustTier One
License:        Apache-2.0
Requires:       %{name}%{?_isa} = %{version}-%{release}
Requires:       fontconfig
Requires:       /usr/bin/pkexec
Requires:       shadow-utils

%description -n rusttier-desktop
Manage RustTier networks and the local service from the desktop and tray.

%install
mkdir -p %{buildroot}
cp -a %{rusttier_payload}/one/. %{buildroot}/
cp -a %{rusttier_payload}/desktop/. %{buildroot}/

%post
/usr/bin/systemd-sysusers rusttier-one.conf
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "$1" -eq 1 ]; then
        systemctl preset rusttier-one.service >/dev/null 2>&1 || :
    fi
fi

%post -n rusttier-desktop
if [ "$1" -eq 1 ]; then
    /usr/lib/rusttier/desktop-install-note
fi

%preun
if [ "$1" -eq 0 ] && [ -d /run/systemd/system ]; then
    systemctl --no-reload disable --now rusttier-one.service >/dev/null 2>&1 || :
fi

%postun
if [ -d /run/systemd/system ]; then
    systemctl daemon-reload >/dev/null 2>&1 || :
    if [ "$1" -ge 1 ]; then
        systemctl try-restart rusttier-one.service >/dev/null 2>&1 || :
    fi
fi

%files
%license /usr/share/licenses/rusttier-one/
/usr/bin/rusttier-one
/usr/bin/rusttier-cli
/usr/bin/rusttier-idtool
/usr/lib/systemd/system/rusttier-one.service
/usr/lib/sysusers.d/rusttier-one.conf

%files -n rusttier-desktop
%license /usr/share/licenses/rusttier-desktop/
/usr/bin/rusttier-desktop-ui
/usr/lib/rusttier/desktop-install-note
/usr/lib/rusttier/grant-desktop-access
/usr/share/applications/org.rusttier.desktop.desktop
/usr/share/icons/hicolor/scalable/apps/org.rusttier.desktop.svg
/usr/share/polkit-1/actions/org.rusttier.one.desktop-access.policy
