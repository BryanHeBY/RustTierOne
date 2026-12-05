//! Build and display the notification area's network and service actions.

use std::ptr;

use windows_sys::Win32::Foundation::{HWND, POINT};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, CreatePopupMenu, DestroyMenu, GetCursorPos, HMENU, MF_CHECKED, MF_GRAYED,
    MF_POPUP, MF_SEPARATOR, MF_STRING, PostMessageW, SetForegroundWindow, TPM_NONOTIFY,
    TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, WM_NULL,
};

use crate::management::{Action, Network, Snapshot};
use crate::strings::Strings;

use super::wide;

pub(super) enum MenuAction {
    Request(Action),
    Join,
    Import,
    Authorize,
    Login(String),
    Exit,
}

struct Menu(HMENU);

impl Menu {
    fn new() -> Self {
        // SAFETY: The caller owns the popup handle returned by Windows.
        Self(unsafe { CreatePopupMenu() })
    }

    fn add(&self, flags: u32, id: usize, title: &str) -> bool {
        let text = wide(title);
        // SAFETY: The menu is live and AppendMenu copies this NUL-terminated text.
        unsafe { AppendMenuW(self.0, flags, id, text.as_ptr()) != 0 }
    }

    fn action(&self, flags: u32, title: &str, table: &mut Vec<MenuAction>, action: MenuAction) {
        table.push(action);
        self.add(flags, table.len(), title);
    }
}

impl Drop for Menu {
    fn drop(&mut self) {
        // SAFETY: Appending a submenu transfers it to its parent, so only owners reach this drop.
        unsafe { DestroyMenu(self.0) };
    }
}

pub(super) fn choose(
    window: HWND,
    snapshot: Option<&Result<Snapshot, String>>,
    strings: &Strings,
) -> Option<MenuAction> {
    let menu = Menu::new();
    let mut actions = Vec::new();
    match snapshot {
        Some(Ok(snapshot)) => {
            let state = strings.online_state(snapshot.status.online);
            menu.add(
                MF_GRAYED,
                0,
                &label(&format!("{state} · {}", snapshot.status.address)),
            );
            for network in snapshot.networks.iter().take(128) {
                add_network(&menu, &mut actions, network, strings);
            }
            menu.action(MF_STRING, strings.joining, &mut actions, MenuAction::Join);
        }
        Some(Err(error)) => {
            menu.add(
                MF_GRAYED,
                0,
                &label(&format!("{} · {error}", strings.service_unavailable)),
            );
        }
        None => {
            menu.add(MF_GRAYED, 0, strings.connecting);
        }
    }
    menu.add(MF_SEPARATOR, 0, "");
    menu.action(MF_STRING, strings.import, &mut actions, MenuAction::Import);
    menu.action(
        MF_STRING,
        strings.authorize,
        &mut actions,
        MenuAction::Authorize,
    );
    menu.action(
        MF_STRING,
        strings.refresh,
        &mut actions,
        MenuAction::Request(Action::Refresh),
    );
    menu.action(MF_STRING, strings.exit, &mut actions, MenuAction::Exit);
    let mut point = POINT::default();
    // SAFETY: The cursor result and menu/window handles are valid for this synchronous popup.
    let selected = unsafe {
        if GetCursorPos(&mut point) == 0 {
            return None;
        }
        SetForegroundWindow(window);
        let id = TrackPopupMenu(
            menu.0,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            window,
            ptr::null(),
        );
        PostMessageW(window, WM_NULL, 0, 0);
        id
    };
    let index = (selected as usize).checked_sub(1)?;
    actions.into_iter().nth(index)
}

fn add_network(menu: &Menu, actions: &mut Vec<MenuAction>, network: &Network, strings: &Strings) {
    let submenu = Menu::new();
    submenu.add(MF_GRAYED, 0, strings.network_status(&network.status));
    if let Some(url) = network.login_url.as_deref().filter(|url| browser_url(url)) {
        submenu.action(
            MF_STRING,
            strings.sign_in,
            actions,
            MenuAction::Login(url.into()),
        );
    }
    for (title, key, selected) in [
        (strings.managed, "allowManaged", network.allow_managed),
        (strings.global, "allowGlobal", network.allow_global),
        (strings.default_route, "allowDefault", network.allow_default),
        (strings.dns, "allowDNS", network.allow_dns),
    ] {
        let flags = MF_STRING | if selected { MF_CHECKED } else { 0 };
        submenu.action(
            flags,
            title,
            actions,
            MenuAction::Request(Action::Set {
                id: network.id.clone(),
                key,
                value: !selected,
            }),
        );
    }
    submenu.action(
        MF_STRING,
        strings.leave,
        actions,
        MenuAction::Request(Action::Leave(network.id.clone())),
    );
    let name = if network.name.is_empty() {
        strings.unnamed
    } else {
        &network.name
    };
    let title = format!("{} · {}", label(name), network.id);
    if menu.add(MF_POPUP, submenu.0 as usize, &title) {
        std::mem::forget(submenu)
    }
}

fn browser_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(char::is_control)
}

fn label(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect::<String>()
        .replace('&', "&&")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitizes_menu_labels_and_only_opens_web_urls() {
        assert_eq!(label("R&D\nNetwork"), "R&&DNetwork");
        assert!(!browser_url("file:///local.exe"));
    }
}
