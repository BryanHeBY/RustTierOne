//! Project the shared management view into a small native tray menu.

use rusttier_i18n::Language;
use tray_icon::menu::{Menu, MenuItem, PredefinedMenuItem, Submenu};

use super::view::network_status_label;
use crate::management::View;
use crate::strings::{Strings, localized};

pub(super) const OPEN: &str = "open";
pub(super) const JOIN: &str = "tray:join";
pub(super) const QUIT: &str = "quit";
pub(super) const COPY_NODE: &str = "tray:copy-node";

#[derive(PartialEq, Eq)]
pub(super) struct Model {
    node: Option<String>,
    status: &'static str,
    networks: Vec<NetworkRow>,
}

#[derive(PartialEq, Eq)]
struct NetworkRow {
    id: String,
    label: String,
    addresses: String,
    enabled: Option<bool>,
}

pub(super) enum Command {
    Copy(String),
    Details(String),
    SetEnabled { id: String, enabled: bool },
}

impl Model {
    /// None means the watch source closed. Never present a previous good
    /// snapshot as current after a failed poll or a stopped publisher.
    pub(super) fn from_view(view: Option<&View>, language: Language) -> Self {
        let strings = Strings::for_language(language);
        let unavailable = localized(language, "Service status unavailable", "服务状态不可用");
        let mut model = Self {
            node: None,
            status: unavailable,
            networks: Vec::new(),
        };
        let Some(view) = view else {
            return model;
        };
        match &view.result {
            Some(Ok(snapshot)) => {
                model.status = strings.online_state(snapshot.status.online);
                model.node = Some(snapshot.status.address.clone()).filter(|id| !id.is_empty());
                model.networks = snapshot
                    .networks
                    .iter()
                    .map(|network| {
                        let clean = bounded_name(&network.name);
                        let name = if clean.is_empty() {
                            &network.id
                        } else {
                            &clean
                        };
                        NetworkRow {
                            id: network.id.clone(),
                            label: format!(
                                "{name} · {}",
                                network_status_label(language, view, network)
                            ),
                            addresses: network.assigned_addresses.join("\n"),
                            enabled: view
                                .network_operation
                                .is_none()
                                .then_some(network.enabled)
                                .flatten(),
                        }
                    })
                    .collect();
            }
            None => model.status = strings.connecting,
            Some(Err(_)) => {}
        }
        model
    }

    pub(super) fn menu(&self, language: Language) -> tray_icon::menu::Result<Menu> {
        let local = |en, zh| localized(language, en, zh);
        let menu = Menu::new();
        let status = match &self.node {
            Some(node) => format!("{} · {node}", self.status),
            None => self.status.to_owned(),
        };
        menu.append_items(&[
            &MenuItem::new(status, false, None),
            &MenuItem::with_id(
                COPY_NODE,
                local("Copy Node ID", "复制节点 ID"),
                self.node.is_some(),
                None,
            ),
            &PredefinedMenuItem::separator(),
            &MenuItem::new(local("Networks", "网络"), false, None),
        ])?;

        if self.networks.is_empty() {
            let empty = if self.node.is_some() {
                local("No joined networks", "尚未加入网络")
            } else {
                local("Network status unavailable", "网络状态不可用")
            };
            menu.append(&MenuItem::new(empty, false, None))?;
        }
        // The service currently has one flat list of memberships. Keep one
        // Networks section rather than inventing persistent groups or adding
        // a separator between each network.
        for row in &self.networks {
            let network = Submenu::new(native_label(&row.label), true);
            network.append_items(&[
                &MenuItem::with_id(
                    format!("tray:details:{}", row.id),
                    local("Network details", "网络详情"),
                    true,
                    None,
                ),
                &MenuItem::with_id(
                    format!("tray:copy-addresses:{}", row.id),
                    local("Copy assigned IPs", "复制组网 IP"),
                    !row.addresses.is_empty(),
                    None,
                ),
            ])?;
            if let Some(enabled) = row.enabled {
                let (command, label) = if enabled {
                    ("pause", local("Pause network", "暂停网络"))
                } else {
                    ("resume", local("Enable network", "启用网络"))
                };
                network.append(&MenuItem::with_id(
                    format!("tray:{command}:{}", row.id),
                    label,
                    true,
                    None,
                ))?;
            }
            menu.append(&network)?;
        }
        menu.append_items(&[
            &PredefinedMenuItem::separator(),
            &MenuItem::with_id(
                JOIN,
                local("Join network…", "加入网络…"),
                self.node.is_some(),
                None,
            ),
            &MenuItem::with_id(
                OPEN,
                local("Open RustTierOne", "打开 RustTierOne"),
                true,
                None,
            ),
            &MenuItem::with_id(QUIT, local("Quit tray", "退出托盘"), true, None),
        ])?;
        Ok(menu)
    }

    /// Resolve against the current model: a native menu can emit an event
    /// from an item that stopped being valid after a refresh.
    pub(super) fn resolve(&self, item: &str) -> Option<Command> {
        if item == COPY_NODE {
            return self.node.clone().map(Command::Copy);
        }
        let (verb, id) = item.strip_prefix("tray:")?.split_once(':')?;
        let network = self.networks.iter().find(|row| row.id == id)?;
        match verb {
            "details" => Some(Command::Details(network.id.clone())),
            "copy-addresses" if !network.addresses.is_empty() => {
                Some(Command::Copy(network.addresses.clone()))
            }
            "pause" if network.enabled == Some(true) => Some(Command::SetEnabled {
                id: network.id.clone(),
                enabled: false,
            }),
            "resume" if network.enabled == Some(false) => Some(Command::SetEnabled {
                id: network.id.clone(),
                enabled: true,
            }),
            _ => None,
        }
    }

    pub(super) fn can_join(&self) -> bool {
        self.node.is_some()
    }
}

fn bounded_name(input: &str) -> String {
    let mut name = String::new();
    for (index, ch) in input
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .chars()
        .filter(|ch| !ch.is_control())
        .enumerate()
    {
        if index == 48 {
            name.push('…');
            break;
        }
        name.push(ch);
    }
    name
}

fn native_label(label: &str) -> String {
    // The native menu library uses '&' as its mnemonic syntax, including
    // when translating to the freedesktop tray protocol.
    label.replace('&', "&&")
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::management::{ConnectionFailure, NetworkOperation, Snapshot};

    fn live() -> View {
        let mut snapshot: Snapshot = {
            use crate::management::Status;
            Snapshot {
                status: Status {
                    address: "0123456789".into(),
                    online: true,
                    tcp_fallback_active: false,
                },
                networks: Vec::new(),
                peers: Arc::default(),
                peer_error: None,
                moons: None,
                peer_names: None,
                speed_test_responder: None,
                peer_speed_test: false,
                moon_speed_test: false,
            }
        };
        for (id, name, enabled, state) in [
            ("1", "Example\nWi-Fi", Some(true), "OK"),
            ("2", "", Some(true), "REQUESTING_CONFIGURATION"),
            ("3", "Private", Some(true), "AUTHENTICATION_REQUIRED"),
            ("4", "Disabled", Some(false), "OK"),
        ] {
            snapshot.networks.push(serde_json::from_value(serde_json::json!({
                "id":id, "name":name, "enabled":enabled, "status":state,
                "portDeviceName":"", "assignedAddresses":if id == "1" { vec!["192.0.2.5/24"] } else { vec![] },
                "allowManaged":true, "allowGlobal":false, "allowDefault":false, "allowDNS":false,
            })).unwrap());
        }
        View {
            result: Some(Ok(snapshot)),
            ..View::default()
        }
    }

    #[test]
    fn projects_membership_state_and_resolves_current_actions() {
        let mut view = live();
        let model = Model::from_view(Some(&view), Language::English);
        assert_eq!(model.status, "Online");
        assert_eq!(
            model
                .networks
                .iter()
                .map(|row| row.label.as_str())
                .collect::<Vec<_>>(),
            [
                "Example Wi-Fi · Connected",
                "2 · Requesting configuration",
                "Private · Sign-in required",
                "Disabled · Paused"
            ]
        );
        assert!(matches!(model.resolve(COPY_NODE), Some(Command::Copy(id)) if id == "0123456789"));
        assert!(
            matches!(model.resolve("tray:copy-addresses:1"), Some(Command::Copy(ips)) if ips == "192.0.2.5/24")
        );
        assert!(matches!(
            model.resolve("tray:resume:4"),
            Some(Command::SetEnabled { enabled: true, .. })
        ));
        assert!(model.resolve("tray:resume:1").is_none());

        view.network_operation = Some(NetworkOperation::One {
            id: "4".into(),
            enabled: true,
        });
        let pending = Model::from_view(Some(&view), Language::SimplifiedChinese);
        assert_eq!(pending.networks[3].label, "Disabled · 等待连接");
        assert!(pending.resolve("tray:resume:4").is_none());
        assert!(pending.resolve("tray:pause:1").is_none());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn native_menu_separates_sections_but_not_network_rows() {
        use tray_icon::menu::MenuItemKind;

        let view = live();
        let menu = Model::from_view(Some(&view), Language::English)
            .menu(Language::English)
            .unwrap();
        let items = menu.items();
        assert!(matches!(items[2], MenuItemKind::Predefined(_)));
        // Four adjacent memberships, each with its own submenu.
        for item in &items[4..8] {
            assert!(matches!(item, MenuItemKind::Submenu(_)));
        }
        assert!(matches!(items[8], MenuItemKind::Predefined(_)));
        assert!(matches!(&items[9], MenuItemKind::MenuItem(join) if join.id().as_ref() == JOIN));
        assert_eq!(
            items
                .iter()
                .filter(|item| matches!(item, MenuItemKind::Predefined(_)))
                .count(),
            2
        );
    }

    #[test]
    fn unavailable_models_do_not_keep_previous_memberships_or_commands() {
        let mut view = live();
        view.result
            .as_mut()
            .unwrap()
            .as_mut()
            .unwrap()
            .status
            .online = false;
        let model = Model::from_view(Some(&view), Language::English);
        assert_eq!(model.status, "Offline");
        assert_eq!(model.networks.len(), 4);
        view.result = Some(Err(ConnectionFailure::Unavailable));
        for source in [Some(&view), None] {
            let unavailable = Model::from_view(source, Language::English);
            assert_eq!(unavailable.status, "Service status unavailable");
            assert!(unavailable.networks.is_empty());
            assert!(unavailable.resolve("tray:details:1").is_none());
            assert!(unavailable.resolve(COPY_NODE).is_none());
            assert!(!unavailable.can_join());
        }
    }
}
