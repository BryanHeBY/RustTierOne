//! Select a membership and edit its local policies without changing other networks.

use super::values::{ChipRole, chip, copy_icon, neutral_chip};

use crate::management::NetworkOperation;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::Input;
use gpui_kit::component::switch::Switch;
use gpui_kit::component::{ActiveTheme, Disableable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::{DesktopView, status_badge};
use crate::management::{self, Action, Network, View};
use crate::strings::{Strings, localized};
use rusttier_i18n::Language;

impl DesktopView {
    pub(super) fn networks(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let networks = self
            .snapshot()
            .map_or(&[][..], |snapshot| snapshot.networks.as_slice());
        let selected = self
            .selected_network
            .as_ref()
            .and_then(|id| networks.iter().find(|network| &network.id == id))
            .or_else(|| networks.first());
        let list = div()
            .flex()
            .flex_col()
            .gap_3()
            .w(px(250.))
            .flex_shrink_0()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.local("Joined networks", "已加入网络")),
                    )
                    .child(
                        Button::new("add-network")
                            .primary()
                            .label(self.strings.join_button)
                            .on_click(cx.listener(|view, _, window, cx| {
                                view.joining = !view.joining;
                                if view.joining {
                                    view.join_id.update(cx, |input, cx| input.focus(window, cx));
                                }
                                cx.notify();
                            })),
                    ),
            )
            .when(
                networks.len() > 1 && networks.iter().all(|network| network.enabled.is_some()),
                |list| {
                    list.child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap_2()
                            .child(
                                Button::new("enable-all-networks")
                                    .outline()
                                    .label(self.local("Enable all", "全部开启"))
                                    .disabled(
                                        self.data.network_operation.is_some()
                                            || networks
                                                .iter()
                                                .all(|network| network.enabled == Some(true)),
                                    )
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.change_networks(
                                            NetworkOperation::All { enabled: true },
                                            cx,
                                        )
                                    })),
                            )
                            .child(
                                Button::new("disable-all-networks")
                                    .outline()
                                    .label(self.local("Disable all", "全部关闭"))
                                    .disabled(
                                        self.data.network_operation.is_some()
                                            || networks
                                                .iter()
                                                .all(|network| network.enabled == Some(false)),
                                    )
                                    .on_click(cx.listener(|view, _, _, cx| {
                                        view.change_networks(
                                            NetworkOperation::All { enabled: false },
                                            cx,
                                        )
                                    })),
                            ),
                    )
                },
            )
            .children(networks.iter().map(|network| {
                let id = network.id.clone();
                let active = selected.is_some_and(|selected| selected.id == network.id);
                div()
                    .id(SharedString::from(id.clone()))
                    .flex()
                    .items_center()
                    .rounded_md()
                    .border_1()
                    .border_color(if active { theme.primary } else { theme.border })
                    .bg(if active {
                        theme.accent
                    } else {
                        theme.background
                    })
                    .child(
                        div()
                            .id("select-network")
                            .flex_1()
                            .min_w_0()
                            .flex()
                            .flex_col()
                            .cursor_pointer()
                            .gap_1()
                            .p_3()
                            .child(div().flex().items_center().gap_2().min_w_0().child(
                                if network.name.is_empty() {
                                    neutral_chip(self.strings.unnamed, ChipRole::NetworkName, theme)
                                        .into_any_element()
                                } else {
                                    chip(
                                        "network-list-name",
                                        network.name.clone(),
                                        ChipRole::NetworkName,
                                        theme,
                                    )
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .into_any_element()
                                },
                            ))
                            .child(
                                div()
                                    .text_xs()
                                    .text_color(theme.muted_foreground)
                                    .flex()
                                    .items_center()
                                    .gap_1()
                                    .child(chip(
                                        "network-list-id",
                                        network.id.clone(),
                                        ChipRole::Id,
                                        theme,
                                    ))
                                    .child(copy_icon(
                                        "copy-network-list-id",
                                        self.local("Copy network ID", "复制网络 ID"),
                                        network.id.clone(),
                                    )),
                            )
                            .child(network_interface_and_ips(network, theme, "network-list"))
                            .child(div().text_sm().child(network_status_label(
                                self.language,
                                &self.data,
                                network,
                            )))
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.selected_network = Some(id.clone());
                                view.leaving = None;
                                view.joining = false;
                                cx.notify();
                            })),
                    )
                    .when_some(network.enabled, |card, enabled| {
                        let tooltip = if self.data.network_operation.is_some() {
                            self.local("Applying…", "正在应用…")
                        } else if enabled {
                            self.local("Pause this network", "暂停此网络")
                        } else {
                            self.local("Enable this network", "启用此网络")
                        };
                        card.child(
                            div().flex_shrink_0().pr_3().child(
                                self.network_switch("network-list-switch", network, enabled, cx)
                                    .accessibility_label(format!(
                                        "{} · {}",
                                        self.local("Enable network", "启用网络"),
                                        network.id,
                                    ))
                                    .tooltip(tooltip),
                            ),
                        )
                    })
            }));
        let detail = if self.joining {
            self.join_form(cx).into_any_element()
        } else if let Some(network) = selected {
            let competing_default = networks.iter().any(|other| {
                other.id != network.id && other.enabled != Some(false) && other.allow_default
            });
            self.network_detail(network, competing_default, cx)
                .into_any_element()
        } else {
            div()
                .flex()
                .flex_col()
                .gap_2()
                .child(
                    div()
                        .text_lg()
                        .font_weight(FontWeight::SEMIBOLD)
                        .child(self.local("Join your first network", "加入第一个网络")),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(theme.muted_foreground)
                        .child(self.strings.join_description),
                )
                .into_any_element()
        };
        div().flex().gap_5().w_full().child(list).child(
            div()
                .flex_1()
                .min_w_0()
                .p_4()
                .rounded_lg()
                .border_1()
                .border_color(theme.border)
                .child(detail),
        )
    }

    fn join_form(&self, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.strings.join_title),
            )
            .child(div().text_sm().child(self.strings.join_description))
            .child(Input::new(&self.join_id))
            .child(
                Button::new("join-confirm")
                    .primary()
                    .label(self.strings.join_button)
                    .on_click(cx.listener(|view, _, _, cx| {
                        let id = view.join_id.read(cx).value().trim().to_ascii_lowercase();
                        if !management::is_network_id(&id) {
                            view.feedback = Some(view.strings.invalid_network_id.to_owned());
                            cx.notify();
                            return;
                        }
                        view.selected_network = Some(id.clone());
                        view.joining = false;
                        view.send(Action::Join(id), cx);
                    })),
            )
    }

    fn network_detail(
        &self,
        network: &Network,
        competing_default: bool,
        cx: &Context<Self>,
    ) -> Div {
        let theme = cx.theme();
        let id = network.id.clone();
        let properties = [
            ("allowManaged", self.strings.managed, network.allow_managed),
            ("allowGlobal", self.strings.global, network.allow_global),
            (
                "allowDefault",
                self.strings.default_route,
                network.allow_default,
            ),
            ("allowDNS", self.strings.dns, network.allow_dns),
        ];
        let confirming = self.leaving.as_ref() == Some(&id);
        let leave_id = id.clone();
        let show_diagnostics = network.status == "PORT_ERROR";
        let status_color = if self.data.network_enabling(network) {
            theme.warning
        } else if network.enabled == Some(false) {
            theme.muted_foreground
        } else if network.status == "OK" {
            theme.success
        } else {
            theme.warning
        };
        let updating = self.data.network_operation.is_some();
        div().flex().flex_col().gap_3()
            .child(div().flex().flex_wrap().items_center().justify_between().gap_3()
                .child(div().flex().flex_wrap().items_center().gap_2()
                    .child(if network.name.is_empty() {
                        neutral_chip(self.strings.unnamed, ChipRole::NetworkName, theme).into_any_element()
                    } else {
                        chip("network-detail-name", network.name.clone(), ChipRole::NetworkName, theme)
                            .font_weight(FontWeight::SEMIBOLD)
                            .into_any_element()
                    })
                    .child(status_badge(network_status_label(self.language, &self.data, network), status_color, theme.foreground)))
                .when_some(network.enabled, |row, enabled| {
                    row.child(self.network_switch("enable-network", network, enabled, cx)
                        .label(if updating { self.local("Applying…", "正在应用…") } else { self.local("Enable this network", "启用此网络") }))
                }))
            .child(div().flex().items_center().gap_1().text_sm().text_color(theme.muted_foreground)
                .child(chip("network-detail-id", id.clone(), ChipRole::Id, theme))
                .child(copy_icon("copy-network-detail-id", self.local("Copy network ID", "复制网络 ID"), id.clone())))
            .child(network_interface_and_ips(network, theme, "network-detail"))
            .when_some(network.login_url.clone().filter(|url| !url.is_empty() && network.status == "AUTHENTICATION_REQUIRED"), |pane, url| {
                pane.child(Button::new("sign-in").primary().label(self.strings.sign_in).on_click(cx.listener(move |view, _, _, cx| {
                    view.feedback = crate::platform::open_login(&url).err().map(|error| error.to_string());
                    cx.notify();
                })))
            })
            .when(network.status == "ACCESS_DENIED", |pane| {
                let node_id = self.snapshot().map(|snapshot| snapshot.status.address.clone());
                pane.when_some(node_id, |pane, node_id| {
                    pane.child(Button::new("copy-node-for-approval").outline().label(self.local("Copy node ID", "复制节点 ID"))
                        .on_click(move |_, _, cx| cx.write_to_clipboard(ClipboardItem::new_string(node_id.clone()))))
                })
            })
            .when(show_diagnostics, |pane| pane.child(Button::new("open-diagnostics").outline()
                .label(self.local("Open diagnostics", "打开诊断"))
                .on_click(cx.listener(|view, _, _, cx| { view.page = super::Page::Diagnostics; cx.notify(); }))))
            .child(div().border_t_1().border_color(theme.border).pt_3()
                .font_weight(FontWeight::SEMIBOLD).child(self.local("Local network policy", "本机网络策略")))
            .children(properties.into_iter().map(|(key, label, checked)| {
                let id = id.clone();
                Switch::new(key).label(label).checked(checked)
                    .on_change(cx.listener(move |view, value, _, cx| view.send(Action::Set { id: id.clone(), key, value: *value }, cx)))
            }))
            .when(competing_default, |pane| pane.child(div().text_sm().text_color(theme.muted_foreground).child(self.local(
                "Another network also allows default routes. The operating system chooses the active route.",
                "另一个网络也允许默认路由。实际采用哪条路由由操作系统决定。",
            ))))
            .when(confirming, |pane| pane.child(div().text_sm().child(self.local(
                "Leaving removes this membership and its saved local policy.", "退出后会删除此网络成员身份及本机策略。",
            ))))
            .child(div().flex().gap_2()
                .child(Button::new("leave-network").danger().label(self.strings.leave)
                    .on_click(cx.listener(move |view, _, _, cx| {
                        if view.leaving.as_ref() == Some(&leave_id) {
                            view.leaving = None;
                            view.send(Action::Leave(leave_id.clone()), cx);
                        } else {
                            view.leaving = Some(leave_id.clone());
                            cx.notify();
                        }
                    })))
                .when(confirming, |row| row.child(Button::new("leave-cancel").ghost().label(self.local("Cancel", "取消"))
                    .on_click(cx.listener(|view, _, _, cx| { view.leaving = None; cx.notify(); })))))
    }

    fn network_switch(
        &self,
        control_id: &'static str,
        network: &Network,
        enabled: bool,
        cx: &Context<Self>,
    ) -> Switch {
        let id = network.id.clone();
        Switch::new(control_id)
            .checked(
                self.data
                    .pending_network_enabled(network)
                    .unwrap_or(enabled),
            )
            .color(cx.theme().success)
            .disabled(self.data.network_operation.is_some())
            .on_change(cx.listener(move |view, value, _, cx| {
                view.change_networks(
                    NetworkOperation::One {
                        id: id.clone(),
                        enabled: *value,
                    },
                    cx,
                );
            }))
    }
}

pub(in crate::desktop) fn network_status_label(
    language: Language,
    view: &View,
    network: &Network,
) -> &'static str {
    if view.network_enabling(network) {
        localized(language, "Waiting to connect", "等待连接")
    } else if network.enabled == Some(false) {
        localized(language, "Paused", "已暂停")
    } else {
        Strings::for_language(language).network_status(&network.status)
    }
}

fn network_interface_and_ips(
    network: &Network,
    theme: &gpui_kit::component::Theme,
    scope: &'static str,
) -> Div {
    div()
        .flex()
        .flex_wrap()
        .items_center()
        .gap_1()
        .text_xs()
        .when(
            !network.port_device_name.is_empty() && network.port_device_name != "-",
            |row| {
                row.child(chip(
                    SharedString::from(format!("{scope}-interface")),
                    network.port_device_name.clone(),
                    ChipRole::Interface,
                    theme,
                ))
            },
        )
        .children(
            network
                .assigned_addresses
                .iter()
                .filter(|address| !address.is_empty() && address.as_str() != "-")
                .enumerate()
                .map(|(index, address)| {
                    chip((scope, index), address.clone(), ChipRole::Address, theme)
                }),
        )
}
