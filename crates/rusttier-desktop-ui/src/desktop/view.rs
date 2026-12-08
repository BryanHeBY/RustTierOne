//! Render navigation and report live management snapshots to the window.

mod access;
mod diagnostics;
mod import_offer;
mod moon;
mod names;
mod networks;
mod peers;
mod settings;
mod speed_test;
mod values;

use std::path::PathBuf;
use std::sync::Arc;

use gpui_kit::component::Icon;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::InputState;
use gpui_kit::component::table::{TableEvent, TableState};
use gpui_kit::component::{ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;

use crate::management::{Action, NetworkOperation, Observation, Snapshot, View, ViewUpdates};
use crate::strings::{Strings, localized};
pub(super) use networks::network_status_label;
use peers::PeerTable;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Networks,
    Peers,
    Diagnostics,
    Settings,
}

pub(super) struct DesktopView {
    state_dir: PathBuf,
    language: Language,
    strings: &'static Strings,
    requests: crate::management::Requests,
    data: Arc<View>,
    _updates: Task<()>,
    page: Page,
    foreground: bool,
    selected_network: Option<String>,
    selected_peer: Option<String>,
    peer_table: Entity<TableState<PeerTable>>,
    content_scroll: ScrollHandle,
    leaving: Option<String>,
    joining: bool,
    join_id: Entity<InputState>,
    probe_address: Entity<InputState>,
    probe_port: Entity<InputState>,
    moon: moon::MoonForm,
    feedback: Option<String>,
    import_offer: bool,
    login_offer: bool,
    desktop_startup: Result<crate::platform::autostart::Status, String>,
    #[cfg(unix)]
    migration: Option<rusttier_management_client::migration::Report>,
    #[cfg(unix)]
    importing: bool,
}

impl DesktopView {
    pub(super) fn new(
        state_dir: PathBuf,
        language: Language,
        requests: crate::management::Requests,
        mut published: ViewUpdates,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let data = published.borrow_and_update().clone();
        cx.observe_window_activation(window, |view, window, cx| {
            view.foreground = window.is_window_active();
            if view.page == Page::Peers {
                view.observe_page(cx);
            }
            if view.page == Page::Settings {
                view.refresh_desktop_startup();
                cx.notify();
            }
        })
        .detach();
        let view = cx.weak_entity();
        let peer_table = cx.new(|cx| {
            let mut delegate = PeerTable::new(language);
            delegate.attach(view);
            TableState::new(delegate, window, cx)
                .col_movable(false)
                .col_selectable(false)
                .row_selectable(false)
        });
        cx.subscribe(&peer_table, |_, table, event: &TableEvent, cx| {
            if let TableEvent::ColumnWidthsChanged(widths) = event {
                table.update(cx, |table, cx| {
                    if table.delegate_mut().remember_widths(widths) {
                        table.refresh(cx);
                    }
                    cx.notify();
                });
                cx.notify();
            }
        })
        .detach();
        let updates = cx.spawn(async move |view, cx| {
            while published.changed().await.is_ok() {
                let mut current = published.borrow_and_update().clone();
                if view
                    .update(cx, |view, cx| {
                        if current.network_revision < view.data.network_revision {
                            Arc::make_mut(&mut current).retain_queued_network_operation(&view.data);
                        }
                        view.data = current;
                        cx.notify();
                    })
                    .is_err()
                {
                    break;
                }
            }
        });
        cx.on_release(|view, _| {
            let _ = view.requests.try_send(Action::Observe(Observation::None));
        })
        .detach();
        let import_offer = import_offer::available(&state_dir);
        let desktop_startup =
            crate::platform::autostart::status().map_err(|error| error.to_string());
        let login_offer = desktop_startup == Ok(crate::platform::autostart::Status::Off)
            && settings::login_offer_available();
        Self {
            state_dir,
            language,
            strings: Strings::for_language(language),
            requests,
            data,
            _updates: updates,
            page: Page::Networks,
            foreground: window.is_window_active(),
            selected_network: None,
            selected_peer: None,
            peer_table,
            content_scroll: ScrollHandle::new(),
            leaving: None,
            joining: false,
            join_id: cx.new(|cx| InputState::new(window, cx).placeholder("8056c2e21c000001")),
            probe_address: cx.new(|cx| {
                InputState::new(window, cx).placeholder(localized(
                    language,
                    "Overlay IP",
                    "组网 IP",
                ))
            }),
            probe_port: cx.new(|cx| {
                InputState::new(window, cx).placeholder(localized(
                    language,
                    "TCP port (optional)",
                    "TCP 端口（可选）",
                ))
            }),
            moon: moon::MoonForm::new(language, window, cx),
            feedback: None,
            import_offer,
            login_offer,
            desktop_startup,
            #[cfg(unix)]
            migration: None,
            #[cfg(unix)]
            importing: false,
        }
    }

    pub(super) fn open_network_from_tray(
        &mut self,
        network: Option<String>,
        enabled: Option<bool>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let mut changed = None;
        if let Some(id) = &network {
            let Some(member) = self
                .snapshot()
                .and_then(|snapshot| snapshot.networks.iter().find(|member| member.id == *id))
            else {
                return;
            };
            if let Some(enabled) = enabled
                && member.enabled == Some(!enabled)
            {
                changed = Some(NetworkOperation::One {
                    id: id.clone(),
                    enabled,
                });
            }
        }
        self.select_page(Page::Networks, cx);
        self.selected_network = network;
        self.leaving = None;
        self.joining = self.selected_network.is_none();
        if self.joining {
            self.join_id.update(cx, |input, cx| input.focus(window, cx));
        }
        if let Some(operation) = changed {
            self.change_networks(operation, cx);
        }
        cx.notify();
    }

    fn send(&mut self, action: Action, cx: &mut Context<Self>) {
        self.feedback = self
            .requests
            .try_send(action)
            .err()
            .map(|_| self.strings.busy.to_owned());
        cx.notify();
    }

    fn change_networks(&mut self, operation: NetworkOperation, cx: &mut Context<Self>) {
        if self.data.network_operation.is_some() {
            return;
        }
        let revision = self.data.network_revision + 1;
        self.send(
            Action::ChangeNetworks {
                revision,
                operation: operation.clone(),
            },
            cx,
        );
        if self.feedback.is_none() {
            let view = Arc::make_mut(&mut self.data);
            view.network_revision = revision;
            view.network_operation = Some(operation);
        }
    }

    fn select_page(&mut self, page: Page, cx: &mut Context<Self>) {
        self.page = page;
        if page == Page::Settings {
            self.refresh_desktop_startup();
            self.import_offer = import_offer::available(&self.state_dir);
        }
        self.content_scroll.set_offset(point(px(0.), px(0.)));
        self.observe_page(cx);
    }

    fn observe_page(&mut self, cx: &mut Context<Self>) {
        self.send(
            Action::Observe(match self.page {
                Page::Peers if self.foreground => Observation::Peers,
                Page::Settings => Observation::Settings,
                _ => Observation::None,
            }),
            cx,
        );
    }

    fn local(&self, en: &'static str, zh: &'static str) -> &'static str {
        localized(self.language, en, zh)
    }

    fn snapshot(&self) -> Option<&Snapshot> {
        self.data
            .result
            .as_ref()
            .and_then(|result| result.as_ref().ok())
    }
}

impl Render for DesktopView {
    fn render(&mut self, _: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme().clone();
        let node = self
            .snapshot()
            .map(|snapshot| snapshot.status.address.clone());
        let (state, state_color) = match &self.data.result {
            Some(Ok(snapshot)) => (
                self.strings.online_state(snapshot.status.online),
                if snapshot.status.online {
                    theme.success
                } else {
                    theme.muted_foreground
                },
            ),
            Some(Err(failure)) => (self.failure_title(failure), theme.warning),
            None => (self.strings.connecting, theme.muted_foreground),
        };
        let navigation = [
            (
                Page::Networks,
                "networks",
                self.local("Networks", "网络"),
                "navigation/network.svg",
            ),
            (
                Page::Peers,
                "peers",
                self.local("Peers", "对端"),
                "navigation/peers.svg",
            ),
            (
                Page::Diagnostics,
                "diagnostics",
                self.local("Diagnostics", "诊断"),
                "navigation/diagnostics.svg",
            ),
            (
                Page::Settings,
                "settings",
                self.local("Settings", "设置"),
                "navigation/settings.svg",
            ),
        ];
        let notice = self
            .feedback
            .as_ref()
            .or(self.data.notice.as_ref())
            .cloned();
        let sidebar = div()
            .flex()
            .items_center()
            .gap_2()
            .children(navigation.into_iter().map(|(page, id, label, icon)| {
                let button = Button::new(id)
                    .small()
                    .icon(Icon::default().path(icon))
                    .label(label);
                let button = if self.page == page {
                    button.primary()
                } else {
                    button.ghost()
                };
                button.on_click(cx.listener(move |view, _, _, cx| {
                    view.select_page(page, cx);
                }))
            }));
        let content = match self.page {
            Page::Networks => self.networks(cx).into_any_element(),
            Page::Peers => div()
                .flex()
                .flex_col()
                .gap_4()
                .child(self.moon_section(cx))
                .child(self.peers(cx))
                .into_any_element(),
            Page::Diagnostics => self.diagnostics(cx).into_any_element(),
            Page::Settings => self.settings(cx).into_any_element(),
        };
        div()
            .size_full()
            .flex()
            .flex_col()
            .bg(theme.background)
            .text_color(theme.foreground)
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .px_4()
                    .py_3()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(img(super::MARK).size(px(32.)))
                            .child(
                                div()
                                    .text_xl()
                                    .font_weight(FontWeight::SEMIBOLD)
                                    .child("RustTierOne"),
                            ),
                    )
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(status_badge(state, state_color, theme.foreground))
                            .when_some(node, |row, address| {
                                row.child(
                                    div()
                                        .flex()
                                        .items_center()
                                        .gap_1()
                                        .child(
                                            values::chip(
                                                "local-node-id",
                                                address.clone(),
                                                values::ChipRole::Id,
                                                &theme,
                                            )
                                            .text_sm(),
                                        )
                                        .child(values::copy_icon(
                                            "copy-node",
                                            self.local("Copy node ID", "复制节点 ID"),
                                            address,
                                        )),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .px_4()
                    .py_2()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(sidebar),
            )
            .child(
                div()
                    .id("main-content")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .track_scroll(&self.content_scroll)
                    .p_4()
                    .child(
                        div()
                            .flex()
                            .flex_col()
                            .gap_3()
                            .children(
                                (self.page != Page::Settings || !self.access_issue())
                                    .then(|| self.connection_panel(cx))
                                    .flatten(),
                            )
                            .when(self.login_offer && !self.import_offer, |page| {
                                page.child(self.login_offer_panel(cx))
                            })
                            .child(content),
                    ),
            )
            .when_some(notice, |window, notice| {
                window.child(
                    div()
                        .px_5()
                        .py_3()
                        .border_t_1()
                        .border_color(theme.border)
                        .text_sm()
                        .child(notice),
                )
            })
    }
}

fn status_badge(label: impl Into<SharedString>, color: Hsla, foreground: Hsla) -> Div {
    div()
        .flex()
        .items_center()
        .gap_1p5()
        .px_2()
        .py_0p5()
        .rounded_md()
        .bg(color.opacity(0.12))
        .text_color(foreground)
        .text_size(px(13.))
        .child(div().size(px(6.)).flex_none().rounded_full().bg(color))
        .child(label.into())
}
