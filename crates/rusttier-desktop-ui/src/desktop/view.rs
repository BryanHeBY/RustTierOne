//! Render navigation and report live management snapshots to the window.

mod diagnostics;
mod networks;
mod peers;

use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::InputState;
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;

use crate::management::{Action, Snapshot, View};
use crate::strings::{Strings, localized};

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Networks,
    Peers,
    Diagnostics,
}

pub(super) struct DesktopView {
    state_dir: PathBuf,
    language: Language,
    strings: &'static Strings,
    requests: SyncSender<Action>,
    data: View,
    page: Page,
    selected_network: Option<String>,
    selected_peer: Option<String>,
    leaving: Option<String>,
    joining: bool,
    join_id: Entity<InputState>,
    probe_address: Entity<InputState>,
    probe_port: Entity<InputState>,
    feedback: Option<String>,
    #[cfg(unix)]
    migration: Option<rusttier_management_client::migration::Report>,
    #[cfg(unix)]
    importing: bool,
}

impl DesktopView {
    pub(super) fn new(
        state_dir: PathBuf,
        language: Language,
        requests: SyncSender<Action>,
        published: Arc<Mutex<View>>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Self {
        let executor = cx.background_executor().clone();
        cx.spawn(async move |view, cx| {
            loop {
                executor.timer(Duration::from_millis(200)).await;
                let current = published.lock().unwrap().clone();
                if view
                    .update(cx, |view, cx| {
                        if view.data != current {
                            view.data = current;
                            cx.notify();
                        }
                    })
                    .is_err()
                {
                    break;
                }
            }
        })
        .detach();
        cx.on_release(|view, _| {
            let _ = view.requests.try_send(Action::Peers(false));
        })
        .detach();
        Self {
            state_dir,
            language,
            strings: Strings::for_language(language),
            requests,
            data: View::default(),
            page: Page::Networks,
            selected_network: None,
            selected_peer: None,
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
            feedback: None,
            #[cfg(unix)]
            migration: None,
            #[cfg(unix)]
            importing: false,
        }
    }

    fn send(&mut self, action: Action, cx: &mut Context<Self>) {
        self.feedback = self
            .requests
            .try_send(action)
            .err()
            .map(|_| self.strings.busy.to_owned());
        cx.notify();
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
    fn render(&mut self, _window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let theme = cx.theme();
        let node = self
            .snapshot()
            .map(|snapshot| snapshot.status.address.clone());
        let state = match &self.data.result {
            Some(Ok(snapshot)) => self.strings.online_state(snapshot.status.online),
            Some(Err(_)) => self.strings.service_unavailable,
            None => self.strings.connecting,
        };
        let navigation = [
            (Page::Networks, "networks", self.local("Networks", "网络")),
            (Page::Peers, "peers", self.local("Peers", "对端")),
            (
                Page::Diagnostics,
                "diagnostics",
                self.local("Diagnostics", "诊断"),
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
            .gap_3()
            .children(navigation.into_iter().map(|(page, id, label)| {
                let button = Button::new(id).label(label);
                let button = if self.page == page {
                    button.primary()
                } else {
                    button.ghost()
                };
                button.on_click(cx.listener(move |view, _, _, cx| {
                    view.page = page;
                    view.send(Action::Peers(page == Page::Peers), cx);
                }))
            }));
        let content = match self.page {
            Page::Networks => self.networks(cx).into_any_element(),
            Page::Peers => self.peers(cx).into_any_element(),
            Page::Diagnostics => self.diagnostics(cx).into_any_element(),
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
                    .p_5()
                    .border_b_1()
                    .border_color(theme.border)
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap_3()
                            .child(img(super::MARK).size(px(38.)))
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
                            .child(
                                div()
                                    .text_sm()
                                    .text_color(theme.muted_foreground)
                                    .child(state),
                            )
                            .when_some(node, |row, address| {
                                let copy = address.clone();
                                row.child(
                                    Button::new("copy-node").outline().label(address).on_click(
                                        move |_, _, cx| {
                                            cx.write_to_clipboard(ClipboardItem::new_string(
                                                copy.clone(),
                                            ));
                                        },
                                    ),
                                )
                            }),
                    ),
            )
            .child(
                div()
                    .px_5()
                    .py_3()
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
                    .p_5()
                    .child(content),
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
