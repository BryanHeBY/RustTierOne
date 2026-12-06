//! Edit the node's public name and private peer aliases without exposing node credentials.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, WindowExt};
use gpui_kit::*;
use rusttier_management_client::peer_names::{PeerNameEdit, PeerNameSettings};

use super::DesktopView;
use crate::management::{Action, Peer};

fn valid_name(value: &str) -> bool {
    value.len() <= 128
        && !value.chars().any(|c| {
            c.is_control() || matches!(c, '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
}

impl DesktopView {
    pub(super) fn display_name_settings(
        &self,
        names: &PeerNameSettings,
        cx: &Context<Self>,
    ) -> Div {
        div()
            .flex()
            .items_center()
            .justify_between()
            .gap_2()
            .child(
                names
                    .display_name
                    .as_deref()
                    .map(str::to_owned)
                    .unwrap_or_else(|| self.local("Not shared", "未公开").to_owned()),
            )
            .child(
                Button::new("edit-display-name")
                    .small()
                    .outline()
                    .label(self.local("Edit", "编辑"))
                    .on_click(
                        cx.listener(|view, _, window, cx| view.edit_peer_name(None, window, cx)),
                    ),
            )
    }

    pub(super) fn alias_control(
        &self,
        peer: &Peer,
        names: &PeerNameSettings,
        cx: &Context<Self>,
    ) -> Div {
        let id = peer.address.clone();
        div()
            .flex()
            .items_center()
            .justify_between()
            .child(id.clone())
            .child(
                Button::new("edit-local-alias")
                    .small()
                    .outline()
                    .label(if names.peer_aliases.contains_key(&id) {
                        self.local("Edit local alias", "编辑本地别名")
                    } else {
                        self.local("Set local alias", "设置本地别名")
                    })
                    .on_click(cx.listener(move |view, _, window, cx| {
                        view.edit_peer_name(Some(id.clone()), window, cx)
                    })),
            )
    }

    fn edit_peer_name(
        &mut self,
        peer: Option<String>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(names) = self
            .snapshot()
            .and_then(|snapshot| snapshot.peer_names.as_ref())
        else {
            return;
        };
        let (title, detail, current) = match &peer {
            Some(id) => (
                self.local("Local alias", "本地别名"),
                self.local(
                    "Only this device sees the alias. Clear it to use the peer's reported name.",
                    "别名仅在本机可见。清空后使用对端自报名称。",
                ),
                names.peer_aliases.get(id).cloned(),
            ),
            None => (
                self.local("Node display name", "节点显示名称"),
                self.local(
                    "Authenticated RustTier peers can request this name. Clear it to stop sharing.",
                    "经过认证的 RustTier 对端可以请求此名称。清空后停止共享。",
                ),
                names.display_name.clone(),
            ),
        };
        let cancel = self.local("Cancel", "取消");
        let save = self.local("Save", "保存");
        let hint = self.local("Up to 128 UTF-8 bytes", "最多 128 个 UTF-8 字节");
        let input = cx.new(|cx| InputState::new(window, cx).placeholder(title));
        input.update(cx, |input, cx| {
            input.set_value(current.unwrap_or_default(), window, cx)
        });
        cx.subscribe_in(&input, window, |_, _, event, window, cx| {
            if matches!(event, InputEvent::Change) {
                cx.notify();
                window.refresh();
            }
        })
        .detach();
        let view = cx.weak_entity();
        window.open_dialog(cx, move |dialog, _, cx| {
            let valid = valid_name(input.read(cx).value().trim());
            let edit_input = input.clone();
            let edit_peer = peer.clone();
            let view = view.clone();
            dialog
                .title(title)
                .child(
                    div()
                        .flex()
                        .flex_col()
                        .gap_2()
                        .child(detail)
                        .children(peer.clone())
                        .child(Input::new(&input))
                        .child(
                            div()
                                .text_sm()
                                .text_color(cx.theme().muted_foreground)
                                .child(hint),
                        ),
                )
                .footer(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("cancel-name-edit")
                                .outline()
                                .label(cancel)
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        )
                        .child(
                            Button::new("save-peer-name")
                                .primary()
                                .label(save)
                                .disabled(!valid)
                                .on_click(move |_, window, cx| {
                                    let input = edit_input.read(cx).value();
                                    let value = input.trim();
                                    if !valid_name(value) {
                                        return;
                                    }
                                    let name = (!value.is_empty()).then(|| value.to_owned());
                                    let edit = match &edit_peer {
                                        Some(id) => PeerNameEdit::PeerAlias {
                                            id: id.clone(),
                                            name,
                                        },
                                        None => PeerNameEdit::DisplayName { name },
                                    };
                                    let sent = view
                                        .update(cx, |view, cx| {
                                            view.send(Action::EditPeerName(edit), cx);
                                            view.feedback.is_none()
                                        })
                                        .unwrap_or_default();
                                    if sent {
                                        window.close_dialog(cx);
                                    }
                                }),
                        ),
                )
        });
    }
}
