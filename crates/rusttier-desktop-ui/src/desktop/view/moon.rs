//! Manage node-wide signed Moon definitions and pending orbits.

use std::path::PathBuf;

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::dialog::Dialog;
use gpui_kit::component::input::{Input, InputEvent, InputState};
use gpui_kit::component::{ActiveTheme, Disableable, Sizable, WindowExt};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;
use rusttier_i18n::Language;

use super::{DesktopView, status_badge};
use crate::management::{Action, MoonEntry};
use crate::strings::localized;

pub(super) struct MoonForm {
    seed: Entity<InputState>,
    world: Entity<InputState>,
    name: Entity<InputState>,
    error: Option<&'static str>,
    import: bool,
    file: Option<PathBuf>,
    expanded: Option<String>,
}

impl MoonForm {
    pub(super) fn new(
        language: Language,
        window: &mut Window,
        cx: &mut Context<DesktopView>,
    ) -> Self {
        let seed = cx.new(|cx| InputState::new(window, cx).placeholder("0123456789"));
        let hint = localized(language, "Same ID as the seed", "默认使用种子节点 ID");
        let world = cx.new(|cx| InputState::new(window, cx).placeholder(hint));
        let name = cx.new(|cx| InputState::new(window, cx));
        let world_input = world.clone();
        cx.subscribe_in(&seed, window, move |view, input, event, window, cx| {
            if matches!(event, InputEvent::Change) {
                let seed = input.read(cx).value();
                let placeholder = default_world(&seed).unwrap_or_else(|| hint.to_owned());
                world_input.update(cx, |world, cx| {
                    world.set_placeholder(placeholder, window, cx)
                });
                view.moon.error = None;
                cx.notify();
                window.refresh();
            }
        })
        .detach();
        Self {
            seed,
            world,
            name,
            error: None,
            import: false,
            file: None,
            expanded: None,
        }
    }
}

fn valid_hex(value: &str, lengths: &[usize]) -> bool {
    lengths.contains(&value.len())
        && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        && value.bytes().any(|byte| byte != b'0')
}

fn default_world(seed: &str) -> Option<String> {
    let seed = seed.trim();
    valid_hex(seed, &[10]).then(|| format!("000000{}", seed.to_ascii_lowercase()))
}

impl DesktopView {
    pub(super) fn moon_section(&self, cx: &Context<Self>) -> Div {
        let moons = self.snapshot().and_then(|snapshot| snapshot.moons.as_ref());
        let content = match moons {
            Some(Ok(entries)) if !entries.is_empty() => div()
                .flex()
                .flex_col()
                .gap_2()
                .children(entries.iter().map(|entry| self.moon_row(entry, cx))),
            Some(Ok(_)) => div()
                .text_sm()
                .child(self.local("No Moons added", "尚未添加 Moon")),
            Some(Err(error)) => div().text_sm().child(error.clone()),
            None => div().text_sm().child(self.local(
                "Moon settings are available when the service is reachable.",
                "服务可访问后可管理 Moon。",
            )),
        };
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(
                        div()
                            .font_weight(FontWeight::SEMIBOLD)
                            .child(self.local("Moon orbits", "Moon 入轨")),
                    )
                    .child(
                        Button::new("add-moon")
                            .small()
                            .primary()
                            .label(self.local("Add Moon", "添加 Moon"))
                            .disabled(!matches!(moons, Some(Ok(_))))
                            .on_click(
                                cx.listener(|view, _, window, cx| view.open_moon_form(window, cx)),
                            ),
                    ),
            )
            .child(
                div()
                    .text_sm()
                    .text_color(cx.theme().muted_foreground)
                    .child(self.local(
                        "Shared by this node's networks.",
                        "本机加入的所有网络共用。",
                    )),
            )
            .child(content)
    }

    fn moon_row(&self, moon: &MoonEntry, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let id = moon.id.clone();
        let expanded = self.moon.expanded.as_ref() == Some(&id);
        let title = if moon.name.is_empty() {
            id.clone()
        } else {
            format!("{} · {id}", moon.name)
        };
        let status = if moon.waiting {
            self.local("Waiting for signed definition", "等待签名定义")
        } else {
            self.local("Definition loaded", "定义已加载")
        };
        let color = if moon.waiting {
            theme.warning
        } else {
            theme.success
        };
        div()
            .p_3()
            .rounded_md()
            .border_1()
            .border_color(theme.border)
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .items_center()
                    .justify_between()
                    .gap_2()
                    .child(
                        Button::new(format!("show-moon-{id}"))
                            .small()
                            .ghost()
                            .label(title)
                            .on_click(cx.listener(move |view, _, _, cx| {
                                view.moon.expanded = (!expanded).then(|| id.clone());
                                cx.notify();
                            })),
                    )
                    .child(status_badge(status, color, theme.foreground)),
            )
            .when(expanded, |row| {
                let id = moon.id.clone();
                row.child(
                    div()
                        .pt_2()
                        .flex()
                        .flex_col()
                        .gap_1()
                        .text_sm()
                        .when_some(moon.seed.as_ref(), |detail, seed| {
                            detail.child(format!("{} {seed}", self.local("Seed", "种子节点")))
                        })
                        .when(!moon.waiting, |detail| {
                            detail.child(if moon.direct_root_path {
                                self.local("Direct root path observed", "已观测到根节点直连")
                            } else {
                                self.local("No direct root path observed", "暂未观测到根节点直连")
                            })
                        })
                        .children(moon.roots.iter().map(|root| {
                            let id = root.identity.split(':').next().unwrap_or(&root.identity);
                            div()
                                .child(format!("{} {id}", self.local("Root node", "根节点")))
                                .children(root.stable_endpoints.iter().cloned().map(|endpoint| {
                                    div().text_color(theme.muted_foreground).child(endpoint)
                                }))
                        }))
                        .child(
                            Button::new(format!("remove-moon-{id}"))
                                .small()
                                .danger()
                                .outline()
                                .label(self.local("Remove Moon", "移除 Moon"))
                                .on_click(cx.listener(move |view, _, window, cx| {
                                    view.confirm_remove_moon(id.clone(), window, cx)
                                })),
                        ),
                )
            })
    }

    fn open_moon_form(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        for input in [&self.moon.seed, &self.moon.world, &self.moon.name] {
            input.update(cx, |input, cx| input.set_value("", window, cx));
        }
        let hint = self.local("Same ID as the seed", "默认使用种子节点 ID");
        self.moon
            .world
            .update(cx, |world, cx| world.set_placeholder(hint, window, cx));
        self.moon.error = None;
        self.moon.import = false;
        self.moon.file = None;
        let view = cx.weak_entity();
        window.open_dialog(cx, move |dialog, _, cx| {
            let Some(view) = view.upgrade() else {
                return dialog;
            };
            view.update(cx, |view, cx| view.moon_dialog(dialog, cx))
        });
    }

    fn moon_dialog(&self, dialog: Dialog, cx: &Context<Self>) -> Dialog {
        let fields = div()
            .flex()
            .flex_col()
            .gap_3()
            .child(
                div().flex().gap_2().children(
                    [
                        (
                            "orbit-seed-mode",
                            self.local("Enter orbit information", "输入入轨信息"),
                            false,
                        ),
                        (
                            "orbit-file-mode",
                            self.local("Import .moon", "导入 .moon"),
                            true,
                        ),
                    ]
                    .map(|(id, label, import)| {
                        Button::new(id)
                            .small()
                            .label(label)
                            .when(import == self.moon.import, |button| button.primary())
                            .on_click(cx.listener(move |view, _, window, cx| {
                                view.moon.import = import;
                                view.moon.error = None;
                                cx.notify();
                                window.refresh();
                            }))
                    }),
                ),
            )
            .when(!self.moon.import, |section| {
                section
                    .child(Self::moon_field(
                        self.local("Seed node ID", "种子节点 ID"),
                        &self.moon.seed,
                    ))
                    .child(Self::moon_field(
                        self.local("Moon ID (optional)", "Moon ID（可选）"),
                        &self.moon.world,
                    ))
            })
            .when(self.moon.import, |section| {
                section.child(
                    div()
                        .flex()
                        .items_center()
                        .gap_2()
                        .child(
                            Button::new("choose-moon-file")
                                .small()
                                .outline()
                                .label(
                                    self.local(
                                        "Choose signed .moon file…",
                                        "选择已签名 .moon 文件…",
                                    ),
                                )
                                .on_click(cx.listener(|view, _, _, cx| view.choose_moon_file(cx))),
                        )
                        .when_some(
                            self.moon.file.as_deref().and_then(|path| path.file_name()),
                            |row, name| row.child(name.to_string_lossy().into_owned()),
                        ),
                )
            })
            .child(Self::moon_field(
                self.local("Display name (optional)", "显示名称（可选）"),
                &self.moon.name,
            ))
            .when_some(self.moon.error, |section, message| {
                section.child(div().text_sm().text_color(cx.theme().danger).child(message))
            });
        dialog
            .title(self.local("Add Moon", "添加 Moon"))
            .child(fields)
            .footer(
                div()
                    .flex()
                    .justify_end()
                    .gap_2()
                    .child(
                        Button::new("cancel-orbit")
                            .small()
                            .outline()
                            .label(self.local("Cancel", "取消"))
                            .on_click(|_, window, cx| window.close_dialog(cx)),
                    )
                    .child(
                        Button::new("submit-orbit")
                            .small()
                            .primary()
                            .label(self.local("Add", "添加"))
                            .on_click(
                                cx.listener(|view, _, window, cx| view.submit_moon(window, cx)),
                            ),
                    ),
            )
    }

    fn moon_field(label: &'static str, input: &Entity<InputState>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_1()
            .child(label)
            .child(Input::new(input))
    }

    fn choose_moon_file(&mut self, cx: &mut Context<Self>) {
        let selection = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some(
                self.local("Choose signed .moon file", "选择已签名 .moon 文件")
                    .into(),
            ),
        });
        cx.spawn(async move |view, cx| {
            let Ok(Ok(Some(paths))) = selection.await else {
                return;
            };
            let _ = view.update(cx, |view, cx| {
                view.moon.file = paths.into_iter().next();
                view.moon.error = None;
                cx.refresh_windows();
            });
        })
        .detach();
    }

    fn submit_moon(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let name = self.moon.name.read(cx).value().trim().to_owned();
        if name.len() > 256 || name.chars().any(char::is_control) {
            self.moon.error = Some(self.local(
                "Enter a shorter display name without control characters.",
                "请缩短显示名称并去除控制字符。",
            ));
            window.refresh();
            return;
        }
        let action = if self.moon.import {
            self.moon
                .file
                .clone()
                .map(|path| Action::ImportMoon { path, name })
                .ok_or(self.local("Choose a signed .moon file.", "请选择已签名 .moon 文件。"))
        } else {
            let seed = self.moon.seed.read(cx).value().trim().to_ascii_lowercase();
            let world = self.moon.world.read(cx).value().trim().to_ascii_lowercase();
            if default_world(&seed).is_none() {
                Err(self.local(
                    "Enter a nonzero 10-digit hexadecimal seed node ID.",
                    "请输入非零的 10 位十六进制种子节点 ID。",
                ))
            } else if !world.is_empty() && !valid_hex(&world, &[10, 16]) {
                Err(self.local(
                    "Enter a nonzero Moon ID with 10 or 16 hexadecimal digits.",
                    "请输入非零的 10 或 16 位十六进制 Moon ID。",
                ))
            } else {
                Ok(Action::OrbitMoon {
                    seed,
                    id: (!world.is_empty()).then_some(world),
                    name,
                })
            }
        };
        match action {
            Ok(action) => {
                self.send(action, cx);
                if self.feedback.is_none() {
                    window.close_dialog(cx);
                }
            }
            Err(error) => {
                self.moon.error = Some(error);
                window.refresh();
            }
        }
    }

    fn confirm_remove_moon(&mut self, id: String, window: &mut Window, cx: &mut Context<Self>) {
        let view = cx.weak_entity();
        let title = self.local("Remove Moon", "移除 Moon");
        let detail = self.local(
            "Remove this orbit from this node?",
            "从本机移除这条入轨配置？",
        );
        let cancel = self.local("Cancel", "取消");
        window.open_dialog(cx, move |dialog, _, _| {
            let view = view.clone();
            let remove = id.clone();
            dialog
                .title(title)
                .child(div().child(detail).child(div().child(id.clone())))
                .footer(
                    div()
                        .flex()
                        .justify_end()
                        .gap_2()
                        .child(
                            Button::new("cancel-remove-moon")
                                .small()
                                .outline()
                                .label(cancel)
                                .on_click(|_, window, cx| window.close_dialog(cx)),
                        )
                        .child(
                            Button::new("confirm-remove-moon")
                                .small()
                                .danger()
                                .label(title)
                                .on_click(move |_, window, cx| {
                                    let _ = view.update(cx, |view, cx| {
                                        view.send(Action::RemoveMoon(remove.clone()), cx)
                                    });
                                    window.close_dialog(cx);
                                }),
                        ),
                )
        });
    }
}

#[cfg(test)]
mod tests {
    use super::{default_world, valid_hex};

    #[test]
    fn uses_the_40_bit_seed_as_the_default_without_rewriting_an_override() {
        assert_eq!(
            default_world(" A2B3C4D5E6 ").as_deref(),
            Some("000000a2b3c4d5e6")
        );
        assert_eq!(default_world("0000000000"), None);
        assert_eq!(default_world("000000a2b3c4d5e6"), None);
        assert!(valid_hex("aB223344556677Cd", &[10, 16]));
        assert!(!valid_hex("0000000000000000", &[10, 16]));
    }
}
