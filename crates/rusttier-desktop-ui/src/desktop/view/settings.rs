//! Render desktop appearance, service settings and migration.

use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::component::{ActiveTheme, Sizable};
use gpui_kit::prelude::FluentBuilder;
use gpui_kit::*;

use super::super::{Desktop, appearance::Appearance};
use super::{DesktopView, Page};

impl DesktopView {
    pub(super) fn settings(&self, cx: &Context<Self>) -> Div {
        let theme = cx.theme();
        let active = cx.global::<Desktop>().appearance;
        let themes = [
            (
                "theme-system",
                self.local("System", "跟随系统"),
                Appearance::System,
            ),
            (
                "theme-light",
                self.local("Light", "浅色"),
                Appearance::Light,
            ),
            ("theme-dark", self.local("Dark", "深色"), Appearance::Dark),
        ];
        let appearance = div()
            .flex()
            .items_center()
            .justify_between()
            .flex_wrap()
            .gap_2()
            .child(self.local("Theme", "主题"))
            .child(div().flex().gap_1().children(themes.into_iter().map(
                |(id, label, appearance)| {
                    Button::new(id)
                        .small()
                        .label(label)
                        .when(active == appearance, |button| button.primary())
                        .when(active != appearance, |button| button.outline())
                        .on_click(cx.listener(move |view, _, window, cx| {
                            view.feedback = appearance.save().err().map(|error| error.to_string());
                            cx.global_mut::<Desktop>().appearance = appearance;
                            appearance.apply(window, cx);
                            cx.notify();
                        }))
                },
            )));
        div()
            .flex()
            .flex_col()
            .gap_4()
            .child(
                div()
                    .text_lg()
                    .font_weight(FontWeight::SEMIBOLD)
                    .child(self.local("Settings", "设置")),
            )
            .child(self.section(self.local("Appearance", "外观"), appearance, cx))
            .child(self.section(
                self.local("System service", "系统服务"),
                self.startup_control(cx),
                cx,
            ))
            .child(self.section(
                self.local("Desktop access", "桌面访问权限"),
                self.access_settings(cx),
                cx,
            ))
            .child(
                div().flex().child(
                    Button::new("moon-settings-link")
                        .small()
                        .link()
                        .label(self.local("Manage Moons in Peers", "在对端页管理 Moon"))
                        .on_click(cx.listener(|view, _, _, cx| view.select_page(Page::Peers, cx))),
                ),
            )
            .child(
                div()
                    .border_t_1()
                    .border_color(theme.border)
                    .pt_3()
                    .child(self.section(
                        self.local("Migration", "迁移"),
                        self.migration_section(cx),
                        cx,
                    )),
            )
    }

    fn section(&self, title: &'static str, content: impl IntoElement, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .child(div().font_weight(FontWeight::SEMIBOLD).child(title))
            .child(
                div()
                    .p_3()
                    .rounded_md()
                    .border_1()
                    .border_color(cx.theme().border)
                    .child(content),
            )
    }
}
