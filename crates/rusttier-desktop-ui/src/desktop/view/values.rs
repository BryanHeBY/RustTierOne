//! Read-only values with GPUI's native drag selection and raw clipboard copy.

use std::{cell::Cell, rc::Rc};

use gpui_kit::base::SelectableText;
use gpui_kit::component::{
    IconName, Sizable, Theme,
    button::{Button, ButtonVariants},
};
use gpui_kit::*;

pub(super) fn value(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Stateful<Div> {
    copyable_value(id.into(), text.into(), None)
}

fn copyable_value(id: ElementId, text: SharedString, hover_tint: Option<Hsla>) -> Stateful<Div> {
    let full = Rc::new(Cell::new(false));
    let fit = full.clone();
    let measured = text.clone();
    let raw = text.clone();
    let hover_fit = full.clone();
    let mut element = div()
        .on_children_prepainted(move |children, window, _| {
            // GPUI's ellipsis changes the displayed line, not its source string.
            // Measure that string with the actual inherited font and content mask.
            let fits = children.last().is_some_and(|bounds| {
                if measured.contains(['\r', '\n']) {
                    return false;
                }
                let style = window.text_style();
                let line = window.text_system().shape_line(
                    measured.clone(),
                    style.font_size.to_pixels(window.rem_size()),
                    &[style.to_run(measured.len())],
                    None,
                );
                let visible = bounds.intersect(&window.content_mask().bounds);
                // A compact chip can clip some unused line height; the glyph
                // advance must still fit exactly at both horizontal edges.
                line.width > px(0.)
                    && visible.top() <= bounds.center().y
                    && visible.bottom() > bounds.center().y
                    && visible.left() <= bounds.left()
                    && visible.right() >= bounds.left() + line.width
            });
            fit.set(fits);
        })
        .id(id)
        .min_w_0()
        .max_w_full()
        .truncate()
        .cursor_text()
        .focusable()
        .on_click(move |event, _, cx| {
            // A value must never trigger its containing card or disclosure.
            cx.stop_propagation();
            if full.get() && simple_click(event) {
                cx.write_to_clipboard(ClipboardItem::new_string(raw.to_string()));
            }
        });
    if let Some(tint) = hover_tint {
        element = element
            .relative()
            .on_hover(|_, window, _| window.refresh())
            .child(
                canvas(
                    |_, _, _| (),
                    move |bounds, _, window, _| {
                        if hover_fit.get() && bounds.contains(&window.mouse_position()) {
                            let mut background = fill(bounds, tint);
                            background.corner_radii = px(6.).into();
                            window.paint_quad(background);
                        }
                    },
                )
                .absolute()
                .inset_0(),
            );
    }
    element.child(
        div()
            .min_w_0()
            .max_w_full()
            .truncate()
            .child(SelectableText::new("value-text", text)),
    )
}

fn simple_click(event: &ClickEvent) -> bool {
    let ClickEvent::Mouse(event) = event else {
        return false;
    };
    event.down.button == MouseButton::Left
        && event.down.click_count == 1
        && event.down.modifiers == Modifiers::default()
        && event.up.modifiers == Modifiers::default()
        && (event.down.position.x - event.up.position.x).abs() <= px(2.)
        && (event.down.position.y - event.up.position.y).abs() <= px(2.)
}

fn chip_style<E: Styled>(element: E, tint: Hsla) -> E {
    element
        .h(px(22.))
        .px_1p5()
        .rounded_md()
        .bg(tint)
        .flex()
        .items_center()
}

/// Lightweight topology data, not a status badge or a primary action.
#[derive(Clone, Copy)]
pub(super) enum ChipRole {
    Address,
    NetworkName,
    NodeName,
    Interface,
    Id,
}

impl ChipRole {
    // Keep the same semantic color families as Android, one step stronger
    // on desktop. Opaque fills stay stable on alternating table rows and
    // keep topology data separate from theme.info status badges.
    fn palette(self, dark: bool) -> (u32, u32) {
        match (self, dark) {
            (Self::Id, false) => (0xe8e9ea, 0x42474d),
            (Self::NetworkName, false) => (0xe2edf7, 0x344d67),
            (Self::NodeName, false) => (0xede4f3, 0x554262),
            (Self::Address, false) => (0xe0eeee, 0x34585b),
            (Self::Interface, false) => (0xf1e9df, 0x614b36),
            (Self::Id, true) => (0x323437, 0xdee1e5),
            (Self::NetworkName, true) => (0x293746, 0xd3e4f7),
            (Self::NodeName, true) => (0x382f43, 0xe9ddf2),
            (Self::Address, true) => (0x253b3e, 0xcde9e8),
            (Self::Interface, true) => (0x3a3228, 0xe9d5bd),
        }
    }

    fn colors(self, theme: &Theme) -> (Hsla, Hsla, Hsla) {
        let dark = theme.is_dark();
        let (background, foreground) = self.palette(dark);
        let foreground = Hsla::from(rgb(foreground));
        let hover = foreground.opacity(if dark { 0.10 } else { 0.08 });
        (rgb(background).into(), foreground, hover)
    }
}

pub(super) fn chip(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    role: ChipRole,
    theme: &Theme,
) -> Stateful<Div> {
    let (background, foreground, hover) = role.colors(theme);
    let element = chip_style(
        copyable_value(id.into(), text.into(), Some(hover)),
        background,
    )
    .text_color(foreground);
    if matches!(role, ChipRole::Id) {
        element.font_family(theme.mono_font_family.clone())
    } else {
        element
    }
}

pub(super) fn neutral_chip(text: impl Into<SharedString>, role: ChipRole, theme: &Theme) -> Div {
    let (background, foreground, _) = role.colors(theme);
    chip_style(
        div().min_w_0().max_w_full().truncate().child(text.into()),
        background,
    )
    .text_color(foreground)
}

pub(super) fn copy_icon(id: impl Into<ElementId>, label: &'static str, raw: String) -> Button {
    Button::new(id)
        .xsmall()
        .ghost()
        .icon(IconName::Copy)
        .accessibility_label(label)
        .tooltip(label)
        .on_click(move |_, _, cx| {
            cx.stop_propagation();
            cx.write_to_clipboard(ClipboardItem::new_string(raw.clone()));
        })
}

#[cfg(test)]
mod tests {
    use super::simple_click;
    use gpui_kit::{
        ClickEvent, MouseButton, MouseClickEvent, MouseDownEvent, MouseUpEvent, point, px,
    };

    #[test]
    fn topology_palette_matches_android_families_and_keeps_readable_contrast_on_hover() {
        use super::ChipRole::{Address, Id, Interface, NetworkName, NodeName};

        fn channels(color: u32) -> [f64; 3] {
            [16, 8, 0].map(|shift| f64::from((color >> shift) & 0xff) / 255.)
        }
        fn luminance(channels: [f64; 3]) -> f64 {
            let [r, g, b] = channels.map(|v| {
                if v <= 0.04045 {
                    v / 12.92
                } else {
                    ((v + 0.055) / 1.055).powf(2.4)
                }
            });
            0.2126 * r + 0.7152 * g + 0.0722 * b
        }

        assert_eq!(Address.palette(false), (0xe0eeee, 0x34585b));
        assert_eq!(Address.palette(true), (0x253b3e, 0xcde9e8));
        for (role, android_light, android_dark) in [
            (Id, 0xecedee, 0x2e3033),
            (NetworkName, 0xe6eff8, 0x263341),
            (NodeName, 0xf0e9f5, 0x342c3e),
            (Address, 0xe4f1f1, 0x22373a),
        ] {
            let light = channels(role.palette(false).0);
            let dark = channels(role.palette(true).0);
            for (channel, android) in light.into_iter().zip(channels(android_light)) {
                assert!(channel < android && android - channel <= 5.1 / 255.);
            }
            for (channel, android) in dark.into_iter().zip(channels(android_dark)) {
                assert!(channel > android && channel - android <= 5.1 / 255.);
            }
        }
        for role in [Address, Id, Interface, NetworkName, NodeName] {
            for dark in [false, true] {
                let (background, foreground) = role.palette(dark);
                let bg = channels(background);
                let fg = channels(foreground);
                let opacity = if dark { 0.10 } else { 0.08 };
                let hover =
                    std::array::from_fn(|index| bg[index] * (1. - opacity) + fg[index] * opacity);
                for surface in [bg, hover] {
                    let f = luminance(fg);
                    let s = luminance(surface);
                    assert!((f.max(s) + 0.05) / (f.min(s) + 0.05) >= 4.5);
                }
            }
        }
    }

    #[test]
    fn only_an_unmodified_single_left_click_requests_full_copy() {
        let first = MouseClickEvent {
            down: MouseDownEvent {
                button: MouseButton::Left,
                click_count: 1,
                position: point(px(10.), px(10.)),
                ..Default::default()
            },
            up: MouseUpEvent {
                button: MouseButton::Left,
                position: point(px(10.), px(10.)),
                ..Default::default()
            },
        };
        assert!(simple_click(&ClickEvent::Mouse(first.clone())));
        let mut drag = first.clone();
        drag.up.position.x += px(15.);
        assert!(!simple_click(&ClickEvent::Mouse(drag)));
        let mut modified = first.clone();
        modified.down.modifiers.shift = true;
        assert!(!simple_click(&ClickEvent::Mouse(modified)));
        let mut repeated = first;
        repeated.down.click_count = 2;
        assert!(!simple_click(&ClickEvent::Mouse(repeated)));
        assert!(!simple_click(&ClickEvent::default()));
    }
}
