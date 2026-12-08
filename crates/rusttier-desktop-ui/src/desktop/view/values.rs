//! Read-only values with GPUI's native drag selection and raw clipboard copy.

use std::{cell::Cell, rc::Rc};

use gpui_kit::base::SelectableText;
use gpui_kit::component::{
    IconName, Sizable,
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
                            let mut background = fill(bounds, tint.opacity(0.14));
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
        .bg(tint.opacity(0.24))
        .flex()
        .items_center()
}

pub(super) fn chip(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    tint: Hsla,
) -> Stateful<Div> {
    chip_style(copyable_value(id.into(), text.into(), Some(tint)), tint)
}

pub(super) fn neutral_chip(text: impl Into<SharedString>, tint: Hsla) -> Div {
    chip_style(
        div().min_w_0().max_w_full().truncate().child(text.into()),
        tint,
    )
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
