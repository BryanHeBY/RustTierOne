//! Read-only values with GPUI's native drag selection and raw clipboard copy.

use gpui_kit::base::SelectableText;
use gpui_kit::component::{
    IconName, Sizable,
    button::{Button, ButtonVariants},
};
use gpui_kit::*;

pub(super) fn value(id: impl Into<ElementId>, text: impl Into<SharedString>) -> Stateful<Div> {
    div()
        .id(id)
        .min_w_0()
        .max_w_full()
        .truncate()
        .cursor_text()
        .on_click(|_, _, cx| cx.stop_propagation())
        .child(SelectableText::new("value-text", text))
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
