//! Choose installed desktop fonts and keep Simplified Chinese in a sans-serif family.

use gpui_kit::component::Theme;
use gpui_kit::{App, Font, FontFallbacks, font};

const UI_FAMILIES: &[&str] = &[
    #[cfg(target_os = "linux")]
    "Inter",
    #[cfg(target_os = "linux")]
    "Noto Sans",
    #[cfg(target_os = "linux")]
    "Adwaita Sans",
];

const SIMPLIFIED_CHINESE_FAMILIES: &[&str] = &[
    #[cfg(windows)]
    "Microsoft YaHei UI",
    #[cfg(windows)]
    "Microsoft YaHei",
    #[cfg(target_os = "macos")]
    "PingFang SC",
    "Noto Sans CJK SC",
    "Noto Sans SC",
    "Source Han Sans SC",
    "Source Han Sans CN",
    "WenQuanYi Micro Hei",
    "WenQuanYi Zen Hei",
];

pub(super) fn initialize(cx: &mut App) -> Font {
    let ui_font = select_font(&cx.text_system().all_font_names());
    cx.global_mut::<Theme>().font_family = ui_font.family.clone();
    #[cfg(target_os = "linux")]
    cx.set_text_rendering_mode(gpui_kit::TextRenderingMode::Grayscale);
    ui_font
}

fn select_font(installed: &[String]) -> Font {
    let is_installed = |family: &&str| installed.iter().any(|name| name == *family);
    let primary = UI_FAMILIES
        .iter()
        .copied()
        .find(is_installed)
        .unwrap_or(".SystemUIFont");
    let fallbacks: Vec<String> = SIMPLIFIED_CHINESE_FAMILIES
        .iter()
        .copied()
        .filter(is_installed)
        .map(str::to_owned)
        .collect();
    let mut ui_font = font(primary);
    if !fallbacks.is_empty() {
        ui_font.fallbacks = Some(FontFallbacks::from_fonts(fallbacks));
    }
    ui_font
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefers_installed_sans_serif_fallbacks_in_order() {
        let installed = [
            "WenQuanYi Zen Hei",
            "Inter",
            "Noto Serif CJK SC",
            "Noto Sans CJK SC",
        ]
        .map(str::to_owned);
        let ui_font = select_font(&installed);
        #[cfg(target_os = "linux")]
        assert_eq!(ui_font.family.as_ref(), "Inter");
        #[cfg(not(target_os = "linux"))]
        assert_eq!(ui_font.family.as_ref(), ".SystemUIFont");
        assert_eq!(
            ui_font.fallbacks.unwrap().fallback_list(),
            ["Noto Sans CJK SC", "WenQuanYi Zen Hei"]
        );
    }

    #[test]
    fn keeps_platform_font_resolution_on_a_minimal_system() {
        let ui_font = select_font(&[]);
        assert_eq!(ui_font.family.as_ref(), ".SystemUIFont");
        assert!(ui_font.fallbacks.is_none());
    }
}
