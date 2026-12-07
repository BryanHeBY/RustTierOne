//! Run one shared GPUI window and a native tray for the desktop session.

mod appearance;
mod typography;
mod view;

use std::borrow::Cow;
use std::error::Error;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use gpui_kit::{
    AnyWindowHandle, App, AppContext, AssetSource, Bounds, Font, Global, QuitMode, SharedString,
    Styled, TitlebarOptions, WindowBounds, WindowOptions, base::Root, point, px, size,
};
use rusttier_i18n::Language;
use tray_icon::menu::{Menu, MenuEvent, MenuItem};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use appearance::Appearance;

use crate::management::{self, Action, ViewUpdates};
use crate::strings::localized;

const MARK: &str = "rusttier.png";
const DESKTOP_ID: &str = "org.rusttier.desktop";
const APP_NAME: &str = "RustTierOne";
const ICON: &[u8] = include_bytes!("../assets/rusttier.png");
pub(crate) const SPEED_ACTION_ICON: &str = "actions/speed-test.svg";
const DESKTOP_SVGS: &[(&str, &[u8])] = &[
    (
        SPEED_ACTION_ICON,
        include_bytes!("../../../branding/actions/speed-test.svg"),
    ),
    (
        "navigation/network.svg",
        include_bytes!("../../../branding/navigation/network.svg"),
    ),
    (
        "navigation/peers.svg",
        include_bytes!("../../../branding/navigation/peers.svg"),
    ),
    (
        "navigation/diagnostics.svg",
        include_bytes!("../../../branding/navigation/diagnostics.svg"),
    ),
    (
        "navigation/settings.svg",
        include_bytes!("../../../branding/navigation/settings.svg"),
    ),
];

struct Assets;

impl AssetSource for Assets {
    fn load(&self, path: &str) -> gpui_kit::Result<Option<Cow<'static, [u8]>>> {
        if path == MARK {
            return Ok(Some(Cow::Borrowed(ICON)));
        }
        if let Some((_, svg)) = DESKTOP_SVGS.iter().find(|(name, _)| *name == path) {
            return Ok(Some(Cow::Borrowed(svg)));
        }
        gpui_kit::assets::Assets.load(path)
    }

    fn list(&self, path: &str) -> gpui_kit::Result<Vec<SharedString>> {
        let mut paths = gpui_kit::assets::Assets.list(path)?;
        paths.extend(
            DESKTOP_SVGS
                .iter()
                .filter(|(name, _)| name.starts_with(path))
                .map(|(name, _)| SharedString::from(*name)),
        );
        Ok(paths)
    }
}

struct Desktop {
    window: Option<AnyWindowHandle>,
    state_dir: PathBuf,
    language: Language,
    font: Font,
    appearance: Appearance,
    worker: SyncSender<Action>,
    state: ViewUpdates,
    tray: Option<TrayIcon>,
    instance: crate::platform::Instance,
}

impl Global for Desktop {}

pub(super) fn run(
    state_dir: PathBuf,
    language: Language,
    tray_only: bool,
    instance: crate::platform::Instance,
) -> Result<(), Box<dyn Error>> {
    let (worker, state) = management::start(state_dir.clone())?;
    let app = gpui_kit::application().with_assets(Assets);
    app.on_reopen(show_window);
    app.run(move |cx| {
        gpui_kit::init(cx);
        cx.set_app_identity(DESKTOP_ID, APP_NAME);
        let font = typography::initialize(cx);
        let tray = make_tray(language)
            .inspect_err(|error| eprintln!("rusttier-desktop-ui tray: {error}"))
            .ok();
        let has_tray = tray.is_some();
        cx.set_quit_mode(if has_tray {
            QuitMode::Explicit
        } else {
            QuitMode::LastWindowClosed
        });
        cx.set_global(Desktop {
            window: None,
            state_dir,
            language,
            font,
            appearance: Appearance::load(),
            worker,
            state,
            tray,
            instance,
        });
        if !tray_only || !has_tray {
            show_window(cx);
        }
        {
            let executor = cx.background_executor().clone();
            cx.spawn(async move |cx| {
                loop {
                    executor.timer(Duration::from_millis(120)).await;
                    cx.update(|cx| {
                        if cx.global::<Desktop>().instance.take_open_request() {
                            show_window(cx);
                        }
                        while let Ok(event) = MenuEvent::receiver().try_recv() {
                            match event.id.as_ref() {
                                "open" => show_window(cx),
                                "quit" => cx.quit(),
                                _ => {}
                            }
                        }
                        while let Ok(event) = TrayIconEvent::receiver().try_recv() {
                            if matches!(
                                event,
                                TrayIconEvent::Click {
                                    button: MouseButton::Left,
                                    button_state: MouseButtonState::Up,
                                    ..
                                }
                            ) {
                                show_window(cx);
                            }
                        }
                    });
                }
            })
            .detach();
        }
    });
    Ok(())
}

fn show_window(cx: &mut App) {
    let desktop = cx.global::<Desktop>();
    if let Some(window) = desktop.window
        && window
            .update(cx, |_, window, cx| {
                cx.activate(true);
                window.activate_window();
            })
            .is_ok()
    {
        return;
    }
    let desktop = cx.global::<Desktop>();
    let state_dir = desktop.state_dir.clone();
    let language = desktop.language;
    let font = desktop.font.clone();
    let worker = desktop.worker.clone();
    let state = desktop.state.clone();
    let options = WindowOptions {
        window_bounds: Some(WindowBounds::Windowed(Bounds::centered(
            None,
            size(px(940.), px(650.)),
            cx,
        ))),
        window_min_size: Some(size(px(590.), px(460.))),
        app_id: Some(DESKTOP_ID.into()),
        titlebar: Some(TitlebarOptions {
            title: Some(APP_NAME.into()),
            appears_transparent: false,
            traffic_light_position: Some(point(px(12.), px(10.))),
        }),
        ..Default::default()
    };
    match cx.open_window(options, |window, cx| {
        cx.global::<Desktop>().appearance.apply(window, cx);
        window
            .observe_window_appearance(|window, cx| {
                if cx.global::<Desktop>().appearance == Appearance::System {
                    Appearance::System.apply(window, cx);
                }
            })
            .detach();
        let view =
            cx.new(|cx| view::DesktopView::new(state_dir, language, worker, state, window, cx));
        cx.new(|cx| Root::new(view, window, cx).font(font))
    }) {
        Ok(window) => {
            cx.global_mut::<Desktop>().window = Some(window.into());
            cx.activate(true);
        }
        Err(error) => {
            eprintln!("rusttier-desktop-ui: {error}");
            #[cfg(windows)]
            crate::platform::windows::show_error(&error.to_string());
            if cx.global::<Desktop>().tray.is_none() {
                cx.quit();
            }
        }
    }
}

fn make_tray(language: Language) -> Result<TrayIcon, Box<dyn Error>> {
    let menu = Menu::new();
    let open = MenuItem::with_id(
        "open",
        localized(language, "Open RustTierOne", "打开 RustTierOne"),
        true,
        None,
    );
    let quit = MenuItem::with_id(
        "quit",
        localized(language, "Quit RustTierOne", "退出 RustTierOne"),
        true,
        None,
    );
    menu.append_items(&[&open, &quit])?;
    let rgba = image::load_from_memory_with_format(ICON, image::ImageFormat::Png)?.into_rgba8();
    let (width, height) = rgba.dimensions();
    let icon = Icon::from_rgba(rgba.into_raw(), width, height)?;
    let builder = TrayIconBuilder::new()
        .with_id(APP_NAME)
        .with_menu(Box::new(menu))
        .with_menu_on_left_click(false)
        .with_icon(icon)
        .with_tooltip(APP_NAME);
    #[cfg(target_os = "linux")]
    let builder = builder.with_title(APP_NAME);
    Ok(builder.build()?)
}

#[cfg(test)]
mod asset_tests {
    use super::*;

    #[test]
    fn speed_action_icon_is_bundled_and_discoverable() {
        let asset = Assets.load(SPEED_ACTION_ICON).unwrap().unwrap();
        let svg = std::str::from_utf8(&asset).unwrap();
        assert!(svg.contains("<svg") && svg.contains("<path"));
        assert!(
            Assets
                .list("actions/")
                .unwrap()
                .iter()
                .any(|path| path.as_ref() == SPEED_ACTION_ICON)
        );
    }
}
