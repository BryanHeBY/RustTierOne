//! Run one shared GPUI window and a native tray for the desktop session.

mod appearance;
mod tray;
mod typography;
mod view;

use std::borrow::Cow;
use std::error::Error;
use std::path::PathBuf;
use std::sync::mpsc::SyncSender;
use std::time::Duration;

use gpui_kit::{
    AnyWindowHandle, App, AppContext, AssetSource, Bounds, ClipboardItem, Font, Global, QuitMode,
    SharedString, Styled, TitlebarOptions, WeakEntity, WindowBounds, WindowOptions, base::Root,
    point, px, size,
};
use rusttier_i18n::Language;
use tray_icon::menu::{Menu, MenuEvent};
use tray_icon::{Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use appearance::Appearance;

use crate::management::{self, Action, ViewUpdates};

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
    view: Option<WeakEntity<view::DesktopView>>,
    state_dir: PathBuf,
    language: Language,
    font: Font,
    appearance: Appearance,
    worker: SyncSender<Action>,
    state: ViewUpdates,
    tray: Option<TrayIcon>,
    tray_model: tray::Model,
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
        let tray_model = tray::Model::from_view(Some(&state.borrow()), language);
        let tray = tray_model
            .menu(language)
            .map_err(|err| -> Box<dyn Error> { Box::new(err) })
            .and_then(make_tray)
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
            view: None,
            state_dir,
            language,
            font,
            appearance: Appearance::load(),
            worker,
            state,
            tray,
            tray_model,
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
                        cx.global_mut::<Desktop>().refresh_tray();
                        while let Ok(event) = MenuEvent::receiver().try_recv() {
                            handle_tray_menu(event.id.as_ref(), cx);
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
        cx.global_mut::<Desktop>().view = Some(view.downgrade());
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

impl Desktop {
    fn refresh_tray(&mut self) {
        let Some(tray) = &self.tray else {
            return;
        };
        let model = match self.state.has_changed() {
            Ok(false) => return,
            Ok(true) => {
                tray::Model::from_view(Some(&self.state.borrow_and_update()), self.language)
            }
            Err(_) => tray::Model::from_view(None, self.language),
        };
        if model == self.tray_model {
            return;
        }
        match model.menu(self.language) {
            Ok(menu) => {
                tray.set_menu(Some(Box::new(menu)));
                self.tray_model = model;
            }
            Err(err) => eprintln!("rusttier-desktop-ui tray menu: {err}"),
        }
    }
}

fn open_network_from_tray(cx: &mut App, network: Option<String>, enabled: Option<bool>) {
    show_window(cx);
    let desktop = cx.global::<Desktop>();
    if let (Some(window), Some(view)) = (desktop.window, desktop.view.clone()) {
        let _ = window.update(cx, |_, window, cx| {
            let _ = view.update(cx, |view, cx| {
                view.open_network_from_tray(network, enabled, window, cx);
            });
        });
    }
}

fn handle_tray_menu(id: &str, cx: &mut App) {
    match id {
        tray::OPEN => show_window(cx),
        tray::QUIT => cx.quit(),
        tray::JOIN if cx.global::<Desktop>().tray_model.can_join() => {
            open_network_from_tray(cx, None, None);
        }
        _ => match cx.global::<Desktop>().tray_model.resolve(id) {
            Some(tray::Command::Copy(value)) => {
                cx.write_to_clipboard(ClipboardItem::new_string(value))
            }
            Some(tray::Command::Details(network)) => {
                open_network_from_tray(cx, Some(network), None)
            }
            Some(tray::Command::SetEnabled { id, enabled }) => {
                open_network_from_tray(cx, Some(id), Some(enabled));
            }
            None => {}
        },
    }
}

fn make_tray(menu: Menu) -> Result<TrayIcon, Box<dyn Error>> {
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
