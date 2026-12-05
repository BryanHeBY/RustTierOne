//! Run the Windows notification icon and dispatch actions from its message loop.

mod dialog;
mod menu;

use std::cell::{Cell, OnceCell};
use std::error::Error;
use std::io;
use std::os::windows::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::mpsc::SyncSender;
use std::sync::{Arc, Mutex};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
    WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, GetSysColorBrush};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
    NIN_BALLOONUSERCLICK, NOTIFYICONDATAW, Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{PCWSTR, w};

use crate::management::{self, Action, View};
use crate::strings::Strings;
use rusttier_i18n::Language;

const TRAY_MESSAGE: u32 = WM_APP + 1;
const REFRESH_TIMER: usize = 1;

thread_local! { static APP: OnceCell<App> = const { OnceCell::new() }; }

struct App {
    instance: HINSTANCE,
    icon: HICON,
    state_dir: PathBuf,
    language: Language,
    strings: &'static Strings,
    requests: SyncSender<Action>,
    view: Arc<Mutex<View>>,
    taskbar_created: u32,
    dialog: Cell<HWND>,
    dialog_kind: Cell<dialog::Kind>,
}

pub(crate) fn run(state_dir: PathBuf, language: Language) -> Result<(), Box<dyn Error>> {
    // SAFETY: This named mutex serializes desktop UI instances in the current logon session.
    let handle = unsafe { CreateMutexW(ptr::null(), 0, w!("Local\\RustTierOneDesktop")) };
    if handle.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let _instance = Instance(handle);
    // SAFETY: GetLastError reports whether the immediately preceding successful call opened a mutex.
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        return Ok(());
    }

    // SAFETY: A null module name selects the executable and resource 1 is embedded at build time.
    let instance = unsafe { GetModuleHandleW(ptr::null()) };
    let icon = unsafe { LoadIconW(instance, 1 as PCWSTR) };
    if icon.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    let (requests, view) = management::start(state_dir.clone())?;
    let taskbar_created = unsafe { RegisterWindowMessageW(w!("TaskbarCreated")) };
    APP.with(|slot| {
        let result = slot.set(App {
            instance,
            icon,
            state_dir,
            language,
            strings: Strings::for_language(language),
            requests,
            view,
            taskbar_created,
            dialog: Cell::new(ptr::null_mut()),
            dialog_kind: Cell::new(dialog::Kind::Join),
        });
        assert!(result.is_ok(), "desktop UI initializes once");
    });
    register_window(instance, icon, w!("RustTierOneTray"), Some(tray_window))?;
    register_window(
        instance,
        icon,
        dialog::WINDOW_CLASS,
        Some(dialog::handle_message),
    )?;
    // SAFETY: The class is registered above and the hidden window lives on this UI thread.
    let window = unsafe {
        CreateWindowExW(
            0,
            w!("RustTierOneTray"),
            w!("RustTierOne"),
            0,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            instance,
            ptr::null(),
        )
    };
    if window.is_null() {
        return Err(io::Error::last_os_error().into());
    }
    APP.with(|slot| {
        let app = slot.get().unwrap();
        update_icon(app, window, NIM_ADD);
        offer_import(app, window);
    });
    // SAFETY: The window belongs to this thread and the timer delivers only WM_TIMER messages.
    if unsafe { SetTimer(window, REFRESH_TIMER, 500, None) } == 0 {
        let error = io::Error::last_os_error();
        unsafe { DestroyWindow(window) };
        return Err(error.into());
    }
    let mut message = MSG::default();
    loop {
        // SAFETY: The message is writable and only this UI thread consumes its queue.
        let result = unsafe { GetMessageW(&mut message, ptr::null_mut(), 0, 0) };
        if result == -1 {
            return Err(io::Error::last_os_error().into());
        }
        if result == 0 {
            return Ok(());
        }
        let dialog = APP.with(|slot| slot.get().unwrap().dialog.get());
        // SAFETY: The dialog handle is cleared when Windows destroys that window.
        if !dialog.is_null() && unsafe { IsDialogMessageW(dialog, &message) } != 0 {
            continue;
        }
        // SAFETY: GetMessageW filled the message for this thread.
        unsafe {
            TranslateMessage(&message);
            DispatchMessageW(&message);
        }
    }
}

struct Instance(HANDLE);

impl Drop for Instance {
    fn drop(&mut self) {
        // SAFETY: This wrapper owns the mutex handle for the life of the app.
        unsafe { CloseHandle(self.0) };
    }
}

fn register_window(
    instance: HINSTANCE,
    icon: HICON,
    name: PCWSTR,
    callback: WNDPROC,
) -> io::Result<()> {
    // SAFETY: The predefined cursor and system brush are shared by Windows.
    let class = WNDCLASSW {
        lpfnWndProc: callback,
        hInstance: instance,
        hIcon: icon,
        hCursor: unsafe { LoadCursorW(ptr::null_mut(), IDC_ARROW) },
        hbrBackground: unsafe { GetSysColorBrush(COLOR_WINDOW) },
        lpszClassName: name,
        ..Default::default()
    };
    // SAFETY: The name and callback have static lifetime and the class is initialized.
    if unsafe { RegisterClassW(&class) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

unsafe extern "system" fn tray_window(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let handled = APP.with(|slot| match slot.get() {
        Some(app) if message == app.taskbar_created && message != 0 => {
            update_icon(app, window, NIM_ADD);
            true
        }
        Some(app) if message == TRAY_MESSAGE && lparam as u32 == NIN_BALLOONUSERCLICK => {
            dialog::open(app, window, dialog::Kind::Import);
            true
        }
        Some(app)
            if message == TRAY_MESSAGE
                && [WM_LBUTTONUP, WM_RBUTTONUP].contains(&(lparam as u32)) =>
        {
            popup(app, window);
            true
        }
        Some(app) if message == WM_TIMER && wparam == REFRESH_TIMER => {
            update_icon(app, window, NIM_MODIFY);
            let notice = app.view.lock().unwrap().notice.take();
            if let Some(error) = notice {
                show_error(
                    window,
                    &format!("{}\n\n{error}", app.strings.command_failed),
                )
            }
            true
        }
        Some(app) if message == WM_DESTROY => {
            update_icon(app, window, NIM_DELETE);
            // SAFETY: Signal the current message loop to exit after destroying its tray window.
            unsafe { PostQuitMessage(0) };
            true
        }
        _ => false,
    });
    if handled {
        0
    } else {
        // SAFETY: Forward the original message to Windows for default processing.
        unsafe { DefWindowProcW(window, message, wparam, lparam) }
    }
}

fn update_icon(app: &App, window: HWND, action: u32) {
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_ICON | NIF_MESSAGE | NIF_TIP,
        uCallbackMessage: TRAY_MESSAGE,
        hIcon: app.icon,
        ..Default::default()
    };
    let label = app
        .view
        .lock()
        .unwrap()
        .result
        .as_ref()
        .and_then(|result| result.as_ref().ok())
        .map_or_else(
            || "RustTierOne".to_string(),
            |snapshot| {
                format!(
                    "RustTierOne · {} · {}",
                    app.strings.online_state(snapshot.status.online),
                    snapshot.status.address
                )
            },
        );
    for (slot, character) in data.szTip.iter_mut().take(127).zip(label.encode_utf16()) {
        *slot = character;
    }
    // SAFETY: The icon, structure, and window are valid for this synchronous shell call.
    unsafe { Shell_NotifyIconW(action, &data) };
}

fn popup(app: &App, window: HWND) {
    // The popup has its own message loop. Release the view lock before showing it.
    let snapshot = app.view.lock().unwrap().result.clone();
    let Some(action) = menu::choose(window, snapshot.as_ref(), app.strings) else {
        return;
    };
    match action {
        menu::MenuAction::Request(action) => send(app, window, action),
        menu::MenuAction::Join => dialog::open(app, window, dialog::Kind::Join),
        menu::MenuAction::Import => dialog::open(app, window, dialog::Kind::Import),
        menu::MenuAction::Authorize => authorize(app, window),
        menu::MenuAction::Login(url) => shell(window, w!("open"), &wide(&url), None, app.strings),
        menu::MenuAction::Exit => {
            // SAFETY: This handler owns the tray window and can destroy it on the UI thread.
            unsafe { DestroyWindow(window) };
        }
    }
}

fn send(app: &App, window: HWND, action: Action) {
    if app.requests.try_send(action).is_err() {
        show_error(window, app.strings.busy);
    }
}

fn authorize(app: &App, window: HWND) {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => return show_error(window, &error.to_string()),
    };
    let Some(parameters) = elevated_args(&app.state_dir, app.language, None) else {
        return show_error(window, app.strings.invalid_state_dir);
    };
    let executable: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();
    shell(
        window,
        w!("runas"),
        &executable,
        Some(&parameters),
        app.strings,
    );
}

fn import(app: &App, window: HWND, source: &Path) {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => {
            return show_error(window, &format!("{}\n\n{error}", app.strings.import_failed));
        }
    };
    let Some(parameters) = elevated_args(&app.state_dir, app.language, Some(source)) else {
        return show_error(window, app.strings.invalid_state_dir);
    };
    let executable: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();
    shell(
        window,
        w!("runas"),
        &executable,
        Some(&parameters),
        app.strings,
    );
}

fn elevated_args(state: &Path, language: Language, source: Option<&Path>) -> Option<Vec<u16>> {
    let mut args = wide(&format!("--language {} --state-dir ", language.tag()));
    args.pop();
    args.extend(quote_path(state)?);
    if let Some(source) = source {
        args.extend(" --import-from ".encode_utf16());
        args.extend(quote_path(source)?);
    } else {
        args.extend(" --authorize".encode_utf16());
    }
    args.push(0);
    Some(args)
}

fn quote_path(state: &Path) -> Option<Vec<u16>> {
    let path: Vec<u16> = state.as_os_str().encode_wide().collect();
    if path
        .iter()
        .any(|&unit| unit == 0 || unit == u16::from(b'"'))
    {
        return None;
    }
    let trailing = path
        .iter()
        .rev()
        .take_while(|&&unit| unit == u16::from(b'\\'))
        .count();
    Some(
        std::iter::once(u16::from(b'"'))
            .chain(path)
            .chain(std::iter::repeat_n(u16::from(b'\\'), trailing))
            .chain([u16::from(b'"')])
            .collect(),
    )
}

fn shell(
    window: HWND,
    operation: PCWSTR,
    target: &[u16],
    arguments: Option<&[u16]>,
    strings: &Strings,
) {
    // SAFETY: The target, operation and optional arguments are NUL terminated for the shell call.
    let result = unsafe {
        ShellExecuteW(
            window,
            operation,
            target.as_ptr(),
            arguments.map_or(ptr::null(), |args| args.as_ptr()),
            ptr::null(),
            SW_SHOWNORMAL,
        )
    };
    if result as usize <= 32 {
        show_error(window, strings.open_failed)
    }
}

pub(crate) fn show_error(window: HWND, error: &str) {
    let error = wide(error);
    // SAFETY: The body and title are NUL terminated and remain live until the dialog closes.
    unsafe {
        MessageBoxW(
            window,
            error.as_ptr(),
            w!("RustTierOne"),
            MB_OK | MB_ICONERROR,
        )
    };
}

fn offer_import(app: &App, window: HWND) {
    if !rusttier_management_client::migration::default_source_dir().is_dir() {
        return;
    }
    let Some(local) = std::env::var_os("LOCALAPPDATA") else {
        return;
    };
    let directory = PathBuf::from(local).join("RustTierOne");
    if std::fs::create_dir_all(&directory).is_err()
        || std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(directory.join("zerotier-import-offered"))
            .is_err()
    {
        return;
    }
    let mut data = NOTIFYICONDATAW {
        cbSize: std::mem::size_of::<NOTIFYICONDATAW>() as u32,
        hWnd: window,
        uID: 1,
        uFlags: NIF_INFO,
        dwInfoFlags: NIIF_INFO,
        ..Default::default()
    };
    for (slot, unit) in data
        .szInfoTitle
        .iter_mut()
        .take(63)
        .zip(app.strings.import_title.encode_utf16())
    {
        *slot = unit;
    }
    for (slot, unit) in data
        .szInfo
        .iter_mut()
        .take(255)
        .zip(app.strings.import_offer.encode_utf16())
    {
        *slot = unit;
    }
    // SAFETY: The icon and its window are live, and Windows copies the notification.
    unsafe { Shell_NotifyIconW(NIM_MODIFY, &data) };
}

pub(crate) fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16()
        .filter(|&unit| unit != 0)
        .chain([0])
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quotes_state_paths_with_trailing_backslashes() {
        let args = elevated_args(
            Path::new("C:\\RustTier State\\"),
            Language::SimplifiedChinese,
            None,
        )
        .unwrap();
        assert_eq!(
            String::from_utf16(&args[..args.len() - 1]).unwrap(),
            "--language zh-CN --state-dir \"C:\\RustTier State\\\\\" --authorize"
        );
    }
}
