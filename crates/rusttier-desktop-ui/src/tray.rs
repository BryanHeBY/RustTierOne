//! Run the Windows notification icon and dispatch actions from its message loop.

mod join_dialog;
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
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{PCWSTR, w};

use crate::management::{self, Action, View};

const TRAY_MESSAGE: u32 = WM_APP + 1;
const REFRESH_TIMER: usize = 1;

thread_local! { static APP: OnceCell<App> = const { OnceCell::new() }; }

struct App {
    instance: HINSTANCE,
    icon: HICON,
    state_dir: PathBuf,
    requests: SyncSender<Action>,
    view: Arc<Mutex<View>>,
    taskbar_created: u32,
    dialog: Cell<HWND>,
}

pub(crate) fn run(state_dir: PathBuf) -> Result<(), Box<dyn Error>> {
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
            requests,
            view,
            taskbar_created,
            dialog: Cell::new(ptr::null_mut()),
        });
        assert!(result.is_ok(), "desktop UI initializes once");
    });
    register_window(instance, icon, w!("RustTierOneTray"), Some(tray_window))?;
    register_window(
        instance,
        icon,
        join_dialog::WINDOW_CLASS,
        Some(join_dialog::handle_message),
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
    APP.with(|slot| update_icon(slot.get().unwrap(), window, NIM_ADD));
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
                show_error(window, &error)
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
                    if snapshot.status.online {
                        "Online"
                    } else {
                        "Offline"
                    },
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
    let Some(action) = menu::choose(window, snapshot.as_ref()) else {
        return;
    };
    match action {
        menu::MenuAction::Request(action) => send(app, window, action),
        menu::MenuAction::Join => join_dialog::open(app, window),
        menu::MenuAction::Authorize => authorize(app, window),
        menu::MenuAction::Login(url) => shell(window, w!("open"), &wide(&url), None),
        menu::MenuAction::Exit => {
            // SAFETY: This handler owns the tray window and can destroy it on the UI thread.
            unsafe { DestroyWindow(window) };
        }
    }
}

fn send(app: &App, window: HWND, action: Action) {
    if app.requests.try_send(action).is_err() {
        show_error(
            window,
            "The RustTier service is busy. Try again in a moment.",
        );
    }
}

fn authorize(app: &App, window: HWND) {
    let executable = match std::env::current_exe() {
        Ok(path) => path,
        Err(error) => return show_error(window, &error.to_string()),
    };
    let Some(parameters) = authorization_args(&app.state_dir) else {
        return show_error(window, "Invalid RustTier state directory.");
    };
    let executable: Vec<u16> = executable.as_os_str().encode_wide().chain([0]).collect();
    shell(window, w!("runas"), &executable, Some(&parameters));
}

fn authorization_args(state: &Path) -> Option<Vec<u16>> {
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
        "--authorize --state-dir \""
            .encode_utf16()
            .chain(path)
            .chain(std::iter::repeat_n(u16::from(b'\\'), trailing))
            .chain([u16::from(b'"'), 0])
            .collect(),
    )
}

fn shell(window: HWND, operation: PCWSTR, target: &[u16], arguments: Option<&[u16]>) {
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
        show_error(window, "Windows could not open the requested item.")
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

fn wide(text: &str) -> Vec<u16> {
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
        let args = authorization_args(Path::new("C:\\RustTier State\\")).unwrap();
        assert_eq!(
            String::from_utf16(&args[..args.len() - 1]).unwrap(),
            "--authorize --state-dir \"C:\\RustTier State\\\\\""
        );
    }
}
