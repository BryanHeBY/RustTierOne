//! Display the native Windows notification icon, menus, and network join dialog.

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
    POINT, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{COLOR_WINDOW, GetSysColorBrush};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    Shell_NotifyIconW, ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;
use windows_sys::core::{PCWSTR, w};

use crate::management::{self, Action, Network, View};

const TRAY_MESSAGE: u32 = WM_APP + 1;
const REFRESH_TIMER: usize = 1;
const JOIN_INPUT: i32 = 101;
const JOIN_BUTTON: usize = 102;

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
    register_window(instance, icon, w!("RustTierOneJoin"), Some(join_window))?;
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

enum MenuAction {
    Request(Action),
    Join,
    Authorize,
    Login(String),
    Exit,
}

struct Menu(HMENU);

impl Menu {
    fn new() -> Self {
        // SAFETY: The caller owns the popup handle returned by Windows.
        Self(unsafe { CreatePopupMenu() })
    }

    fn add(&self, flags: u32, id: usize, title: &str) -> bool {
        let text = wide(title);
        // SAFETY: The menu is live and AppendMenu copies this NUL-terminated text.
        unsafe { AppendMenuW(self.0, flags, id, text.as_ptr()) != 0 }
    }

    fn action(&self, flags: u32, title: &str, table: &mut Vec<MenuAction>, action: MenuAction) {
        table.push(action);
        self.add(flags, table.len(), title);
    }
}

impl Drop for Menu {
    fn drop(&mut self) {
        // SAFETY: Appending a submenu transfers it to its parent, so only owners reach this drop.
        unsafe { DestroyMenu(self.0) };
    }
}

fn popup(app: &App, window: HWND) {
    let menu = Menu::new();
    let mut actions = Vec::new();
    let snapshot = app.view.lock().unwrap().result.clone();
    match snapshot {
        Some(Ok(snapshot)) => {
            let state = if snapshot.status.online {
                "Online"
            } else {
                "Offline"
            };
            menu.add(
                MF_GRAYED,
                0,
                &label(&format!("{state} · {}", snapshot.status.address)),
            );
            for network in snapshot.networks.iter().take(128) {
                add_network(&menu, &mut actions, network);
            }
            menu.action(MF_STRING, "Join Network…", &mut actions, MenuAction::Join);
        }
        Some(Err(error)) => {
            menu.add(MF_GRAYED, 0, &label(&error));
        }
        None => {
            menu.add(MF_GRAYED, 0, "Connecting to RustTierOne…");
        }
    }
    menu.add(MF_SEPARATOR, 0, "");
    menu.action(
        MF_STRING,
        "Authorize Desktop Access…",
        &mut actions,
        MenuAction::Authorize,
    );
    menu.action(
        MF_STRING,
        "Refresh",
        &mut actions,
        MenuAction::Request(Action::Refresh),
    );
    menu.action(MF_STRING, "Exit", &mut actions, MenuAction::Exit);
    let mut point = POINT::default();
    // SAFETY: The cursor result and menu/window handles are valid for this synchronous popup.
    let selected = unsafe {
        if GetCursorPos(&mut point) == 0 {
            return;
        }
        SetForegroundWindow(window);
        let id = TrackPopupMenu(
            menu.0,
            TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
            point.x,
            point.y,
            0,
            window,
            ptr::null(),
        );
        PostMessageW(window, WM_NULL, 0, 0);
        id
    };
    let Some(index) = (selected as usize).checked_sub(1) else {
        return;
    };
    let Some(action) = actions.into_iter().nth(index) else {
        return;
    };
    match action {
        MenuAction::Request(action) => send(app, window, action),
        MenuAction::Join => open_join(app, window),
        MenuAction::Authorize => authorize(app, window),
        MenuAction::Login(url) => shell(window, w!("open"), &wide(&url), None),
        MenuAction::Exit => {
            // SAFETY: This handler owns the tray window and can destroy it on the UI thread.
            unsafe { DestroyWindow(window) };
        }
    }
}

fn add_network(menu: &Menu, actions: &mut Vec<MenuAction>, network: &Network) {
    let submenu = Menu::new();
    submenu.add(MF_GRAYED, 0, &label(&network.status));
    if let Some(url) = network.login_url.as_deref().filter(|url| browser_url(url)) {
        submenu.action(
            MF_STRING,
            "Open Sign-In Page…",
            actions,
            MenuAction::Login(url.into()),
        );
    }
    for (title, key, selected) in [
        (
            "Allow Managed Addresses and Routes",
            "allowManaged",
            network.allow_managed,
        ),
        (
            "Allow Global Addresses and Routes",
            "allowGlobal",
            network.allow_global,
        ),
        ("Allow Default Route", "allowDefault", network.allow_default),
        ("Allow DNS", "allowDNS", network.allow_dns),
    ] {
        let flags = MF_STRING | if selected { MF_CHECKED } else { 0 };
        submenu.action(
            flags,
            title,
            actions,
            MenuAction::Request(Action::Set {
                id: network.id.clone(),
                key,
                value: !selected,
            }),
        );
    }
    submenu.action(
        MF_STRING,
        "Leave Network",
        actions,
        MenuAction::Request(Action::Leave(network.id.clone())),
    );
    let name = if network.name.is_empty() {
        "Network"
    } else {
        &network.name
    };
    let title = format!("{} · {}", label(name), network.id);
    if menu.add(MF_POPUP, submenu.0 as usize, &title) {
        std::mem::forget(submenu)
    }
}

fn browser_url(url: &str) -> bool {
    (url.starts_with("https://") || url.starts_with("http://"))
        && !url.chars().any(char::is_control)
}

fn label(text: &str) -> String {
    text.chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect::<String>()
        .replace('&', "&&")
}

fn send(app: &App, window: HWND, action: Action) {
    if app.requests.try_send(action).is_err() {
        show_error(
            window,
            "The RustTier service is busy. Try again in a moment.",
        );
    }
}

fn open_join(app: &App, owner: HWND) {
    let current = app.dialog.get();
    if !current.is_null() {
        // SAFETY: The tracked dialog belongs to the UI thread and remains open.
        unsafe { SetForegroundWindow(current) };
        return;
    }
    // SAFETY: The dialog class is registered. Windows copies named control strings on creation.
    unsafe {
        let window = CreateWindowExW(
            WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
            w!("RustTierOneJoin"),
            w!("Join RustTier Network"),
            WS_CAPTION | WS_SYSMENU,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            370,
            165,
            owner,
            ptr::null_mut(),
            app.instance,
            ptr::null(),
        );
        if window.is_null() {
            show_error(owner, &io::Error::last_os_error().to_string());
            return;
        }
        let _ = CreateWindowExW(
            0,
            w!("STATIC"),
            w!("Enter a 16-digit network ID"),
            WS_CHILD | WS_VISIBLE,
            16,
            16,
            320,
            24,
            window,
            ptr::null_mut(),
            app.instance,
            ptr::null(),
        );
        let edit = CreateWindowExW(
            WS_EX_CLIENTEDGE,
            w!("EDIT"),
            w!(""),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP,
            16,
            45,
            320,
            26,
            window,
            JOIN_INPUT as HMENU,
            app.instance,
            ptr::null(),
        );
        let _ = CreateWindowExW(
            0,
            w!("BUTTON"),
            w!("Join"),
            WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_DEFPUSHBUTTON as u32,
            246,
            81,
            90,
            29,
            window,
            JOIN_BUTTON as HMENU,
            app.instance,
            ptr::null(),
        );
        app.dialog.set(window);
        ShowWindow(window, SW_SHOWNORMAL);
        SetForegroundWindow(window);
        SetFocus(edit);
    }
}

unsafe extern "system" fn join_window(
    window: HWND,
    message: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match message {
        WM_COMMAND if wparam & 0xffff == JOIN_BUTTON => {
            let mut text = [0u16; 256];
            // SAFETY: The dialog controls are owned by this thread and text is writable.
            let length = unsafe {
                GetDlgItemTextW(window, JOIN_INPUT, text.as_mut_ptr(), text.len() as i32)
            };
            let id = String::from_utf16_lossy(&text[..length as usize])
                .trim()
                .to_ascii_lowercase();
            if management::is_network_id(&id) {
                APP.with(|slot| send(slot.get().unwrap(), window, Action::Join(id)));
                // SAFETY: A successful submission closes this dialog on its owning thread.
                unsafe { DestroyWindow(window) };
            } else {
                show_error(window, "Enter a 16-digit hexadecimal network ID.");
            }
            0
        }
        WM_DESTROY => {
            APP.with(|slot| slot.get().unwrap().dialog.set(ptr::null_mut()));
            0
        }
        // SAFETY: Forward the unhandled Windows message without altering its arguments.
        _ => unsafe { DefWindowProcW(window, message, wparam, lparam) },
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
    fn quotes_state_paths_and_sanitizes_menu_labels() {
        let args = authorization_args(Path::new("C:\\RustTier State\\")).unwrap();
        assert_eq!(
            String::from_utf16(&args[..args.len() - 1]).unwrap(),
            "--authorize --state-dir \"C:\\RustTier State\\\\\""
        );
        assert_eq!(label("R&D\nNetwork"), "R&&DNetwork");
        assert!(!browser_url("file:///local.exe"));
    }
}
