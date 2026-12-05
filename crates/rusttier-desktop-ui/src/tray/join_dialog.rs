//! Open and manage the modeless Windows network join dialog.

use std::{io, ptr};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BS_DEFPUSHBUTTON, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow,
    GetDlgItemTextW, HMENU, SW_SHOWNORMAL, SetForegroundWindow, ShowWindow, WM_COMMAND, WM_DESTROY,
    WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE, WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_SYSMENU,
    WS_TABSTOP, WS_VISIBLE,
};
use windows_sys::core::{PCWSTR, w};

use crate::management::{self, Action};

use super::{APP, App, send, show_error};

pub(super) const WINDOW_CLASS: PCWSTR = w!("RustTierOneJoin");
const JOIN_INPUT: i32 = 101;
const JOIN_BUTTON: usize = 102;

pub(super) fn open(app: &App, owner: HWND) {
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
            WINDOW_CLASS,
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

pub(super) unsafe extern "system" fn handle_message(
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
