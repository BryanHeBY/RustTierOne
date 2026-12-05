//! Open modeless desktop dialogs for a network ID or an import directory.

use std::ffi::OsString;
use std::os::windows::ffi::OsStringExt;
use std::path::PathBuf;
use std::{io, ptr};

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
use windows_sys::Win32::Graphics::Gdi::{DEFAULT_GUI_FONT, GetStockObject};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::SetFocus;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BS_DEFPUSHBUTTON, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW, DestroyWindow, GetDlgItem,
    GetDlgItemTextW, GetWindowTextLengthW, HMENU, SW_SHOWNORMAL, SendMessageW, SetForegroundWindow,
    ShowWindow, WM_COMMAND, WM_DESTROY, WM_SETFONT, WS_CAPTION, WS_CHILD, WS_EX_CLIENTEDGE,
    WS_EX_CONTROLPARENT, WS_EX_DLGMODALFRAME, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
};
use windows_sys::core::{PCWSTR, w};

use crate::management::{self, Action};

use super::{APP, App, import, send, show_error, wide};

pub(super) const WINDOW_CLASS: PCWSTR = w!("RustTierOneJoin");
const JOIN_INPUT: i32 = 101;
const JOIN_BUTTON: usize = 102;

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Join,
    Import,
}

pub(super) fn open(app: &App, owner: HWND, kind: Kind) {
    let current = app.dialog.get();
    if !current.is_null() {
        // SAFETY: The tracked dialog belongs to the UI thread and remains open.
        unsafe { SetForegroundWindow(current) };
        return;
    }
    let (title, description, submit, initial) = match kind {
        Kind::Join => (
            app.strings.join_title,
            app.strings.join_description,
            app.strings.join_button,
            vec![0],
        ),
        Kind::Import => {
            let source = rusttier_management_client::migration::default_source_dir();
            use std::os::windows::ffi::OsStrExt;
            (
                app.strings.import_title,
                app.strings.import_hint,
                app.strings.import_button,
                source.as_os_str().encode_wide().chain([0]).collect(),
            )
        }
    };
    // SAFETY: The dialog class is registered. Windows copies named control strings on creation.
    unsafe {
        let window = CreateWindowExW(
            WS_EX_DLGMODALFRAME | WS_EX_CONTROLPARENT,
            WINDOW_CLASS,
            wide(title).as_ptr(),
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
            show_error(
                owner,
                &format!(
                    "{}\n\n{}",
                    app.strings.dialog_failed,
                    io::Error::last_os_error()
                ),
            );
            return;
        }
        let prompt = CreateWindowExW(
            0,
            w!("STATIC"),
            wide(description).as_ptr(),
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
            initial.as_ptr(),
            WS_CHILD
                | WS_VISIBLE
                | WS_TABSTOP
                | windows_sys::Win32::UI::WindowsAndMessaging::ES_AUTOHSCROLL as u32,
            16,
            45,
            320,
            26,
            window,
            JOIN_INPUT as HMENU,
            app.instance,
            ptr::null(),
        );
        let button = CreateWindowExW(
            0,
            w!("BUTTON"),
            wide(submit).as_ptr(),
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
        let font = GetStockObject(DEFAULT_GUI_FONT);
        for control in [prompt, edit, button] {
            if !control.is_null() {
                SendMessageW(control, WM_SETFONT, font as usize, 1);
            }
        }
        app.dialog_kind.set(kind);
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
            // SAFETY: The edit control belongs to the live dialog on this thread.
            let length = unsafe { GetWindowTextLengthW(GetDlgItem(window, JOIN_INPUT)) };
            let mut text = vec![0u16; length as usize + 1];
            let length = unsafe {
                GetDlgItemTextW(window, JOIN_INPUT, text.as_mut_ptr(), text.len() as i32)
            };
            APP.with(|slot| {
                let app = slot.get().unwrap();
                let units = &text[..length as usize];
                match app.dialog_kind.get() {
                    Kind::Join => {
                        let id = String::from_utf16_lossy(units).trim().to_ascii_lowercase();
                        if !management::is_network_id(&id) {
                            show_error(window, app.strings.invalid_network_id);
                            return;
                        }
                        send(app, window, Action::Join(id));
                    }
                    Kind::Import if units.is_empty() => {
                        show_error(window, app.strings.invalid_state_dir);
                        return;
                    }
                    Kind::Import => import(app, window, &PathBuf::from(OsString::from_wide(units))),
                }
                // SAFETY: This handle belongs to the dialog that submitted the action.
                unsafe { DestroyWindow(window) };
            });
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
