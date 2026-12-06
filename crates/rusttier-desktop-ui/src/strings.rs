//! Resolve the desktop locale and provide typed English and Chinese labels.

mod en;
mod zh_cn;

#[cfg(windows)]
use std::ptr;

use clap::ValueEnum;
use rusttier_i18n::Language;
#[cfg(windows)]
use windows_sys::Win32::Globalization::{GetUserPreferredUILanguages, MUI_LANGUAGE_NAME};

#[derive(Clone, Copy, Debug, Default, ValueEnum)]
pub(crate) enum LanguageOption {
    #[default]
    Auto,
    #[value(name = "en")]
    English,
    #[value(name = "zh-CN")]
    SimplifiedChinese,
}

impl LanguageOption {
    pub(crate) fn resolve(self) -> Language {
        match self {
            Self::Auto => host_language(),
            Self::English => Language::English,
            Self::SimplifiedChinese => Language::SimplifiedChinese,
        }
    }
}

#[cfg(windows)]
fn host_language() -> Language {
    let mut count = 0;
    let mut size = 0;
    // SAFETY: The size query requires a null buffer and two writable outputs.
    if unsafe {
        GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, ptr::null_mut(), &mut size)
    } == 0
    {
        return Language::default();
    }
    let mut names = vec![0u16; size as usize];
    // SAFETY: names has size writable elements, as specified by the size query.
    if unsafe {
        GetUserPreferredUILanguages(MUI_LANGUAGE_NAME, &mut count, names.as_mut_ptr(), &mut size)
    } == 0
    {
        return Language::default();
    }
    let names = String::from_utf16_lossy(&names);
    Language::preferred(names.split('\0').take(count as usize))
}

#[cfg(unix)]
fn host_language() -> Language {
    let locales: Vec<_> = sys_locale::get_locales().collect();
    Language::preferred(locales.iter().map(String::as_str))
}

pub(crate) fn localized(language: Language, en: &'static str, zh: &'static str) -> &'static str {
    match language {
        Language::English => en,
        Language::SimplifiedChinese => zh,
    }
}

pub(crate) struct Strings {
    pub online: &'static str,
    pub offline: &'static str,
    pub join_title: &'static str,
    pub join_button: &'static str,
    pub join_description: &'static str,
    pub invalid_network_id: &'static str,
    pub connecting: &'static str,
    pub service_unavailable: &'static str,
    #[cfg(windows)]
    pub authorize: &'static str,
    pub refresh: &'static str,
    pub sign_in: &'static str,
    pub managed: &'static str,
    pub global: &'static str,
    pub default_route: &'static str,
    pub dns: &'static str,
    pub leave: &'static str,
    pub unnamed: &'static str,
    pub busy: &'static str,
    pub import: &'static str,
    #[cfg(windows)]
    pub import_summary: &'static str,
    #[cfg(windows)]
    pub import_switch_action: &'static str,
    #[cfg(windows)]
    pub import_start_action: &'static str,
    #[cfg(windows)]
    pub import_cancel: &'static str,
    #[cfg(windows)]
    pub import_title: &'static str,
    #[cfg(windows)]
    pub import_ready: &'static str,
    #[cfg(windows)]
    pub import_offline_ready: &'static str,
    pub import_failed: &'static str,
    pub import_completed: &'static str,
    pub source_directory: &'static str,
    pub destination_directory: &'static str,
    pub node_address: &'static str,
    pub networks: &'static str,
    pub moons: &'static str,
    pub global_settings: &'static str,
    pub backup: &'static str,
    #[cfg(windows)]
    pub old_service_running: &'static str,
    #[cfg(windows)]
    pub old_service_stopped: &'static str,
    pub existing_identity: &'static str,
    statuses: [&'static str; 8],
}

impl Strings {
    pub(crate) fn for_language(language: Language) -> &'static Self {
        match language {
            Language::English => &en::CATALOG,
            Language::SimplifiedChinese => &zh_cn::CATALOG,
        }
    }

    pub(crate) fn online_state(&self, online: bool) -> &'static str {
        if online { self.online } else { self.offline }
    }

    pub(crate) fn network_status(&self, status: &str) -> &'static str {
        let index = match status {
            "OK" => 0,
            "REQUESTING_CONFIGURATION" => 1,
            "ACCESS_DENIED" => 2,
            "NOT_FOUND" => 3,
            "PORT_ERROR" => 4,
            "CLIENT_TOO_OLD" => 5,
            "AUTHENTICATION_REQUIRED" => 6,
            _ => 7,
        };
        self.statuses[index]
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn localizes_network_statuses_without_changing_protocol_codes() {
        let english = Strings::for_language(Language::English);
        let chinese = Strings::for_language(Language::SimplifiedChinese);
        assert_eq!(english.network_status("OK"), "Connected");
        assert_eq!(
            chinese.network_status("AUTHENTICATION_REQUIRED"),
            "需要登录"
        );
        assert_eq!(chinese.network_status("future-status"), "未知状态");
    }
}
