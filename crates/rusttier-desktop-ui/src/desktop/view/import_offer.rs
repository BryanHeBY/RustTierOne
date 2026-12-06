//! Discover a likely ZeroTier import and remember the user's decision to dismiss it.

use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use gpui_kit::component::ActiveTheme;
use gpui_kit::component::button::{Button, ButtonVariants};
use gpui_kit::*;
use rusttier_management_client::migration::default_source_dir;

use super::DesktopView;

fn dismissed_file() -> Option<PathBuf> {
    Some(
        dirs::config_dir()?
            .join("RustTierOne")
            .join("zerotier-import-dismissed"),
    )
}

pub(super) fn available(destination: &Path) -> bool {
    let source = default_source_dir();
    !dismissed_file().is_some_and(|file| file.exists()) && eligible(&source, destination)
}

fn address(home: &Path) -> Option<[u8; 10]> {
    let mut prefix = [0u8; 11];
    fs::File::open(home.join("identity.public"))
        .ok()?
        .read_exact(&mut prefix)
        .ok()?;
    let (id, delimiter) = prefix.split_first_chunk::<10>()?;
    (delimiter == b":" && id.iter().all(u8::is_ascii_hexdigit) && id.iter().any(|b| *b != b'0'))
        .then(|| id.map(|byte| byte.to_ascii_lowercase()))
}

fn eligible(source: &Path, destination: &Path) -> bool {
    if source == destination || !source.join("identity.secret").is_file() {
        return false;
    }
    address(source).is_some_and(|source_id| address(destination) != Some(source_id))
}

fn empty_membership_store(destination: &Path) -> io::Result<bool> {
    let entries = match fs::read_dir(destination.join("networks.d")) {
        Ok(entries) => entries,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(true),
        Err(error) => return Err(error),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        if name == "paused" {
            let metadata = entry.metadata()?;
            if !metadata.is_file() || metadata.len() != 0 {
                return Ok(false);
            }
        } else if name
            .to_str()
            .and_then(|name| name.strip_suffix(".conf"))
            .is_some_and(|id| id.len() == 16 && id.bytes().all(|byte| byte.is_ascii_hexdigit()))
            && fs::metadata(entry.path())?.is_file()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

impl DesktopView {
    pub(super) fn show_import_offer(&self) -> bool {
        self.import_offer
            && self.snapshot().map_or_else(
                || empty_membership_store(&self.state_dir).unwrap_or(false),
                |snapshot| snapshot.networks.is_empty(),
            )
    }

    pub(super) fn dismiss_import_offer(&mut self) {
        if self.import_offer {
            self.import_offer = false;
            if let Err(error) = save_dismissal() {
                self.feedback = Some(error.to_string());
            }
        }
    }

    pub(super) fn import_offer_panel(&self, cx: &Context<Self>) -> Div {
        div()
            .flex()
            .flex_col()
            .gap_2()
            .p_3()
            .rounded_md()
            .border_1()
            .border_color(cx.theme().border)
            .child(
                div().font_weight(FontWeight::SEMIBOLD).child(
                    self.local("Existing ZeroTier settings found", "发现旧的 ZeroTier 配置"),
                ),
            )
            .child(div().text_sm().child(self.local(
                "Bring your node identity and saved networks into RustTierOne.",
                "可以将原有节点身份和已保存的网络导入 RustTierOne。",
            )))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap_2()
                    .child(
                        Button::new("open-zerotier-import")
                            .primary()
                            .label(self.strings.import)
                            .on_click(cx.listener(|view, _, _, cx| view.begin_import(cx))),
                    )
                    .child(
                        Button::new("dismiss-zerotier-import")
                            .ghost()
                            .label(self.local("Later", "稍后"))
                            .on_click(cx.listener(|view, _, _, cx| {
                                view.dismiss_import_offer();
                                cx.notify();
                            })),
                    ),
            )
    }
}

fn save_dismissal() -> io::Result<()> {
    let file = dismissed_file()
        .ok_or_else(|| io::Error::other("user configuration directory is unavailable"))?;
    fs::create_dir_all(file.parent().expect("the marker has a parent directory"))?;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .open(file)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{eligible, empty_membership_store};
    use std::fs;

    #[test]
    fn prompts_only_for_an_existing_identity_that_is_not_already_imported() {
        let source = tempfile::tempdir().unwrap();
        let target = tempfile::tempdir().unwrap();
        assert!(!eligible(source.path(), target.path()));
        fs::write(source.path().join("identity.secret"), "private fixture").unwrap();
        fs::write(
            source.path().join("identity.public"),
            "ABCDEF1234:0:public fixture",
        )
        .unwrap();
        assert!(eligible(source.path(), target.path()));
        fs::write(
            target.path().join("identity.public"),
            "abcdef1234:0:public fixture",
        )
        .unwrap();
        assert!(!eligible(source.path(), target.path()));
    }

    #[test]
    fn counts_saved_and_paused_networks_but_ignores_local_policy_files() {
        let target = tempfile::tempdir().unwrap();
        assert!(empty_membership_store(target.path()).unwrap());
        let networks = target.path().join("networks.d");
        fs::create_dir(&networks).unwrap();
        fs::write(networks.join("123456789a000001.local.conf"), b"allowDNS=1").unwrap();
        assert!(empty_membership_store(target.path()).unwrap());
        let saved = networks.join("123456789A000001.conf");
        fs::write(&saved, []).unwrap();
        assert!(!empty_membership_store(target.path()).unwrap());
        fs::remove_file(saved).unwrap();
        fs::write(networks.join("paused"), b"123456789a000001\tExample\n").unwrap();
        assert!(!empty_membership_store(target.path()).unwrap());
    }
}
