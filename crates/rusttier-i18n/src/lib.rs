//! Resolve platform and browser language preferences to a shipped translation.

#![warn(missing_docs)]

/// A language with translations for RustTierOne's own UI.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum Language {
    /// English is used when no available language matches.
    #[default]
    English,
    /// Simplified Chinese as used in mainland China and Singapore.
    SimplifiedChinese,
}

impl Language {
    /// Return the BCP 47 tag used for this translation.
    pub const fn tag(self) -> &'static str {
        match self {
            Self::English => "en",
            Self::SimplifiedChinese => "zh-CN",
        }
    }

    /// Match a language tag, including supported regional variants.
    pub fn from_tag(tag: &str) -> Option<Self> {
        let mut parts = tag.trim().split('-');
        let primary = parts.next()?;
        if primary.eq_ignore_ascii_case("en") {
            Some(Self::English)
        } else if primary.eq_ignore_ascii_case("zh")
            && parts.next().is_none_or(|part| {
                ["Hans", "CN", "SG"]
                    .iter()
                    .any(|candidate| part.eq_ignore_ascii_case(candidate))
            })
        {
            Some(Self::SimplifiedChinese)
        } else {
            None
        }
    }

    /// Select the first supported language in an ordered preference list.
    pub fn preferred<'a>(tags: impl IntoIterator<Item = &'a str>) -> Self {
        tags.into_iter()
            .find_map(Self::from_tag)
            .unwrap_or_default()
    }

    /// Select the highest-ranked supported language in an HTTP Accept-Language header.
    pub fn accept_language(header: &str) -> Self {
        let mut selected = Self::default();
        let mut best_weight = 0.0;
        for range in header.split(',') {
            let (tag, weight) = match range.split_once(';') {
                None => (range, 1.0),
                Some((tag, parameter)) => {
                    let Some((key, value)) = parameter.trim().split_once('=') else {
                        continue;
                    };
                    let Ok(weight) = value.trim().parse::<f32>() else {
                        continue;
                    };
                    if !key.trim().eq_ignore_ascii_case("q") || !(0.0..=1.0).contains(&weight) {
                        continue;
                    }
                    (tag, weight)
                }
            };
            if weight > best_weight
                && let Some(language) = Self::from_tag(tag)
            {
                selected = language;
                best_weight = weight;
            }
        }
        selected
    }
}

#[cfg(test)]
mod tests {
    use super::Language::{self, English, SimplifiedChinese as Chinese};

    #[test]
    fn chooses_supported_display_languages_in_order() {
        assert_eq!(Language::preferred(["ja", "zh-Hans-SG", "en-US"]), Chinese);
        assert_eq!(Language::preferred(["en-GB", "zh-CN"]), English);
        assert_eq!(Language::preferred(["zh-Hant", "zh-TW", "zh-HK"]), English);
        assert_eq!(Language::preferred(["ZH-sg"]), Chinese);
        assert_eq!(Language::preferred([]), English);
    }

    #[test]
    fn respects_http_weights_and_order_without_selecting_excluded_languages() {
        assert_eq!(Language::accept_language("en;q=0.5,zh-CN;q=0.9"), Chinese);
        assert_eq!(Language::accept_language("zh-CN;q=0,en;q=0.2"), English);
        assert_eq!(Language::accept_language("zh-CN,en;q=1"), Chinese);
        assert_eq!(Language::accept_language("fr,zh;q=NaN,en"), English);
        assert_eq!(Language::accept_language("zh-CN;q=3, en;q=0.2"), English);
    }
}
