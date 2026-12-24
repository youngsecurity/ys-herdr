//! Build identity helpers.

pub const BASE_VERSION: &str = env!("CARGO_PKG_VERSION");

/// Where Young Security fork releases (`X.Y.Z+ys.N`) are published.
pub const FORK_RELEASES_URL: &str = "https://github.com/youngsecurity/ys-herdr/releases";

/// Returns the fork build metadata (for example `ys.1` in `0.9.5+ys.1`) when
/// `version` carries SemVer build metadata of the form `ys.<counter>`.
pub fn fork_metadata(version: &str) -> Option<&str> {
    let (_, metadata) = version.split_once('+')?;
    let counter = metadata.strip_prefix("ys.")?;
    (!counter.is_empty() && counter.bytes().all(|byte| byte.is_ascii_digit())).then_some(metadata)
}

/// True when this binary is a fork build that must not self-update from upstream.
pub fn is_fork_build() -> bool {
    fork_metadata(BASE_VERSION).is_some()
}

pub fn channel() -> &'static str {
    non_empty(option_env!("HERDR_BUILD_CHANNEL")).unwrap_or("stable")
}

pub fn build_id() -> Option<&'static str> {
    non_empty(option_env!("HERDR_BUILD_ID"))
}

pub fn version() -> String {
    match channel() {
        "stable" => BASE_VERSION.to_string(),
        channel => match build_id() {
            Some(build_id) => format!("{BASE_VERSION}-{channel}.{build_id}"),
            None => format!("{BASE_VERSION}-{channel}"),
        },
    }
}

pub fn is_preview() -> bool {
    channel() == "preview"
}

fn non_empty(value: Option<&'static str>) -> Option<&'static str> {
    value.and_then(|value| {
        let trimmed = value.trim();
        if trimmed.is_empty() {
            None
        } else {
            Some(trimmed)
        }
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn stable_version_defaults_to_cargo_version() {
        assert!(!super::version().is_empty());
    }

    #[test]
    fn fork_metadata_requires_ys_counter_build_metadata() {
        assert_eq!(super::fork_metadata("0.9.5"), None);
        assert_eq!(super::fork_metadata("0.9.5+ys.1"), Some("ys.1"));
        assert_eq!(super::fork_metadata("0.9.5+ys.12"), Some("ys.12"));
        assert_eq!(super::fork_metadata("0.9.5+other.1"), None);
        assert_eq!(super::fork_metadata("0.9.5+ys."), None);
        assert_eq!(super::fork_metadata("0.9.5+ys.x"), None);
        assert_eq!(super::fork_metadata("0.9.5-preview.abc"), None);
    }

    #[test]
    fn is_fork_build_matches_base_version_metadata() {
        assert_eq!(
            super::is_fork_build(),
            super::fork_metadata(super::BASE_VERSION).is_some()
        );
    }

    #[test]
    fn fork_releases_url_points_at_fork_repository() {
        assert_eq!(
            super::FORK_RELEASES_URL,
            "https://github.com/youngsecurity/ys-herdr/releases"
        );
    }
}
