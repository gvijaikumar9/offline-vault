//! The opt-in update check: the app's only network code.
//!
//! When the user turns it on (Settings, off by default) or clicks "Check now",
//! this asks GitHub's public API for the latest release of this project and
//! compares version numbers. The request carries no vault data: just the app
//! name and version in the User-Agent, as GitHub requires one. Nothing is
//! downloaded or installed; the user gets a link to the release page.

use std::time::Duration;

use serde::Serialize;

/// The public GitHub repository releases are published to.
pub const RELEASES_REPO: &str = "gvijaikumar9/offline-vault";
/// Automatic checks happen at most this often.
pub const AUTO_CHECK_EVERY_SECS: i64 = 7 * 24 * 3600;
const MAX_RESPONSE_BYTES: u64 = 512 * 1024;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateInfo {
    pub current: String,
    pub latest: String,
    /// The latest release is newer than this build.
    pub newer: bool,
    /// Release page (always on github.com/<RELEASES_REPO>).
    pub url: String,
}

pub fn releases_page() -> String {
    format!("https://github.com/{RELEASES_REPO}/releases")
}

/// Only pages of our own repository may be opened from an update notice.
/// Returns the normalized URL to open, or `None`. Parsing (rather than a
/// prefix check) resolves `..`, so `.../offline-vault/../../evil` is refused.
pub fn release_url(raw: &str) -> Option<String> {
    if raw.contains('\\') {
        return None;
    }
    let url = tauri::Url::parse(raw).ok()?;
    if url.scheme() != "https"
        || url.host_str() != Some("github.com")
        || url.port().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return None;
    }
    let mut segments = url.path_segments()?;
    let (owner, repo) = RELEASES_REPO.split_once('/')?;
    let ok = segments.next().is_some_and(|s| s.eq_ignore_ascii_case(owner))
        && segments.next().is_some_and(|s| s.eq_ignore_ascii_case(repo))
        && segments.next() == Some("releases")
        && segments.all(|s| !s.contains('%'));
    ok.then(|| url.to_string())
}

pub fn is_release_url(raw: &str) -> bool {
    release_url(raw).is_some()
}

/// Ask GitHub for the latest release. Blocking; call off the UI thread.
pub fn fetch_latest(current: &str) -> Result<UpdateInfo, String> {
    // Pure-Rust crypto for TLS; ignore "already installed" on repeat checks.
    // `ring` is deprecated in rustls only for lacking post-quantum key exchange;
    // this request fetches public version data and carries no secrets, and ring
    // builds on every platform without CMake/NASM (unlike aws-lc).
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
    let agent: ureq::Agent = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(10)))
        .max_redirects(3)
        .https_only(true)
        .user_agent(format!("OfflineVault/{current}"))
        .build()
        .into();
    let api = format!("https://api.github.com/repos/{RELEASES_REPO}/releases/latest");
    let mut resp = match agent.get(&api).header("Accept", "application/vnd.github+json").call() {
        Ok(r) => r,
        Err(ureq::Error::StatusCode(404)) => return Err("No release has been published yet.".into()),
        Err(ureq::Error::StatusCode(code)) => return Err(format!("GitHub answered with status {code}. Try again later.")),
        Err(e) => return Err(format!("Could not reach GitHub ({e}). Check your internet connection.")),
    };
    let body = resp
        .body_mut()
        .with_config()
        .limit(MAX_RESPONSE_BYTES)
        .read_to_string()
        .map_err(|e| format!("Could not read GitHub's answer ({e})."))?;
    let json: serde_json::Value = serde_json::from_str(&body).map_err(|_| "GitHub's answer was not understood.".to_string())?;

    let tag = json["tag_name"].as_str().ok_or("GitHub's answer had no version number.")?;
    let latest = tag.trim_start_matches(['v', 'V']).to_owned();
    let url = json["html_url"].as_str().filter(|u| is_release_url(u)).map_or_else(releases_page, str::to_owned);
    let newer = match (parse_version(&latest), parse_version(current)) {
        (Some(l), Some(c)) => l > c,
        _ => false,
    };
    Ok(UpdateInfo { current: current.to_owned(), latest, newer, url })
}

/// "1.2.3" (optionally "v1.2.3", "1.2.3-beta") -> (1, 2, 3). Missing parts are 0.
fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let core = v.trim().trim_start_matches(['v', 'V']).split(['-', '+']).next()?;
    let mut parts = core.split('.').map(|p| p.parse::<u64>());
    let major = parts.next()?.ok()?;
    let minor = parts.next().unwrap_or(Ok(0)).ok()?;
    let patch = parts.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_compare_numerically() {
        assert!(parse_version("1.10.0") > parse_version("1.9.9"));
        assert!(parse_version("v2.0") > parse_version("1.99.99"));
        assert_eq!(parse_version("1.2.3-beta.1"), Some((1, 2, 3)));
        assert_eq!(parse_version("nonsense"), None);
    }

    #[test]
    fn only_our_release_pages_can_be_opened() {
        assert!(is_release_url(&format!("https://github.com/{RELEASES_REPO}/releases/tag/v1.0.0")));
        assert!(!is_release_url("https://github.com/someone-else/offline-vault/releases"));
        assert!(!is_release_url(&format!("http://github.com/{RELEASES_REPO}/releases")));
        assert!(!is_release_url(&format!("https://github.com/{RELEASES_REPO}.evil.com/")));
        assert!(!is_release_url(&format!("https://github.com/{RELEASES_REPO}/../../evil/x")));
        assert!(!is_release_url(&format!("https://github.com/{RELEASES_REPO}/releases/%2e%2e/%2e%2e/x")));
        assert!(!is_release_url(&format!("https://github.com/{RELEASES_REPO}\\..\\..\\evil")));
        assert!(!is_release_url(&format!("https://user@github.com/{RELEASES_REPO}/releases")));
        assert!(!is_release_url(&format!("https://github.com/{RELEASES_REPO}/issues")));
    }
}
