//! Host OSC 8 link ownership for plugin link handlers.
//!
//! With mouse capture enabled, a host terminal that sees an OSC 8 link handles Ctrl+click
//! itself, before Herdr can route the click to a plugin link handler. The client therefore
//! withholds host links that a local plugin link handler might claim. The plugin registry is
//! host-global, so a shell client on the same host as its Local server reads it directly,
//! provided the server's socket lives under this client's config directory.
//!
//! The client does not mirror the server's availability rules. It claims a conservative
//! superset: every link handler pattern of every enabled plugin, from both the stored
//! registry entry and the freshly reloaded manifest, regardless of platform support or
//! manifest availability. Withholding a link the server would not claim only reproduces
//! the older behavior of withholding every host link, so over-approximating is safe.

use super::*;
use crate::api::schema::InstalledPluginInfo;
use crate::protocol::FrameData;
use std::path::{Path, PathBuf};

/// Link handler patterns read from this host's plugin registry, or why they are unknown.
pub(super) type PluginLinkPatterns = Result<Vec<String>, String>;

const PLUGIN_LINK_POLL_INTERVAL: Duration = Duration::from_secs(2);

/// Whether this client's plugin registry is the one its server uses. With socket overrides
/// the client may attach to a server with another config directory, whose registry is a
/// different file, so ownership stays unknown and every host link is withheld.
pub(super) fn local_registry_trusted() -> bool {
    let socket = crate::server::socket_paths::client_socket_path();
    let config_dir = crate::config::config_dir();
    let trusted = socket_in_config_dir(&socket, &config_dir);
    if !trusted {
        info!(
            socket = %socket.display(),
            config_dir = %config_dir.display(),
            "client socket is outside the config directory; plugin link ownership is unknown"
        );
    }
    trusted
}

/// Pure path predicate for [`local_registry_trusted`]. Canonicalizes best effort and falls
/// back to the raw path when canonicalization fails.
fn socket_in_config_dir(socket: &Path, config_dir: &Path) -> bool {
    fn canonical(path: &Path) -> PathBuf {
        std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
    }
    let Some(socket_dir) = socket.parent() else {
        return false;
    };
    canonical(socket_dir).starts_with(canonical(config_dir))
}

/// Read the host-global plugin registry without the registry lock and without pinning
/// plugin installations. A client must never block attach or create files here.
pub(super) fn load_patterns() -> PluginLinkPatterns {
    crate::persist::plugin_registry::try_load_unlocked()
        .map(|stored| {
            let reloaded = crate::persist::plugin_registry::reload_manifests(
                stored.clone(),
                |path, enabled| {
                    crate::app::load_plugin_manifest(path, enabled).map_err(|(_, message)| message)
                },
            );
            claimed_patterns(&stored, &reloaded)
        })
        .map_err(|error| error.to_string())
}

/// Sorted, deduplicated superset of patterns any enabled plugin might claim: every link
/// handler pattern of every enabled entry in either slice. Disabled plugins claim nothing
/// because the server never routes clicks to them.
fn claimed_patterns(
    stored: &[InstalledPluginInfo],
    reloaded: &[InstalledPluginInfo],
) -> Vec<String> {
    let mut patterns = stored
        .iter()
        .chain(reloaded)
        .filter(|plugin| plugin.enabled)
        .flat_map(|plugin| plugin.link_handlers.iter())
        .map(|handler| handler.pattern.clone())
        .collect::<Vec<_>>();
    patterns.sort_unstable();
    patterns.dedup();
    patterns
}

/// Only a changed pattern list or a flip between known and unknown is worth an event.
fn reload_changed(previous: &PluginLinkPatterns, current: &PluginLinkPatterns) -> bool {
    match (previous, current) {
        (Ok(previous), Ok(current)) => previous != current,
        (Err(_), Err(_)) => false,
        _ => true,
    }
}

pub(super) fn watch_patterns(
    event_tx: tokio::sync::mpsc::Sender<ClientLoopEvent>,
    should_quit: Arc<AtomicBool>,
    initial: PluginLinkPatterns,
) {
    // One bounded registry read per poll per client, independent of rendering and pane count.
    let spawned = crate::thread_spawn::spawn_named("herdr-plugin-links", move || {
        let mut previous = initial;
        loop {
            std::thread::sleep(PLUGIN_LINK_POLL_INTERVAL);
            if should_quit.load(Ordering::Acquire) {
                break;
            }
            let current = load_patterns();
            if reload_changed(&previous, &current) {
                previous = current.clone();
                if event_tx
                    .blocking_send(ClientLoopEvent::PluginLinkPatterns(current))
                    .is_err()
                {
                    break;
                }
            }
        }
    });
    if let Err(error) = spawned {
        warn!(%error, "failed to start plugin link watcher; keeping initial link handler patterns");
    }
}

/// Invalid patterns never match on the server either, so they claim nothing.
pub(super) fn compile_patterns(patterns: &[String]) -> Vec<regex::Regex> {
    patterns
        .iter()
        .filter_map(|pattern| match regex::Regex::new(pattern) {
            Ok(regex) => Some(regex),
            Err(error) => {
                debug!(%error, pattern, "ignoring invalid plugin link pattern");
                None
            }
        })
        .collect()
}

pub(super) fn same_patterns(left: Option<&[regex::Regex]>, right: Option<&[regex::Regex]>) -> bool {
    match (left, right) {
        (Some(left), Some(right)) => left
            .iter()
            .map(regex::Regex::as_str)
            .eq(right.iter().map(regex::Regex::as_str)),
        (None, None) => true,
        _ => false,
    }
}

/// How OSC 8 links in a frame are exposed to the host terminal.
#[derive(Clone, Copy, Debug)]
pub(super) enum HostLinkPolicy<'a> {
    KeepAll,
    WithholdClaimed(&'a [regex::Regex]),
    WithholdAll,
}

/// `claims` is known only for a shell client attached to the Local server of this host that
/// shares this client's config directory.
pub(super) fn host_link_policy<'a>(
    mouse_capture: bool,
    local_endpoint_active: bool,
    claims: Option<&'a [regex::Regex]>,
) -> HostLinkPolicy<'a> {
    if !mouse_capture {
        return HostLinkPolicy::KeepAll;
    }
    match claims {
        Some(claims) if local_endpoint_active => HostLinkPolicy::WithholdClaimed(claims),
        _ => HostLinkPolicy::WithholdAll,
    }
}

pub(super) fn apply_host_link_policy(policy: HostLinkPolicy<'_>, frame: &mut FrameData) {
    match policy {
        HostLinkPolicy::KeepAll => {}
        HostLinkPolicy::WithholdAll => frame.hyperlinks.clear(),
        HostLinkPolicy::WithholdClaimed(claims) => withhold_claimed_links(claims, frame),
    }
}

fn withhold_claimed_links(claims: &[regex::Regex], frame: &mut FrameData) {
    if claims.is_empty() || frame.hyperlinks.is_empty() {
        return;
    }
    let claimed = frame
        .hyperlinks
        .iter()
        .map(|uri| claims.iter().any(|claim| claim.is_match(uri)))
        .collect::<Vec<_>>();
    if !claimed.contains(&true) {
        return;
    }
    // Keep destinations and indices intact; only the host click target is removed.
    for cell in &mut frame.cells {
        if cell
            .hyperlink
            .is_some_and(|index| claimed.get(index as usize) == Some(&true))
        {
            cell.hyperlink = None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::buffer::Buffer;

    const WIDTH: u16 = 40;
    /// 68 columns, so it wraps from row 0 onto row 1 of a 40-column frame.
    const PLAIN: &str = "https://example.test/a/really/long/path/that/wraps/onto/the/next/row";
    /// Sits on row 2.
    const CLAIMED: &str = "obsidian://open?vault=meta&file=note.md";

    fn ok(patterns: &[&str]) -> PluginLinkPatterns {
        Ok(patterns
            .iter()
            .map(|pattern| (*pattern).to_owned())
            .collect())
    }

    fn linked_frame() -> FrameData {
        let mut lines = vec![String::new(); 3];
        let mut links = Vec::new();
        for (offset, ch) in PLAIN.chars().enumerate() {
            let (x, y) = (offset % usize::from(WIDTH), offset / usize::from(WIDTH));
            lines[y].push(ch);
            links.push(((x as u16, y as u16), ch.to_string(), PLAIN.to_owned()));
        }
        for (offset, ch) in CLAIMED.chars().enumerate() {
            lines[2].push(ch);
            links.push(((offset as u16, 2), ch.to_string(), CLAIMED.to_owned()));
        }
        let lines = lines
            .into_iter()
            .map(|line| format!("{line:<width$}", width = usize::from(WIDTH)))
            .collect::<Vec<_>>();
        FrameData::from_ratatui_buffer_with_hyperlinks(&Buffer::with_lines(lines), None, &links)
    }

    /// A client plus the host terminal that receives its encoded frames.
    struct Host {
        client: ClientState,
        terminal: crate::ghostty::Terminal,
    }

    impl Host {
        fn new(patterns: Option<PluginLinkPatterns>) -> Self {
            let mut client = ClientState::test_new();
            client.shell_mouse_capture_preference = true;
            client.mouse_capture_active = true;
            if let Some(patterns) = patterns {
                client.set_plugin_link_patterns(patterns);
            }
            Self {
                client,
                terminal: crate::ghostty::Terminal::new(WIDTH, 3, 0).expect("host terminal"),
            }
        }

        fn present(&mut self) -> String {
            let mut output = Vec::new();
            assert!(self
                .client
                .try_present_frame_to(&mut output, linked_frame()));
            self.terminal.write(&output);
            String::from_utf8(output).expect("utf-8 output")
        }

        /// The host link at the first and last cell of each row of each link.
        fn links(&self) -> [Option<String>; 5] {
            let link = |x: u16, y: u32| self.terminal.viewport_hyperlink_uri(x, y).unwrap();
            let plain_tail = (PLAIN.len() % usize::from(WIDTH)) as u16 - 1;
            [
                link(0, 0),
                link(WIDTH - 1, 0),
                link(0, 1),
                link(plain_tail, 1),
                link(0, 2),
            ]
        }
    }

    fn open(uri: &str) -> String {
        format!("\x1b]8;;{uri}\x1b\\")
    }

    fn plain_rows(link: Option<&str>) -> [Option<String>; 4] {
        let link = link.map(str::to_owned);
        [link.clone(), link.clone(), link.clone(), link]
    }

    fn assert_links(host: &Host, plain: Option<&str>, claimed: Option<&str>) {
        let links = host.links();
        assert_eq!(links[..4], plain_rows(plain), "wrapped link rows");
        assert_eq!(links[4].as_deref(), claimed, "claimed link row");
    }

    #[test]
    fn capture_with_no_claimed_patterns_keeps_full_wrapped_link_on_every_row() {
        let mut host = Host::new(Some(ok(&[])));
        let output = host.present();
        assert!(output.contains(&open(PLAIN)), "{output:?}");
        assert!(output.contains(&open(CLAIMED)), "{output:?}");
        // Every row of the wrapped link targets the full destination, not a row fragment.
        assert_links(&host, Some(PLAIN), Some(CLAIMED));
    }

    #[test]
    fn capture_with_claimed_pattern_withholds_only_matching_links() {
        let mut host = Host::new(Some(ok(&["^obsidian://"])));
        let output = host.present();
        assert!(output.contains(&open(PLAIN)), "{output:?}");
        assert!(!output.contains(&open(CLAIMED)), "{output:?}");
        assert_links(&host, Some(PLAIN), None);
    }

    #[test]
    fn capture_with_unknown_patterns_withholds_all_links() {
        for patterns in [None, Some(Err("registry unreadable".to_owned()))] {
            let mut host = Host::new(patterns);
            let output = host.present();
            assert!(!output.contains("\x1b]8;;h"), "{output:?}");
            assert!(!output.contains("\x1b]8;;o"), "{output:?}");
            assert_links(&host, None, None);
        }
    }

    #[test]
    fn capture_with_ssh_endpoint_active_withholds_all_links() {
        let mut host = Host::new(Some(ok(&[])));
        let remote = endpoint::ClientEndpointId::Ssh(
            endpoint::ProfileId::parse("0123456789abcdef0123456789abcdef").expect("profile id"),
        );
        host.client
            .shell
            .as_mut()
            .expect("test shell")
            .set_active_endpoint_for_test(remote);
        host.present();
        assert_links(&host, None, None);
    }

    #[test]
    fn capture_without_shell_withholds_all_links() {
        let mut host = Host::new(Some(ok(&[])));
        host.client.shell = None;
        host.present();
        assert_links(&host, None, None);
    }

    #[test]
    fn capture_off_keeps_all_links_even_when_claimed() {
        for patterns in [None, Some(ok(&["^obsidian://", "^https://"]))] {
            let mut host = Host::new(patterns);
            host.client.shell_mouse_capture_preference = false;
            host.present();
            assert_links(&host, Some(PLAIN), Some(CLAIMED));
        }
    }

    #[test]
    fn claim_changes_report_change_and_diff_pass_repaints_link_cells() {
        let mut host = Host::new(Some(ok(&[])));
        host.present();
        assert_links(&host, Some(PLAIN), Some(CLAIMED));

        assert!(!host.client.set_plugin_link_patterns(ok(&[])));
        assert!(host.client.set_plugin_link_patterns(ok(&["^obsidian://"])));
        assert!(!host.client.repaint_pending);
        let output = host.present();
        assert!(
            !output.contains("example.test"),
            "unchanged cells: {output:?}"
        );
        assert_links(&host, Some(PLAIN), None);

        assert!(host
            .client
            .set_plugin_link_patterns(Err("registry unreadable".to_owned())));
        assert!(!host
            .client
            .set_plugin_link_patterns(Err("still unreadable".to_owned())));
        host.present();
        assert_links(&host, None, None);

        assert!(host.client.set_plugin_link_patterns(ok(&[])));
        host.present();
        assert_links(&host, Some(PLAIN), Some(CLAIMED));
    }

    #[test]
    fn withheld_links_keep_destination_table_and_indices() {
        let claims = compile_patterns(&["^obsidian://".to_owned()]);
        let mut frame = linked_frame();
        let before = frame.clone();
        apply_host_link_policy(HostLinkPolicy::WithholdClaimed(&claims), &mut frame);
        assert_eq!(frame.hyperlinks, before.hyperlinks);
        for (cell, original) in frame.cells.iter().zip(&before.cells) {
            let claimed = original
                .hyperlink
                .is_some_and(|index| before.hyperlinks[index as usize] == CLAIMED);
            assert_eq!(cell.hyperlink, original.hyperlink.filter(|_| !claimed));
        }

        let mut frame = linked_frame();
        apply_host_link_policy(HostLinkPolicy::WithholdClaimed(&[]), &mut frame);
        assert_eq!(frame, before);
    }

    #[test]
    fn policy_requires_capture_local_endpoint_and_known_claims() {
        let claims = compile_patterns(&["^x".to_owned()]);
        for local in [false, true] {
            for known in [None, Some(&claims[..])] {
                assert!(matches!(
                    host_link_policy(false, local, known),
                    HostLinkPolicy::KeepAll
                ));
            }
        }
        assert!(matches!(
            host_link_policy(true, true, Some(&claims)),
            HostLinkPolicy::WithholdClaimed(_)
        ));
        assert!(matches!(
            host_link_policy(true, false, Some(&claims)),
            HostLinkPolicy::WithholdAll
        ));
        assert!(matches!(
            host_link_policy(true, true, None),
            HostLinkPolicy::WithholdAll
        ));
    }

    fn plugin(id: &str, enabled: bool, patterns: &[&str]) -> InstalledPluginInfo {
        let handlers = patterns
            .iter()
            .enumerate()
            .map(|(index, pattern)| {
                serde_json::json!({
                    "id": format!("h{index}"),
                    "title": "Handler",
                    "pattern": pattern,
                    "action": "open",
                })
            })
            .collect::<Vec<_>>();
        serde_json::from_value::<InstalledPluginInfo>(serde_json::json!({
            "plugin_id": id,
            "name": id,
            "version": "1.0.0",
            "manifest_path": format!("/plugins/{id}/herdr-plugin.toml"),
            "plugin_root": format!("/plugins/{id}"),
            "enabled": enabled,
            "actions": [{ "id": "open", "title": "Open", "command": ["open"] }],
            "link_handlers": handlers,
        }))
        .expect("plugin fixture")
    }

    #[test]
    fn claimed_patterns_are_a_sorted_superset_of_enabled_stored_and_reloaded_handlers() {
        let stored = [
            plugin("disabled", false, &["^disabled:"]),
            plugin("gone", true, &["^zed://", "^gone:"]),
            plugin("moved", true, &["^stored-only:", "^obsidian://"]),
        ];
        let mut gone = stored[1].clone();
        gone.warnings.push(format!(
            "{}manifest missing",
            crate::persist::plugin_registry::MANIFEST_UNAVAILABLE_WARNING_PREFIX
        ));
        let reloaded = [
            plugin("disabled", false, &["^disabled-reloaded:"]),
            gone,
            plugin(
                "moved",
                true,
                &["^obsidian://", "^reloaded-only:", "^zed://"],
            ),
        ];

        assert_eq!(
            claimed_patterns(&stored, &reloaded),
            [
                "^gone:",
                "^obsidian://",
                "^reloaded-only:",
                "^stored-only:",
                "^zed://",
            ]
        );
        assert!(claimed_patterns(&[], &[]).is_empty());
    }

    #[test]
    fn local_registry_requires_socket_under_config_dir() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|elapsed| elapsed.as_nanos())
            .unwrap_or(0);
        let root =
            std::env::temp_dir().join(format!("herdr-plugin-links-{}-{nanos}", std::process::id()));
        let config_dir = root.join("config").join("herdr");
        let session_dir = config_dir.join("sessions").join("work");
        let elsewhere = root.join("elsewhere");
        for dir in [&session_dir, &elsewhere] {
            std::fs::create_dir_all(dir).expect("test dir");
        }

        let check = |config_dir: &Path| {
            assert!(socket_in_config_dir(
                &config_dir.join("herdr-client.sock"),
                config_dir
            ));
            assert!(socket_in_config_dir(
                &config_dir
                    .join("sessions")
                    .join("work")
                    .join("herdr-client.sock"),
                config_dir
            ));
            assert!(!socket_in_config_dir(
                &config_dir
                    .parent()
                    .and_then(Path::parent)
                    .expect("root")
                    .join("elsewhere")
                    .join("herdr-client.sock"),
                config_dir
            ));
            assert!(!socket_in_config_dir(Path::new(""), config_dir));
        };
        // Existing directories exercise canonicalization.
        check(&config_dir);
        // Missing directories fall back to the raw paths.
        check(&root.join("missing").join("herdr"));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn invalid_patterns_claim_nothing_and_reload_ignores_error_text() {
        let claims = compile_patterns(&["(".to_owned(), "^ok$".to_owned()]);
        assert_eq!(
            claims.iter().map(regex::Regex::as_str).collect::<Vec<_>>(),
            ["^ok$"]
        );
        assert!(!reload_changed(&Err("a".into()), &Err("b".into())));
        assert!(reload_changed(&Err("a".into()), &ok(&[])));
        assert!(reload_changed(&ok(&[]), &Err("a".into())));
        assert!(reload_changed(&ok(&[]), &ok(&["x"])));
        assert!(!reload_changed(&ok(&["x"]), &ok(&["x"])));
    }
}
