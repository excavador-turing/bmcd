// Copyright 2026 Oleg Tsarev
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! `/etc/network/interfaces` as the boot twin of `switch.json`.
//!
//! On confirm (and on boot heal when the file drifts), the address stanza and
//! the switch topology are written as one file so `ifup -a` brings up bond0 /
//! VLANs before bmcd starts. Live apply still goes through
//! [`super::switch_applier::plan`]; this module only persists and heals the
//! file.
//!
//! Address and switch services both call into here under
//! [`with_interfaces_lock`], so one confirm cannot overwrite the other.

use crate::app::address_document::{
    hook_argument, parse, resolv_conf, AddressDocument, INTERFACE, MARKER, NFS_HOOK_LINE,
};
use crate::app::switch_applier::{
    interface_name, is_best_effort, layout_plan, Command, BOND, BOND_LACP_RATE, BOND_MIIMON,
    BOND_XMIT_HASH_POLICY,
};
use crate::app::switch_document::{PortId, Preset, SecondUplink, SwitchDocument};
use crate::utils::{write_durably, write_durably_with_mode};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Entire-line comment carrying the switch document this file was rendered
/// from. ifupdown-ng treats a leading `#` as a comment; mid-line `#` must not
/// appear inside the JSON (compact serde avoids that).
pub const SWITCH_HEADER_PREFIX: &str = "# bmcd-switch: ";

/// Paths where ifupdown-ng may install its bond executor on this image.
const BOND_EXECUTOR_CANDIDATES: &[&str] = &[
    "/usr/libexec/ifupdown-ng/bond",
    "/usr/lib/ifupdown-ng/bond",
    "/lib/ifupdown-ng/bond",
];

static INTERFACES_LOCK: Mutex<()> = Mutex::new(());

/// Serialise every read-modify-write of `/etc/network/interfaces`.
pub fn with_interfaces_lock<R>(f: impl FnOnce() -> R) -> R {
    let _guard = INTERFACES_LOCK
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    f()
}

/// Where ifupdown-ng's bond executor may be on this image, as paths.
pub fn bond_executor_paths() -> Vec<PathBuf> {
    BOND_EXECUTOR_CANDIDATES
        .iter()
        .map(|name| crate::hal::path(name))
        .collect()
}

/// True when one of `candidates` is ifupdown-ng's bond executor, which is what
/// brings up a `bond-slaves` stanza at boot. The candidates are the caller's
/// to choose, so a test can say where it is, or that it is nowhere.
pub fn bond_executor_in(candidates: &[PathBuf]) -> bool {
    candidates.iter().any(|path| path.is_file())
}

/// [`bond_executor_in`] for the paths on a real board.
pub fn bond_executor_present() -> bool {
    bond_executor_in(&bond_executor_paths())
}

/// Members of `br0`, derived from the same port names [`interface_name`] owns.
pub fn bridge_ports(switch: &SwitchDocument) -> String {
    let mut names: Vec<&str> = [PortId::Node1, PortId::Node2, PortId::Node3, PortId::Node4]
        .into_iter()
        .filter_map(interface_name)
        .collect();
    if switch.second_uplink.bonded() {
        names.push(BOND);
    } else {
        names.extend(["ge0", "ge1"]);
    }
    names.join(" ")
}

/// Flat document with the same uplink shape as `wanted`, so `plan` emits VLAN /
/// filtering / STP only — bond create/destroy stays in the native stanzas.
pub fn boot_baseline(wanted: &SwitchDocument) -> SwitchDocument {
    Preset::Flat {
        second_uplink: wanted.second_uplink,
    }
    .expand()
}

/// Full `/etc/network/interfaces` for this address + switch pair, with the
/// bond declared in it when this image can bring one up from a file.
pub fn render(address: &AddressDocument, switch: &SwitchDocument) -> String {
    render_with(address, switch, bond_executor_present())
}

/// [`render`], told whether the bond executor is there rather than looking.
pub fn render_with(
    address: &AddressDocument,
    switch: &SwitchDocument,
    bond_executor: bool,
) -> String {
    let header = format!(
        "{SWITCH_HEADER_PREFIX}{}\n",
        serde_json::to_string(switch).expect("SwitchDocument is serializable")
    );
    let ports = bridge_ports(switch);
    let mut out = format!(
        "{MARKER}\n\
         {header}\
         # Edit through the API or the Network / Switch tabs; this file is replaced whole on\n\
         # every confirmed change.\n\
         \n\
         auto lo\n\
         iface lo inet loopback\n\
         \n"
    );

    let lag = switch.second_uplink.bonded();
    if let Some(mode) = switch.second_uplink.bond_mode().filter(|_| bond_executor) {
        // The bond executor passes every bond-* line to `ip link add`, so
        // this matches switch_applier's live bond.
        out.push_str(&format!(
            "auto {BOND}\n\
             iface {BOND} inet manual\n\
             \x20 bond-slaves ge0 ge1\n\
             \x20 bond-mode {mode}\n\
             \x20 bond-miimon {BOND_MIIMON}\n"
        ));
        if switch.second_uplink == SecondUplink::Lag {
            out.push_str(&format!(
                "  bond-xmit-hash-policy {BOND_XMIT_HASH_POLICY}\n  bond-lacp-rate {BOND_LACP_RATE}\n"
            ));
        } else {
            // The primary must already be a member when the option is set.
            // br0 depends on bond0, so a line that fails here would leave br0
            // with no address: losing the preference is the smaller harm.
            out.push_str(
                "  post-up ip link set dev bond0 type bond primary ge0 primary_reselect failure || true\n",
            );
        }
        out.push('\n');
    }

    out.push_str(&format!("auto {INTERFACE}\n"));
    match address {
        AddressDocument::Dhcp => {
            out.push_str(&format!(
                "iface {INTERFACE} inet dhcp\n\
                 \x20 bridge-ports {ports}\n\
                 \x20 wait-delay 15\n\
                 \x20 hostname $(hostname)\n"
            ));
            if lag {
                // LACP needs a few seconds to reach Distributing. The default
                // udhcpc retries (3 x 3 s) give up before that at boot.
                out.push_str("  udhcpc-opts \"-t 25 -T 2\"\n");
            }
        }
        AddressDocument::Static(s) => {
            out.push_str(&format!(
                "iface {INTERFACE} inet static\n\
                 \x20 address {}\n\
                 \x20 netmask {}\n",
                s.address,
                s.netmask()
            ));
            if let Some(gw) = s.gateway {
                out.push_str(&format!("  gateway {gw}\n"));
            }
            out.push_str(&format!(
                "  bridge-ports {ports}\n\
                 \x20 wait-delay 15\n"
            ));
            if !s.dns.is_empty() || s.search.is_some() {
                let names: Vec<String> = s.dns.iter().map(ToString::to_string).collect();
                if !names.is_empty() {
                    out.push_str(&format!("  dns-nameservers {}\n", names.join(" ")));
                }
                if let Some(search) = &s.search {
                    out.push_str(&format!("  dns-search {search}\n"));
                }
                out.push_str(&format!(
                    "  up printf '{}' > /etc/resolv.conf\n",
                    hook_argument(&resolv_conf(&s.dns, s.search.as_deref()))
                ));
            }
        }
    }

    push_boot_lines(&mut out, &layout_plan(&boot_baseline(switch), switch));
    out
}

/// Made before the VLAN lines and removed by one that fails. Filtering is
/// turned on only while it is there, so anything that goes wrong, this file
/// included, leaves filtering off. `/run` is empty at every boot.
const VLAN_OK_FLAG: &str = "/run/bmcd-br0-vlan.ok";

/// The switch lines of the br0 stanza.
///
/// ifupdown-ng 0.12.1 runs, for `ifup br0`: the bridge executor (creates br0
/// and adds the ports), then the `pre-up` lines, then the DHCP client, then
/// the `post-up` lines. The VLAN lines are `pre-up`, so that the BMC is in its
/// VLAN before it asks for a lease.
///
/// A `pre-up` line that exits non-zero stops `ifup` before br0 gets any
/// address, which loses the BMC. So no `pre-up` line may fail. Turning on
/// filtering is skipped instead when a VLAN line before it failed: the bridge
/// then stays flat and the board stays reachable.
///
/// Spanning tree stays `post-up`: it says nothing about which VLAN the lease
/// comes from, and before the DHCP client it would hold back the first
/// requests while the ports listen and learn.
fn push_boot_lines(out: &mut String, commands: &[Command]) {
    let filtering = |c: &Command| c.ends_with(&["vlan_filtering".to_string(), "1".to_string()]);
    let spanning_tree = |c: &Command| c.iter().any(|word| word == "stp_state");
    let guarded = commands.iter().any(filtering);
    if guarded {
        out.push_str(&format!("  pre-up touch {VLAN_OK_FLAG} || true\n"));
    }
    for command in commands.iter().filter(|c| !spanning_tree(c)) {
        let line = shell_join(command);
        out.push_str(&if filtering(command) {
            format!("  pre-up test -e {VLAN_OK_FLAG} && {line} || true\n")
        } else if guarded && !is_best_effort(command) {
            // The commands are fixed words, port names and numbers, so they
            // can stand inside the quotes.
            format!(
                "  pre-up {line} || {{ rm -f {VLAN_OK_FLAG}; \
                 echo 'bmcd: VLAN filtering stays off, this failed: {line}'; }} || true\n"
            )
        } else {
            // A delete that finds nothing to delete says nothing about the
            // table: see `is_best_effort`.
            format!("  pre-up {line} || true\n")
        });
    }
    for command in commands.iter().filter(|c| spanning_tree(c)) {
        out.push_str(&format!("  post-up {}\n", shell_join(command)));
    }
}

/// Read the `# bmcd-switch:` header, if this daemon wrote one.
pub fn switch_from_header(contents: &str) -> Option<SwitchDocument> {
    for line in contents.lines() {
        let Some(json) = line.trim().strip_prefix(SWITCH_HEADER_PREFIX) else {
            continue;
        };
        return SwitchDocument::from_json_str(json);
    }
    None
}

/// Why `/etc/network/interfaces` may not be rewritten for a switch confirm.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HandWrittenInterfaces;

/// Address document to keep when rewriting interfaces for a switch confirm.
///
/// Returns [`HandWrittenInterfaces`] for a file this daemon did not write and
/// that is more than the image's own DHCP default — callers must opt in and
/// keep a copy, the same way the address service does.
pub fn address_for_rewrite(contents: &str) -> Result<AddressDocument, HandWrittenInterfaces> {
    if contents.trim().is_empty() {
        return Ok(AddressDocument::Dhcp);
    }
    let parsed = parse(contents);
    if parsed.ours {
        return Ok(parsed.document.unwrap_or(AddressDocument::Dhcp));
    }
    if is_image_default(contents) {
        return Ok(AddressDocument::Dhcp);
    }
    Err(HandWrittenInterfaces)
}

/// The image's stock file, compared on significant lines only.
pub fn is_image_default(contents: &str) -> bool {
    significant_lines(contents) == significant_lines(&AddressDocument::Dhcp.render())
}

fn significant_lines(text: &str) -> Vec<&str> {
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        // The old image ran this hook. It is not part of the file we write
        // anymore, and a board that still has it is still the stock file.
        .filter(|l| *l != NFS_HOOK_LINE)
        .collect()
}

/// Write `interfaces` from address + switch. Returns whether the bytes changed.
pub fn write_interfaces(
    path: &Path,
    address: &AddressDocument,
    switch: &SwitchDocument,
) -> std::io::Result<bool> {
    write_interfaces_with(path, address, switch, bond_executor_present())
}

/// [`write_interfaces`], told whether the bond executor is there.
pub fn write_interfaces_with(
    path: &Path,
    address: &AddressDocument,
    switch: &SwitchDocument,
    bond_executor: bool,
) -> std::io::Result<bool> {
    let wanted = render_with(address, switch, bond_executor);
    let current = std::fs::read_to_string(path).unwrap_or_default();
    if current == wanted {
        return Ok(false);
    }
    write_durably(path, wanted.as_bytes())?;
    Ok(true)
}

/// True when the br0 stanza still sets VLANs or filtering in `post-up`, after
/// the DHCP client has started: what bmcd 2.59.0 and older wrote.
fn has_late_vlan_lines(contents: &str) -> bool {
    let mut in_br0 = false;
    contents.lines().any(|line| {
        let mut words = line.split_whitespace();
        match words.next() {
            Some("iface") => in_br0 = words.next() == Some(INTERFACE),
            Some("auto") => in_br0 = false,
            Some("post-up") if in_br0 => {
                return line.contains("bridge vlan ") || line.contains("vlan_filtering")
            }
            _ => {}
        }
        false
    })
}

/// `bmcd --rewrite-interfaces`: before the network starts, move the VLAN lines
/// an earlier bmcd wrote to where this one writes them. The first boot of an
/// updated board would otherwise ask for its lease before the VLANs are set.
/// Returns the line to log, if there is anything to say.
///
/// Nothing is done unless there is such a line, so any other difference, a hand
/// edit included, stays for this boot's network. The daemon still rewrites it
/// when it starts. When there is a line to move, the whole file is written
/// again, and a hand edit in it is lost here rather than then.
///
/// It is rewritten only when bmcd wrote it, its address can be read, and the
/// switch document in its header is the one saved in `switch.json`. When the
/// two differ (a confirm cut short, a hand edit), the file is left as it is and
/// the daemon sorts it out once the network is up: see `boot_apply`. A trial is
/// never read: it lives in `/run`, which is empty at boot.
pub fn rewrite_before_network(
    interfaces: &Path,
    switch_config: &Path,
    bond_executor: bool,
) -> Option<String> {
    let file = interfaces.display();
    let left = |why: String| Some(format!("{file} left as it is: {why}"));
    let contents = match std::fs::read_to_string(interfaces) {
        Ok(contents) => contents,
        Err(e) => return left(format!("cannot read it: {e}")),
    };
    let parsed = parse(&contents);
    if !parsed.ours || !has_late_vlan_lines(&contents) {
        return None;
    }
    let Some(header) = switch_from_header(&contents) else {
        return left("it has no readable switch header".to_string());
    };
    let Some(address) = parsed.document else {
        return left("its address cannot be read".to_string());
    };
    let saved = match std::fs::read(switch_config) {
        Ok(raw) => SwitchDocument::from_json_slice(&raw),
        Err(e) => return left(format!("cannot read {}: {e}", switch_config.display())),
    };
    let Some(saved) = saved else {
        return left(format!("{} is not readable", switch_config.display()));
    };
    if saved != header {
        return left(format!(
            "its switch header and {} differ",
            switch_config.display()
        ));
    }
    // Never the same as `contents`: this writes no VLAN line as `post-up`.
    let wanted = render_with(&address, &saved, bond_executor);
    let mode = std::fs::metadata(interfaces)
        .ok()
        .map(|meta| meta.permissions().mode() & 0o7777);
    match write_durably_with_mode(interfaces, wanted.as_bytes(), mode) {
        Ok(()) => Some(format!("{file} rewritten before the network starts")),
        Err(e) => left(format!("cannot write it: {e}")),
    }
}

fn shell_join(command: &Command) -> String {
    command
        .iter()
        .map(|part| {
            if part.is_empty()
                || part.contains(|c: char| c.is_whitespace() || "\"'\\$`".contains(c))
            {
                // A hook line is not a shell script with mid-line comments; still
                // quote empties and metacharacters so ifupdown-ng passes argv
                // intact.
                format!("'{}'", part.replace('\'', "'\\''"))
            } else {
                part.clone()
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::switch_document::SecondUplink;

    #[test]
    fn flat_render_keeps_independent_bridge_ports_and_marker() {
        let text = render(&AddressDocument::Dhcp, &Preset::flat().expand());
        assert!(text.starts_with(MARKER));
        assert!(text.contains(SWITCH_HEADER_PREFIX));
        assert!(text.contains("node1 node2 node3 node4 ge0 ge1"));
        assert!(!text.contains("auto bond0"));
    }

    #[test]
    fn lag_render_adds_bond0_and_bridge_ports() {
        let switch = Preset::Flat {
            second_uplink: SecondUplink::Lag,
        }
        .expand();
        let text = render_with(&AddressDocument::Dhcp, &switch, true);
        assert!(text.contains("auto bond0"));
        assert!(text.contains("node1 node2 node3 node4 bond0"));
        assert!(text.contains("bond-mode 802.3ad"));
        assert!(text.contains("bond-xmit-hash-policy layer2+3"));
        assert!(text.contains("bond-lacp-rate fast"));
        assert!(text.contains("udhcpc-opts \"-t 25 -T 2\""));
        assert!(
            !text.contains("link add bond0"),
            "bond comes from the stanza, not post-up"
        );
    }

    #[test]
    fn header_round_trips_the_switch_document() {
        let switch = Preset::Trunk {
            management_vid: 10,
            node_vid: 20,
            second_uplink: SecondUplink::Lag,
        }
        .expand();
        let text = render_with(&AddressDocument::Dhcp, &switch, true);
        let back = switch_from_header(&text).expect("header");
        assert_eq!(back, switch);
    }

    fn trunk(second_uplink: SecondUplink) -> SwitchDocument {
        Preset::Trunk {
            management_vid: 10,
            node_vid: 20,
            second_uplink,
        }
        .expand()
    }

    /// The commands of the br0 stanza's lines of one kind.
    fn hooks<'a>(text: &'a str, kind: &str) -> Vec<&'a str> {
        let stanza = text.split("iface br0 ").nth(1).expect("br0 stanza");
        stanza
            .lines()
            .filter_map(|l| l.strip_prefix("  ")?.strip_prefix(kind)?.strip_prefix(' '))
            .collect()
    }

    #[test]
    fn trunk_hooks_program_br0_self() {
        let text = render(&AddressDocument::Dhcp, &trunk(SecondUplink::Off));
        assert!(
            text.contains("pre-up bridge vlan add dev br0 vid 10 pvid untagged self"),
            "{text}"
        );
    }

    /// The DHCP client starts after `pre-up` and before `post-up`, so every
    /// VLAN line must be `pre-up`, with filtering turned on last.
    #[test]
    fn every_vlan_line_runs_before_the_address_is_set() {
        let fixed = AddressDocument::Static(crate::app::address_document::StaticAddress {
            address: "10.0.0.5".parse().unwrap(),
            prefix: 24,
            gateway: Some("10.0.0.1".parse().unwrap()),
            dns: vec!["10.0.0.1".parse().unwrap()],
            search: None,
        });
        for uplink in [
            SecondUplink::Off,
            SecondUplink::Redundant,
            SecondUplink::Lag,
            SecondUplink::ActiveBackup,
        ] {
            for address in [&AddressDocument::Dhcp, &fixed] {
                let switch = trunk(uplink);
                let text = render_with(address, &switch, true);
                let before = hooks(&text, "pre-up");
                for command in layout_plan(&boot_baseline(&switch), &switch) {
                    let line = shell_join(&command);
                    if !line.contains("stp_state") {
                        assert!(before.iter().any(|l| l.contains(&line)), "{line}: {text}");
                    }
                }
                assert!(
                    before.last().unwrap().contains("vlan_filtering 1"),
                    "{text}"
                );
                assert!(before.iter().all(|l| l.ends_with(" || true")), "{text}");
                assert!(
                    hooks(&text, "post-up")
                        .iter()
                        .all(|l| l.contains("stp_state")),
                    "{text}"
                );
                assert_eq!(address_for_rewrite(&text).as_ref(), Ok(address));
                assert_eq!(switch_from_header(&text), Some(switch));
                if uplink.bonded() {
                    assert!(before.iter().any(|l| l.contains("dev bond0 vid")), "{text}");
                }
            }
        }
    }

    #[test]
    fn spanning_tree_is_left_to_after_the_address() {
        let mut switch = trunk(SecondUplink::Redundant);
        switch.stp = true;
        let text = render(&AddressDocument::Dhcp, &switch);
        assert_eq!(
            hooks(&text, "post-up"),
            ["ip link set dev br0 type bridge stp_state 1"]
        );
        assert!(
            !hooks(&text, "pre-up")
                .iter()
                .any(|l| l.contains("stp_state")),
            "{text}"
        );
    }

    /// Runs the `pre-up` lines as ifupdown-ng does, each in its own `sh -c`
    /// and stopping at the first that fails, with `ip` and `bridge` replaced
    /// by scripts that fail for arguments holding `failing`. The ok file is at
    /// `ok` inside a scratch directory. Returns what `ip` and `bridge` were
    /// asked, and what the lines printed.
    fn run_pre_up_with(failing: &str, ok: &str) -> (String, String) {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::with_prefix("switch-pre-up").expect("temp dir");
        let log = dir.path().join("log");
        for tool in ["ip", "bridge"] {
            let path = dir.path().join(tool);
            std::fs::write(
                &path,
                format!(
                    "#!/bin/sh\necho \"{tool} $*\" >> {}\n\
                     case \"{tool} $*\" in *\"{failing}\"*) exit 1 ;; esac\n",
                    log.display()
                ),
            )
            .unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let flag = dir.path().join(ok);
        let text = render(&AddressDocument::Dhcp, &trunk(SecondUplink::Redundant));
        let mut printed = String::new();
        for line in hooks(&text, "pre-up") {
            let line = line.replace(VLAN_OK_FLAG, flag.to_str().unwrap());
            let output = std::process::Command::new("/bin/sh")
                .args(["-c", &line])
                .env(
                    "PATH",
                    format!("{}:/usr/bin:/bin", dir.path().to_str().unwrap()),
                )
                .output()
                .unwrap();
            assert!(output.status.success(), "this line would stop ifup: {line}");
            printed.push_str(&String::from_utf8(output.stdout).unwrap());
        }
        (std::fs::read_to_string(&log).unwrap(), printed)
    }

    fn run_pre_up(failing: &str) -> String {
        run_pre_up_with(failing, "vlan.ok").0
    }

    /// Without the ok file nothing says the table is whole.
    #[test]
    fn an_ok_file_that_cannot_be_made_leaves_filtering_off_and_fails_no_line() {
        let (ran, _) = run_pre_up_with("nothing fails", "no-such-directory/vlan.ok");
        assert!(ran.contains("vlan add dev br0 vid 10"), "{ran}");
        assert!(!ran.contains("vlan_filtering"), "{ran}");
    }

    #[test]
    fn a_failed_vlan_line_says_which_one() {
        let (_, printed) = run_pre_up_with("vlan add dev node1 vid 20", "vlan.ok");
        assert_eq!(
            printed,
            "bmcd: VLAN filtering stays off, this failed: \
             bridge vlan add dev node1 vid 20 pvid untagged\n"
        );
        assert_eq!(run_pre_up_with("nothing fails", "vlan.ok").1, "");
    }

    /// br0 depends on bond0: a failing line there would cost br0 its address.
    #[test]
    fn the_active_backup_preference_cannot_fail_bond0() {
        let text = render_with(
            &AddressDocument::Dhcp,
            &trunk(SecondUplink::ActiveBackup),
            true,
        );
        assert!(
            text.contains("primary ge0 primary_reselect failure || true\n"),
            "{text}"
        );
    }

    #[test]
    fn filtering_is_turned_on_when_every_line_worked() {
        let ran = run_pre_up("nothing fails");
        assert!(ran.contains("vlan_filtering 1"), "{ran}");
    }

    /// The bridge's own delete may find nothing: that is not a failure.
    #[test]
    fn a_delete_that_finds_nothing_does_not_hold_filtering_back() {
        let ran = run_pre_up("vlan del dev br0 vid 1 self");
        assert!(ran.contains("vlan_filtering 1"), "{ran}");
    }

    /// The BMC stays on a flat bridge, with an address, when its VLAN or a
    /// port's could not be set.
    #[test]
    fn a_failed_vlan_line_leaves_filtering_off_and_fails_no_line() {
        for failing in [
            "vlan add dev br0 vid 10",
            "vlan del dev node1 vid 1",
            "vlan add dev node1 vid 20",
        ] {
            let ran = run_pre_up(failing);
            assert!(ran.contains(failing), "{ran}");
            assert!(!ran.contains("vlan_filtering"), "{failing}: {ran}");
        }
    }

    /// An image with no bond executor cannot bring the bond up from the file,
    /// so the file does not declare it; apply refuses LACP there.
    #[test]
    fn without_the_bond_executor_the_file_declares_no_bond() {
        let switch = Preset::Flat {
            second_uplink: SecondUplink::Lag,
        }
        .expand();
        let text = render_with(&AddressDocument::Dhcp, &switch, false);
        assert!(!text.contains("auto bond0"), "{text}");
    }

    /// The executor is found where the caller says, not where the build is.
    #[test]
    fn the_bond_executor_is_looked_for_in_the_given_paths() {
        let dir = tempfile::TempDir::with_prefix("switch-bond-executor").expect("temp dir");
        let there = dir.path().join("bond");
        std::fs::write(&there, "#!/bin/sh\n").unwrap();
        let absent = dir.path().join("nowhere");
        assert!(bond_executor_in(&[absent.clone(), there]));
        assert!(!bond_executor_in(&[absent]));
        assert!(!bond_executor_in(&[]));
    }

    /// A delete that may find nothing to delete does not mark the table as
    /// failed; every other line does.
    #[test]
    fn only_the_bridges_own_delete_is_tolerated() {
        let text = render(&AddressDocument::Dhcp, &trunk(SecondUplink::Off));
        assert!(
            text.contains("  pre-up bridge vlan del dev br0 vid 1 self || true\n"),
            "{text}"
        );
        assert!(
            text.contains(&format!(
                "  pre-up bridge vlan del dev node1 vid 1 || {{ rm -f {VLAN_OK_FLAG}; "
            )),
            "{text}"
        );
    }

    // ---- before the network ------------------------------------------------

    /// What an earlier version wrote: the switch lines as `post-up`.
    fn post_up(address: &AddressDocument, switch: &SwitchDocument) -> String {
        let new = render_with(address, switch, true);
        let mut old: String = new
            .lines()
            .filter(|l| !l.starts_with("  pre-up "))
            .filter(|l| !l.starts_with("  post-up ip link set dev br0"))
            .map(|l| format!("{l}\n"))
            .collect::<String>()
            .replace("reselect failure || true\n", "reselect failure\n");
        for command in layout_plan(&boot_baseline(switch), switch) {
            let tolerated = if is_best_effort(&command) {
                " || true"
            } else {
                ""
            };
            old.push_str(&format!("  post-up {}{tolerated}\n", shell_join(&command)));
        }
        old
    }

    /// An `interfaces` file and a `switch.json` as a board holds them.
    struct Board {
        dir: tempfile::TempDir,
    }

    impl Board {
        fn new(interfaces: &str, saved: Option<&SwitchDocument>) -> Self {
            let dir = tempfile::TempDir::with_prefix("switch-rewrite").expect("temp dir");
            std::fs::write(dir.path().join("interfaces"), interfaces).unwrap();
            if let Some(saved) = saved {
                let bytes = serde_json::to_vec_pretty(saved).unwrap();
                std::fs::write(dir.path().join("switch.json"), bytes).unwrap();
            }
            Board { dir }
        }

        fn rewrite(&self) -> Option<String> {
            rewrite_before_network(
                &self.dir.path().join("interfaces"),
                &self.dir.path().join("switch.json"),
                true,
            )
        }

        fn interfaces(&self) -> String {
            std::fs::read_to_string(self.dir.path().join("interfaces")).unwrap()
        }

        fn names(&self) -> Vec<String> {
            let mut names: Vec<_> = std::fs::read_dir(self.dir.path())
                .unwrap()
                .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
                .collect();
            names.sort();
            names
        }
    }

    fn fixed_address() -> AddressDocument {
        AddressDocument::Static(crate::app::address_document::StaticAddress {
            address: "10.0.0.5".parse().unwrap(),
            prefix: 24,
            gateway: Some("10.0.0.1".parse().unwrap()),
            dns: vec!["10.0.0.1".parse().unwrap()],
            search: Some("lan".to_string()),
        })
    }

    #[test]
    fn an_old_file_is_rewritten_before_the_network_starts() {
        for switch in [
            Preset::Split.expand(),
            trunk(SecondUplink::Redundant),
            trunk(SecondUplink::Lag),
            trunk(SecondUplink::ActiveBackup),
        ] {
            for address in [AddressDocument::Dhcp, fixed_address()] {
                let old = post_up(&address, &switch);
                assert!(old.contains("  post-up bridge vlan"), "{old}");
                let board = Board::new(&old, Some(&switch));
                let said = board.rewrite().expect("says so");
                assert!(said.contains("rewritten"), "{said}");
                assert_eq!(board.interfaces(), render_with(&address, &switch, true));
                assert_eq!(board.names(), ["interfaces", "switch.json"]);
                // The second boot has nothing to do.
                assert_eq!(board.rewrite(), None);
            }
        }
    }

    #[test]
    fn the_rewrite_keeps_the_files_mode() {
        use std::os::unix::fs::PermissionsExt;
        let switch = Preset::Split.expand();
        let board = Board::new(&post_up(&AddressDocument::Dhcp, &switch), Some(&switch));
        let path = board.dir.path().join("interfaces");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        board.rewrite().expect("rewritten");
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o7777, 0o600);
    }

    /// A file that is not certainly this daemon's, or that does not agree with
    /// the saved switch document, stays byte for byte.
    #[test]
    fn anything_doubtful_leaves_the_file_as_it_is() {
        let switch = Preset::Split.expand();
        let other = trunk(SecondUplink::Off);
        let old = post_up(&AddressDocument::Dhcp, &switch);
        let hand = old.replacen(MARKER, "# mine", 1);
        let stock = "auto br0\niface br0 inet dhcp\n  bridge-ports node1 ge0\n";
        let no_header: String = old
            .lines()
            .filter(|l| !l.starts_with(SWITCH_HEADER_PREFIX))
            .map(|l| format!("{l}\n"))
            .collect();
        let no_address = old.replace("iface br0 inet dhcp", "iface br0 inet manual");
        for (case, interfaces, saved) in [
            ("hand-written", hand.as_str(), Some(&switch)),
            ("stock", stock, Some(&switch)),
            ("no header", no_header.as_str(), Some(&switch)),
            ("address unreadable", no_address.as_str(), Some(&switch)),
            ("switch.json differs", old.as_str(), Some(&other)),
            ("switch.json missing", old.as_str(), None),
        ] {
            let board = Board::new(interfaces, saved);
            let said = board.rewrite();
            assert_eq!(board.interfaces(), interfaces, "{case}: {said:?}");
            assert!(
                !said.is_some_and(|s| s.contains("rewritten")),
                "{case}: said it wrote"
            );
        }
    }

    /// A hand edit inside a file with the marker stays for this boot when there
    /// is no line to move, whether the file is current or flat.
    #[test]
    fn a_hand_edit_with_no_post_up_vlan_line_is_left_alone() {
        let flat = Preset::flat().expand();
        for switch in [Preset::Split.expand(), flat] {
            let text = render_with(&AddressDocument::Dhcp, &switch, true).replace(
                "  wait-delay 15\n",
                "  wait-delay 15\n  hwaddress 02:00:00:00:00:01\n  \
                 post-up ip route add 10.9.0.0/16 dev br0\n",
            );
            let board = Board::new(&text, Some(&switch));
            assert_eq!(board.rewrite(), None);
            assert_eq!(board.interfaces(), text);
        }
    }

    /// Only the br0 stanza is what runs late.
    #[test]
    fn a_vlan_line_in_another_stanza_is_not_one_to_move() {
        assert!(!has_late_vlan_lines(
            "iface br0 inet dhcp\n  wait-delay 15\niface x inet manual\n  \
             post-up bridge vlan add dev x vid 5\n"
        ));
        assert!(has_late_vlan_lines(
            "iface br0 inet dhcp\n  post-up ip link set dev br0 type bridge vlan_filtering 1\n"
        ));
    }

    #[test]
    fn a_corrupt_switch_json_leaves_the_file_and_says_why() {
        let switch = Preset::Split.expand();
        let old = post_up(&AddressDocument::Dhcp, &switch);
        let board = Board::new(&old, None);
        std::fs::write(board.dir.path().join("switch.json"), "{\"vlan_").unwrap();
        let said = board.rewrite().expect("says so");
        assert!(said.contains("left as it is"), "{said}");
        assert_eq!(board.interfaces(), old);
    }

    #[test]
    fn a_failed_write_leaves_the_old_file() {
        let switch = Preset::Split.expand();
        let old = post_up(&AddressDocument::Dhcp, &switch);
        let board = Board::new(&old, Some(&switch));
        // A directory where the temp file goes stops the write, for root too.
        std::fs::create_dir(board.dir.path().join("interfaces.tmp")).unwrap();
        let said = board.rewrite().expect("says so");
        assert!(said.contains("cannot write it"), "{said}");
        assert_eq!(board.interfaces(), old);
    }

    #[test]
    fn a_missing_file_is_not_created() {
        let board = Board::new("", None);
        std::fs::remove_file(board.dir.path().join("interfaces")).unwrap();
        let said = board.rewrite().expect("says so");
        assert!(said.contains("cannot read it"), "{said}");
        assert!(board.names().is_empty());
    }

    #[test]
    fn hand_written_static_is_not_silently_rewritten_as_dhcp() {
        let hand = "auto br0\niface br0 inet static\n  address 10.1.2.3\n  netmask 255.255.0.0\n";
        assert_eq!(address_for_rewrite(hand), Err(HandWrittenInterfaces));
    }

    #[test]
    fn image_default_and_empty_rewrite_as_dhcp() {
        let current = "# interface file auto-generated by buildroot\n\nauto lo\niface lo inet loopback\n\nauto br0\niface br0 inet dhcp\n  bridge-ports node1 node2 node3 node4 ge0 ge1\n  wait-delay 15\n  hostname $(hostname)\n";
        let previous = "# interface file auto-generated by buildroot\n\nauto lo\niface lo inet loopback\n\nauto br0\niface br0 inet dhcp\n  bridge-ports node1 node2 node3 node4 ge0 ge1\n  pre-up /etc/network/nfs_check\n  wait-delay 15\n  hostname $(hostname)\n";
        assert_eq!(address_for_rewrite(current), Ok(AddressDocument::Dhcp));
        assert_eq!(address_for_rewrite(previous), Ok(AddressDocument::Dhcp));
        assert_eq!(address_for_rewrite(""), Ok(AddressDocument::Dhcp));
    }
}
