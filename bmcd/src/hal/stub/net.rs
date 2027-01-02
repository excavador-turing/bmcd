//! The simulated switch and the BMC's own address on it.
//!
//! What a kernel would hold is kept here: link states and counters in sysfs
//! files under the simulation root, the rest in `net.json` beside them. Both
//! outlive the daemon and end with the simulated boot, as on a board.
//! [`simulated_command`] is every command the daemon may run on it; nothing
//! reaches the host's network.
use super::{path, sim_root, write_with_parents};
use crate::app::address_applier::ApplyError;
use crate::app::address_document::{parse, AddressDocument};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::Mutex;

const PORTS: [&str; 7] = ["br0", "node1", "node2", "node3", "node4", "ge0", "ge1"];
const COUNTERS: [&str; 10] = [
    "rx_bytes",
    "tx_bytes",
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "tx_errors",
    "rx_crc_errors",
    "rx_dropped",
    "tx_dropped",
    "collisions",
];
/// What ifupdown-ng installs on a board. The daemon bonds the uplinks only
/// where it finds this.
const BOND_EXECUTOR: &str = "/usr/libexec/ifupdown-ng/bond";
const INTERFACES: &str = "/etc/network/interfaces";
const RESOLV_CONF: &str = "/etc/resolv.conf";
const UDHCPC_PID: &str = "/var/run/udhcpc.br0.pid";

/// A VLAN's `pvid` and `untagged` flags on one port.
type Vlans = BTreeMap<u16, (bool, bool)>;

#[derive(Debug, Serialize, Deserialize)]
struct Net {
    address: Option<(Ipv4Addr, u8)>,
    gateway: Option<Ipv4Addr>,
    dhcp: bool,
    vlans: BTreeMap<String, Vlans>,
    /// Ports held at one speed; the others negotiate 1000.
    speeds: BTreeMap<String, u32>,
}

/// One change at a time: each reads the state, changes it and writes it back.
static LOCK: Mutex<()> = Mutex::new(());

fn state_file() -> PathBuf {
    sim_root().join("net.json")
}

fn with_net<T>(change: impl FnOnce(&mut Net) -> Result<T, String>) -> Result<T, String> {
    let _guard = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let text = fs::read(state_file()).map_err(|e| format!("the simulated network: {e}"))?;
    let mut net: Net = serde_json::from_slice(&text).map_err(|e| e.to_string())?;
    let answer = change(&mut net)?;
    save(&net).map_err(|e| e.to_string())?;
    Ok(answer)
}

fn save(net: &Net) -> io::Result<()> {
    fs::write(state_file(), serde_json::to_vec(net)?)
}

/// The switch as a boot leaves it: Flat, links where there is a cable or a
/// powered node, and the address `interfaces` asks for.
pub(super) fn boot() -> io::Result<()> {
    for name in PORTS {
        add_interface(name)?;
    }
    let bridge = interface("br0").join("bridge");
    fs::create_dir_all(&bridge)?;
    fs::write(bridge.join("vlan_filtering"), "0\n")?;
    fs::write(bridge.join("stp_state"), "0\n")?;

    let switch = path("/sys/bus/platform/devices/ethernet-switch");
    fs::create_dir_all(&switch)?;
    fs::write(switch.join("tp2_active_backup"), "1\n")?;
    fs::write(
        switch.join("tp2_octets"),
        "node1 0 0 0\nnode2 0 0 0\nnode3 0 0 0\nnode4 0 0 0\nge0 0 0 0\nge1 0 0 0\n",
    )?;

    write_with_parents(BOND_EXECUTOR, "")?;

    let untagged = Vlans::from([(1, (true, true))]);
    save(&Net {
        address: None,
        gateway: None,
        dhcp: false,
        vlans: PORTS
            .iter()
            .map(|name| (name.to_string(), untagged.clone()))
            .collect(),
        speeds: BTreeMap::new(),
    })?;
    ifup()
}

/// What `ifup br0` does: the address in `interfaces`, or a lease.
fn ifup() -> io::Result<()> {
    let interfaces = path(INTERFACES);
    if !interfaces.exists() {
        write_with_parents(INTERFACES, &AddressDocument::Dhcp.render())?;
    }
    // A file this daemon did not write may say what it cannot read. The board
    // would still have an address, so it gets one here.
    let document = parse(&fs::read_to_string(&interfaces)?).document;
    with_net(|net| {
        match document {
            Some(AddressDocument::Static(address)) => {
                net.address = Some((address.address, address.prefix));
                net.gateway = address.gateway;
                release(net);
            }
            _ => lease(net).map_err(|e| e.to_string())?,
        }
        Ok(())
    })
    .map_err(io::Error::other)
}

/// A daemon that starts again finds the DHCP client running. This process
/// stands in for it, so the pid file has to name this one.
pub(super) fn resume() -> io::Result<()> {
    with_net(|net| {
        if net.dhcp {
            write_pid().map_err(|e| e.to_string())?;
        }
        Ok(())
    })
    .map_err(io::Error::other)
}

fn write_pid() -> io::Result<()> {
    write_with_parents(UDHCPC_PID, &format!("{}\n", std::process::id()))
}

fn lease(net: &mut Net) -> io::Result<()> {
    net.dhcp = true;
    net.address = Some((Ipv4Addr::new(192, 168, 0, 2), 24));
    net.gateway = Some(Ipv4Addr::new(192, 168, 0, 1));
    fs::write(path(RESOLV_CONF), "nameserver 192.168.0.1\n")?;
    write_pid()
}

fn release(net: &mut Net) {
    net.dhcp = false;
    let _ = fs::remove_file(path(UDHCPC_PID));
}

/// `ifdown br0 && ifup br0`.
pub fn restart_br0() -> io::Result<()> {
    super::record("ifdown br0 && ifup br0");
    ifup()
}

/// The interfaces with an address, without their prefix length.
pub fn interface_addresses() -> Vec<(String, String)> {
    with_net(|net| Ok(net.address))
        .ok()
        .flatten()
        .map(|(address, _)| ("br0".to_string(), address.to_string()))
        .into_iter()
        .collect()
}

/// The learned addresses: none, because nothing talks on this switch.
pub fn simulated_mac_table() -> Option<Vec<u8>> {
    Some(b"[]".to_vec())
}

fn interface(name: &str) -> PathBuf {
    path("/sys/class/net").join(name)
}

fn add_interface(name: &str) -> io::Result<()> {
    let dir = interface(name);
    let statistics = dir.join("statistics");
    fs::create_dir_all(&statistics)?;
    for counter in COUNTERS {
        fs::write(statistics.join(counter), "0\n")?;
    }
    let number = PORTS.iter().position(|port| *port == name);
    let number = number.unwrap_or(PORTS.len()) + 1;
    fs::write(
        dir.join("address"),
        format!("02:00:00:00:00:{number:02x}\n"),
    )?;
    fs::write(dir.join("carrier_changes"), "0\n")?;
    set_link(name, has_cable(name), None)
}

/// Nothing is plugged into `ge1`, and a node is a cable while it has power.
fn has_cable(name: &str) -> bool {
    match name.strip_prefix("node").and_then(|n| n.parse::<u8>().ok()) {
        Some(node) => super::power_controller::rails() & (1 << (node - 1)) != 0,
        None => name != "ge1",
    }
}

fn set_link(name: &str, up: bool, speed: Option<u32>) -> io::Result<()> {
    let dir = interface(name);
    let carrier = if up { "1\n" } else { "0\n" };
    if fs::read_to_string(dir.join("carrier")).is_ok_and(|was| was != carrier) {
        let changes = fs::read_to_string(dir.join("carrier_changes"))?;
        let changes: u64 = changes.trim().parse().unwrap_or(0);
        fs::write(dir.join("carrier_changes"), format!("{}\n", changes + 1))?;
    }
    let speed = match (up, speed) {
        (true, speed) => i64::from(speed.unwrap_or(1000)),
        (false, _) => -1,
    };
    for (attribute, value) in [
        ("carrier", carrier),
        ("operstate", if up { "up\n" } else { "lowerlayerdown\n" }),
        ("duplex", if up { "full\n" } else { "unknown\n" }),
        ("speed", &format!("{speed}\n")),
    ] {
        fs::write(dir.join(attribute), value)?;
    }
    Ok(())
}

/// A node gained or lost power, and its link with it.
pub(super) fn nodes_changed() {
    let result = with_net(|net| {
        for name in ["node1", "node2", "node3", "node4"] {
            set_link(name, has_cable(name), net.speeds.get(name).copied())
                .map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    if let Err(e) = result {
        tracing::warn!("simulated links: {e}");
    }
}

/// Every command the daemon runs on a board's network or storage. One that is
/// not known fails, as it would on a board without that program.
pub fn simulated_command(program: &str, args: &[&str]) -> Option<Result<String, ApplyError>> {
    let command = format!("{program} {}", args.join(" "));
    super::record(&command);
    Some(run(program, args).map_err(|detail| ApplyError::Command { command, detail }))
}

fn run(program: &str, args: &[&str]) -> Result<String, String> {
    match (program, args) {
        ("ip", ["-j", "-4", "addr", "show"]) => with_net(|net| Ok(addresses(net))),
        ("ip", ["-j", "-4", "route", "show", "default"]) => with_net(|net| Ok(routes(net))),
        ("ip", ["-4", "addr", "flush", "dev", "br0"]) => change(|net| {
            net.address = None;
            Ok(())
        }),
        ("ip", ["-4", "addr", "add", cidr, "brd", "+", "dev", "br0"]) => change(|net| {
            net.address = Some(cidr_of(cidr).ok_or("any valid prefix is expected")?);
            Ok(())
        }),
        ("ip", ["-4", "route", "replace", "default", "via", gateway, "dev", "br0"]) => {
            change(|net| {
                net.gateway = Some(
                    gateway
                        .parse()
                        .map_err(|_| "any valid address is expected")?,
                );
                Ok(())
            })
        }
        ("ip", ["-4", "route", "del", "default", "dev", "br0"]) => change(|net| {
            net.gateway = None;
            Ok(())
        }),
        ("ip", ["link", rest @ ..]) => change(|net| link(net, rest)),
        ("bridge", ["-j", "vlan", "show"]) => with_net(|net| Ok(vlans(net))),
        ("bridge", ["vlan", "add", "dev", dev, "vid", vid, flags @ ..]) => {
            change(|net| vlan_add(net, dev, vid, flags))
        }
        ("bridge", ["vlan", "del", "dev", dev, "vid", vid, ..]) => change(|net| {
            let vid: u16 = vid.parse().map_err(|_| "Invalid VLAN ID")?;
            net.vlans
                .get_mut(*dev)
                .and_then(|port| port.remove(&vid))
                .map(drop)
                .ok_or_else(|| "RTNETLINK answers: No such process".to_string())
        }),
        ("switch-link-speed", [name, speed]) => change(|net| {
            match *speed {
                "auto" => net.speeds.remove(*name),
                speed => {
                    let speed = speed.parse().map_err(|_| "invalid speed")?;
                    net.speeds.insert(name.to_string(), speed)
                }
            };
            let up = fs::read_to_string(interface(name).join("carrier"));
            let up = up.map_err(|e| e.to_string())?.trim() == "1";
            set_link(name, up, net.speeds.get(*name).copied()).map_err(|e| e.to_string())
        }),
        ("/sbin/udhcpc", _) => change(|net| lease(net).map_err(|e| e.to_string())),
        // The client was started with `-R`: it gives the address back.
        ("kill", ["-TERM", _]) => change(|net| {
            release(net);
            net.address = None;
            net.gateway = None;
            Ok(())
        }),
        ("ubirmvol", ["/dev/ubi0", "-N", name]) => super::storage::remove_volume(name)
            .map(|()| String::new())
            .map_err(|e| e.to_string()),
        ("/etc/init.d/S50mdnsd", ["restart"]) => Ok(String::new()),
        _ => Err("the simulated board does not know this command".to_string()),
    }
}

fn change(change: impl FnOnce(&mut Net) -> Result<(), String>) -> Result<String, String> {
    with_net(change).map(|()| String::new())
}

fn cidr_of(text: &str) -> Option<(Ipv4Addr, u8)> {
    let (address, prefix) = text.split_once('/')?;
    Some((address.parse().ok()?, prefix.parse().ok()?))
}

fn vlan_add(net: &mut Net, dev: &str, vid: &str, flags: &[&str]) -> Result<(), String> {
    let vid: u16 = vid.parse().map_err(|_| "Invalid VLAN ID")?;
    let port = net
        .vlans
        .get_mut(dev)
        .ok_or_else(|| "RTNETLINK answers: Operation not supported".to_string())?;
    let pvid = flags.contains(&"pvid");
    if pvid {
        // A port has one.
        port.values_mut().for_each(|(was, _)| *was = false);
    }
    port.insert(vid, (pvid, flags.contains(&"untagged")));
    Ok(())
}

/// The `ip link` commands: the bond over the two uplinks, and the bridge's
/// switches.
fn link(net: &mut Net, args: &[&str]) -> Result<(), String> {
    let io = |e: io::Error| e.to_string();
    if let ["add", name, "type", "bond", "mode", mode, ..] = args {
        if interface(name).exists() {
            return Err("RTNETLINK answers: File exists".to_string());
        }
        add_interface(name).map_err(io)?;
        set_link(name, false, None).map_err(io)?;
        let bonding = interface(name).join("bonding");
        fs::create_dir_all(&bonding).map_err(io)?;
        // The kernel writes the name and its number.
        let number = if *mode == "802.3ad" { 4 } else { 1 };
        fs::write(bonding.join("mode"), format!("{mode} {number}\n")).map_err(io)?;
        fs::write(bonding.join("slaves"), "\n").map_err(io)?;
        return fs::write(bonding.join("active_slave"), "\n").map_err(io);
    }
    let (name, action) = match args {
        ["delete", name] => (*name, &["delete"][..]),
        ["set", "dev", name, action @ ..] => (*name, action),
        _ => return Err("the simulated board does not know this command".to_string()),
    };
    if !interface(name).exists() {
        return Err(format!("Cannot find device \"{name}\""));
    }
    match action {
        ["delete"] => {
            net.vlans.remove(name);
            fs::remove_dir_all(interface(name)).map_err(io)
        }
        ["up"] => set_link(name, has_cable(name), net.speeds.get(name).copied()).map_err(io),
        ["down"] => set_link(name, false, None).map_err(io),
        ["nomaster"] => {
            net.vlans.remove(name);
            set_slaves(|slaves| slaves.retain(|slave| slave != name)).map_err(io)
        }
        // The kernel puts a port that joins the bridge into its VLAN 1.
        ["master", "br0"] => {
            net.vlans
                .insert(name.to_string(), Vlans::from([(1, (true, true))]));
            Ok(())
        }
        ["master", _] => set_slaves(|slaves| slaves.push(name.to_string())).map_err(io),
        ["type", "bridge", switch @ ("vlan_filtering" | "stp_state"), value] => fs::write(
            interface(name).join("bridge").join(switch),
            format!("{value}\n"),
        )
        .map_err(io),
        ["type", "bond", "primary", ..] => Ok(()),
        _ => Err("the simulated board does not know this command".to_string()),
    }
}

/// Changes the members of `bond0`, if there is one.
fn set_slaves(change: impl FnOnce(&mut Vec<String>)) -> io::Result<()> {
    let bonding = interface("bond0").join("bonding");
    let Ok(text) = fs::read_to_string(bonding.join("slaves")) else {
        return Ok(());
    };
    let mut slaves: Vec<String> = text.split_whitespace().map(str::to_string).collect();
    change(&mut slaves);
    fs::write(bonding.join("slaves"), slaves.join(" ") + "\n")?;
    let active = slaves.first().cloned().unwrap_or_default();
    fs::write(bonding.join("active_slave"), active + "\n")
}

fn addresses(net: &Net) -> String {
    let Some((address, prefix)) = net.address else {
        return "[]".to_string();
    };
    let mac = fs::read_to_string(interface("br0").join("address")).unwrap_or_default();
    serde_json::json!([{
        "ifname": "br0",
        "flags": ["BROADCAST", "MULTICAST", "UP", "LOWER_UP"],
        "address": mac.trim(),
        "addr_info": [{
            "family": "inet",
            "local": address,
            "prefixlen": prefix,
            "scope": "global"
        }]
    }])
    .to_string()
}

fn routes(net: &Net) -> String {
    match net.gateway {
        Some(gateway) => {
            serde_json::json!([{"dst": "default", "gateway": gateway, "dev": "br0"}]).to_string()
        }
        None => "[]".to_string(),
    }
}

fn vlans(net: &Net) -> String {
    let port = |(name, vlans): (&String, &Vlans)| {
        let vlans: Vec<_> = vlans
            .iter()
            .map(|(vid, (pvid, untagged))| {
                let flags: Vec<_> = [(pvid, "PVID"), (untagged, "Egress Untagged")]
                    .into_iter()
                    .filter_map(|(set, name)| set.then_some(name))
                    .collect();
                serde_json::json!({"vlan": vid, "flags": flags})
            })
            .collect();
        serde_json::json!({"ifname": name, "vlans": vlans})
    };
    serde_json::Value::from_iter(net.vlans.iter().map(port)).to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::switch_applier::parse_bridge_vlans;
    use crate::hal::{simulated_board, PowerController};

    fn ok(command: &str) -> String {
        let words: Vec<&str> = command.split(' ').collect();
        run(words[0], &words[1..]).unwrap_or_else(|e| panic!("{command}: {e}"))
    }

    fn refused(command: &str) {
        let words: Vec<&str> = command.split(' ').collect();
        assert!(run(words[0], &words[1..]).is_err(), "{command}");
    }

    fn attribute(name: &str) -> String {
        let text = fs::read_to_string(path("/sys/class/net").join(name)).unwrap();
        text.trim_end().to_string()
    }

    /// The VLANs of a port; the one it puts untagged frames in comes as `*vid`.
    fn held(port: &str) -> Vec<String> {
        let vlans = parse_bridge_vlans(&ok("bridge -j vlan show")).unwrap();
        let star = |pvid| if pvid { "*" } else { "" };
        vlans.get(port).map_or(Vec::new(), |vlans| {
            let text = vlans
                .iter()
                .map(|(vid, v)| format!("{}{vid}", star(v.pvid)));
            text.collect()
        })
    }

    #[test]
    fn what_the_board_does_not_know_fails() {
        let _dir = simulated_board();
        refused("ip link set dev node9 up");
        refused("ip link set dev node1 promisc on");
        refused("bridge vlan del dev node1 vid 7");
        refused("reboot now");
    }

    #[test]
    fn a_port_has_one_pvid() {
        let _dir = simulated_board();
        assert_eq!(held("node1"), ["*1"]);
        ok("bridge vlan add dev node1 vid 10 pvid untagged");
        ok("bridge vlan add dev node1 vid 20");
        assert_eq!(held("node1"), ["1", "*10", "20"]);
        ok("bridge vlan del dev node1 vid 1");
        assert_eq!(held("node1"), ["*10", "20"]);
    }

    #[test]
    fn a_bond_takes_the_uplinks_off_the_bridge_and_gives_them_back() {
        let _dir = simulated_board();
        ok("ip link add bond0 type bond mode active-backup miimon 100");
        refused("ip link add bond0 type bond mode active-backup miimon 100");
        for port in ["ge0", "ge1"] {
            ok(&format!("ip link set dev {port} nomaster"));
            ok(&format!("ip link set dev {port} master bond0"));
            ok(&format!("ip link set dev {port} up"));
        }
        ok("ip link set dev bond0 up");
        ok("ip link set dev bond0 master br0");
        assert_eq!(attribute("bond0/bonding/mode"), "active-backup 1");
        assert_eq!(attribute("bond0/bonding/slaves"), "ge0 ge1");
        assert_eq!(attribute("bond0/bonding/active_slave"), "ge0");
        assert_eq!(attribute("bond0/carrier"), "1");
        assert_eq!(held("bond0"), ["*1"]);
        assert!(held("ge0").is_empty());

        ok("ip link set dev ge0 nomaster");
        assert_eq!(attribute("bond0/bonding/active_slave"), "ge1");
        ok("ip link delete bond0");
        assert!(!path("/sys/class/net/bond0").exists());
        ok("ip link set dev ge0 master br0");
        assert_eq!(held("ge0"), ["*1"]);
    }

    #[tokio::test]
    async fn a_link_is_up_while_the_node_has_power() {
        let _dir = simulated_board();
        let link = || ["node2/carrier", "node2/speed", "node2/carrier_changes"].map(attribute);
        assert_eq!(link(), ["0", "-1", "0"]);
        let power = PowerController::new(false).unwrap();
        power.set_power_node(0b0010, 0b0010).await.unwrap();
        assert_eq!(link(), ["1", "1000", "1"]);
        ok("switch-link-speed node2 100");
        assert_eq!(link(), ["1", "100", "1"]);
        power.set_power_node(0, 0b0010).await.unwrap();
        assert_eq!(link(), ["0", "-1", "2"]);
        assert_eq!(
            [attribute("ge0/carrier"), attribute("ge1/carrier")],
            ["1", "0"]
        );
    }

    #[test]
    fn the_address_outlives_the_daemon_and_a_boot_reads_the_file() {
        let _dir = simulated_board();
        let addresses = interface_addresses;
        let br0 = |address: &str| vec![("br0".to_string(), address.to_string())];
        assert_eq!(addresses(), br0("192.168.0.2"));
        let pid = path(UDHCPC_PID);
        assert!(pid.exists());

        fs::write(&pid, "1\n").unwrap();
        resume().unwrap();
        let ours = format!("{}\n", std::process::id());
        assert_eq!(fs::read_to_string(&pid).unwrap(), ours);

        ok("kill -TERM 1");
        assert!(addresses().is_empty());
        ok("ip -4 addr add 10.0.0.5/24 brd + dev br0");
        resume().unwrap();
        assert_eq!(addresses(), br0("10.0.0.5"));
        assert!(!pid.exists());

        restart_br0().unwrap();
        assert_eq!(addresses(), br0("192.168.0.2"), "the file says DHCP");
    }
}
