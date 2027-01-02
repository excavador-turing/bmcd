//! The four nodes' consoles: PTY pairs in place of `/dev/ttyS1` to
//! `/dev/ttyS4`, under the simulation root.
//!
//! The daemon opens the slave as it opens a UART. The master is the node. It
//! says it is ready when it gets power, and while it has power it sends back
//! what it receives.
use super::path;
use super::power_controller::{rails_file, read_rails};
use nix::fcntl::OFlag;
use nix::pty::{grantpt, posix_openpt, ptsname_r, unlockpt};
use nix::sys::termios::{cfmakeraw, tcgetattr, tcsetattr, SetArg};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::{FromRawFd, IntoRawFd};
use std::os::unix::fs::{symlink, OpenOptionsExt};
use std::path::Path;
use std::sync::Mutex;

/// A node's end of its console.
struct Node {
    link: String,
    master: File,
    /// The master reads an error when no slave is open, so one always is.
    _slave: File,
}

static NODES: Mutex<Vec<Node>> = Mutex::new(Vec::new());

/// The consoles of node 1 to 4.
pub fn serial_devices() -> [String; 4] {
    [1, 2, 3, 4].map(|node| path(&format!("/dev/ttyS{node}")).display().to_string())
}

pub(super) fn boot() -> io::Result<()> {
    fs::create_dir_all(path("/dev"))?;
    let mut nodes = NODES.lock().unwrap_or_else(|e| e.into_inner());
    nodes.clear();
    for (node, link) in serial_devices().iter().enumerate() {
        nodes.push(connect(node, link)?);
    }
    Ok(())
}

fn connect(node: usize, link: &str) -> io::Result<Node> {
    let master = posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC)?;
    grantpt(&master)?;
    unlockpt(&master)?;
    let device = ptsname_r(&master)?;
    let slave = OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(nix::libc::O_NOCTTY)
        .open(&device)?;
    // A wire, not a terminal: nothing is echoed or translated on the way.
    let mut termios = tcgetattr(&slave)?;
    cfmakeraw(&mut termios);
    tcsetattr(&slave, SetArg::TCSANOW, &termios)?;

    if fs::symlink_metadata(link).is_ok() {
        fs::remove_file(link)?;
    }
    symlink(&device, link)?;

    // SAFETY: `into_raw_fd` gives up the descriptor, so the file is its owner.
    let master = unsafe { File::from_raw_fd(master.into_raw_fd()) };
    let reader = master.try_clone()?;
    let rails = rails_file();
    std::thread::Builder::new()
        .name(format!("stub-uart-{}", node + 1))
        .spawn(move || answer(node, reader, &rails))?;
    Ok(Node {
        link: link.to_string(),
        master,
        _slave: slave,
    })
}

/// The node's side: what comes in goes back, as long as it has power.
fn answer(node: usize, mut console: File, rails: &Path) {
    let mut bytes = [0; 256];
    while let Ok(length @ 1..) = console.read(&mut bytes) {
        if read_rails(rails) & (1 << node) != 0 && console.write_all(&bytes[..length]).is_err() {
            return;
        }
    }
}

/// The nodes in `gained` have just got power.
pub(super) fn powered(gained: u8) {
    let mut nodes = NODES.lock().unwrap_or_else(|e| e.into_inner());
    for (node, (console, link)) in nodes.iter_mut().zip(serial_devices()).enumerate() {
        // Another board's: unit tests have several in one process.
        if console.link != link {
            continue;
        }
        if gained & (1 << node) != 0 {
            let _ = write!(console.master, "stub node {} ready\r\n", node + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hal::PowerController;
    use std::time::{Duration, Instant};

    /// What the console says within a second, or until it has said `wanted`.
    fn hear(console: &mut File, wanted: &str) -> String {
        let mut heard = String::new();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(1) && heard != wanted {
            let mut bytes = [0; 64];
            match console.read(&mut bytes) {
                Ok(length) => heard += &String::from_utf8_lossy(&bytes[..length]),
                Err(_) => std::thread::sleep(Duration::from_millis(10)),
            }
        }
        heard
    }

    #[tokio::test]
    async fn a_node_speaks_when_it_has_power() {
        let _dir = crate::hal::simulated_board();
        boot().unwrap();
        let power = PowerController::new(false).unwrap();
        for (node, device) in serial_devices().iter().enumerate() {
            let mut console = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(nix::libc::O_NONBLOCK | nix::libc::O_NOCTTY)
                .open(device)
                .unwrap();
            console.write_all(b"anyone?").unwrap();
            assert_eq!(hear(&mut console, "nothing"), "");

            power.set_power_node(0b1111, 1 << node).await.unwrap();
            let banner = format!("stub node {} ready\r\n", node + 1);
            assert_eq!(hear(&mut console, &banner), banner);
            console.write_all(b"hello\n").unwrap();
            assert_eq!(hear(&mut console, "hello\n"), "hello\n");
        }
    }
}
