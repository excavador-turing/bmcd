//! What a real Turing Pi 2 supplies besides its GPIO: where its files are and
//! how it says which board it is.
//!
//! A `stubbed` build does not compile this file. `hal/stub/` has the same
//! functions for the simulated board, so the rest of the daemon asks
//! `crate::hal` and does not know which of the two answers.
use board_info::{BoardInfo, BoardInfoAttribute};
use std::io;
use std::path::PathBuf;

/// Called once at start, before anything reads the board.
pub fn start(_arguments: &clap::ArgMatches) -> anyhow::Result<()> {
    Ok(())
}

/// The command line of a board binary has no options of its own.
pub fn add_arguments(command: clap::Command) -> clap::Command {
    command
}

/// Where a file of the board is: where its name says.
pub fn path(name: &str) -> PathBuf {
    name.into()
}

/// True on a Turing Pi 2 v2.4, by the model in its device tree.
pub fn is_legacy_board() -> bool {
    std::fs::read_to_string("/proc/device-tree/model").is_ok_and(|model| model.contains("v2.4"))
}

/// Model, hardware revision and factory serial as the EEPROM holds them,
/// padding included.
pub fn eeprom_fields() -> io::Result<[String; 3]> {
    let info = BoardInfo::load()?;
    Ok([
        BoardInfoAttribute::ProductName,
        BoardInfoAttribute::HwVersion,
        BoardInfoAttribute::FactorySerial,
    ]
    .map(|attribute| info.value_of(&attribute)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The flag exists only on a stubbed build. A board binary treats it as an
    /// unknown option, the same as any other flag it does not have.
    #[test]
    fn a_board_binary_does_not_know_board_revision() {
        assert!(add_arguments(clap::Command::new("bmcd"))
            .try_get_matches_from(["bmcd", "--board-revision", "v2.4"])
            .is_err());
    }
}
