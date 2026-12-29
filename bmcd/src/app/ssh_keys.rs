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

//! Root's SSH public keys: `/root/.ssh/authorized_keys`, which is the file
//! `sshd` reads (`AuthorizedKeysFile .ssh/authorized_keys` in the firmware).
//!
//! The file is the operator's as much as the daemon's: it may have been edited
//! by hand. So nothing here rewrites it from a parsed form. Adding appends one
//! line, removing drops whole lines, and every other byte stays as it was:
//! comments, options, blank lines, lines nobody can read, and their order.
//!
//! A key is checked by parsing its blob, not by trusting the word in front of
//! it, and is identified by the SHA-256 of that blob, which is what
//! `ssh-keygen -lf` prints.

use crate::utils::replace_durably;
use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD};
use base64::Engine;
use openssl::bn::BigNumContext;
use openssl::ec::{EcGroup, EcPoint};
use openssl::nid::Nid;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{DirBuilder, OpenOptions, Permissions};
use std::io::{self, Read};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// Where `sshd` looks for root's keys on a board.
pub const AUTHORIZED_KEYS: &str = "/root/.ssh/authorized_keys";

/// No more keys than this can be added. A file that already holds more is
/// still listed and can still be pruned.
pub const MAX_KEYS: usize = 64;
/// Longest comment an added key may carry, in bytes.
pub const MAX_COMMENT_BYTES: usize = 256;
/// Longest line an added key may be. An RSA key of 16384 bits is under 3 KiB.
const MAX_LINE_BYTES: usize = 8 * 1024;
/// A file larger than this is not read into memory, and is not grown past it.
const MAX_FILE_BYTES: u64 = 1024 * 1024;
const MIN_RSA_BITS: u32 = 2048;
const MAX_RSA_BITS: u32 = 16384;

const ED25519: &str = "ssh-ed25519";
const RSA: &str = "ssh-rsa";
const DSA: &str = "ssh-dss";
const ECDSA_256: &str = "ecdsa-sha2-nistp256";
const ECDSA_384: &str = "ecdsa-sha2-nistp384";
const ECDSA_521: &str = "ecdsa-sha2-nistp521";
const SK_ED25519: &str = "sk-ssh-ed25519@openssh.com";
const SK_ECDSA: &str = "sk-ecdsa-sha2-nistp256@openssh.com";

/// The types that can be added. They follow `PubkeyAcceptedAlgorithms` in the
/// firmware's `sshd_config`, so that no key is taken that cannot log in; change
/// the two together.
const ACCEPTED: [&str; 6] = [ED25519, RSA, ECDSA_256, ECDSA_384, SK_ED25519, SK_ECDSA];

/// One key, as the list shows it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Key {
    /// `SHA256:` and unpadded base64, as `ssh-keygen -lf` prints it.
    pub fingerprint: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub comment: String,
    /// Key size, where the type has one that can be read.
    pub bits: Option<u32>,
    /// The line starts with options (`from=`, `command=`, ...).
    pub options: bool,
    /// One of them is `cert-authority`: the key itself does not log in, and
    /// whatever it has signed does.
    pub cert_authority: bool,
}

#[derive(Debug, Serialize)]
pub struct Listing {
    pub keys: Vec<Key>,
    /// Numbers (the first line is 1) of the lines that are neither blank, nor
    /// a comment, nor a key the daemon can read. They are kept as they are.
    pub unreadable_lines: Vec<usize>,
}

#[derive(Debug, Serialize)]
pub struct Added {
    /// False when the key was in the file already and nothing changed.
    pub added: bool,
    pub key: Key,
    /// Key lines in the file afterwards.
    pub keys: usize,
}

#[derive(Debug, Serialize)]
pub struct Removed {
    /// Lines taken away.
    pub removed: usize,
    /// Key lines left in the file.
    pub keys: usize,
}

/// Why a text is not a key that can be added. No variant carries any of the
/// input: what was pasted may be a private key, and none of it is echoed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeyError {
    #[error(
        "this is a private key. Send the public key (the .pub file). The private \
         key was not stored; treat it as exposed if it travelled over a network \
         you do not trust"
    )]
    PrivateKey,
    #[error("one key per request: line breaks and control characters are not accepted")]
    ControlCharacter,
    #[error("the request holds no key")]
    Empty,
    #[error("the key line is too long")]
    TooLong,
    #[error("options in front of a key (command=, from=, ...) are not accepted here")]
    Options,
    #[error(
        "rsa-sha2-256 and rsa-sha2-512 are signature names, not key types: an RSA key \
         line starts with ssh-rsa"
    )]
    SignatureName,
    #[error("certificates are not accepted: the board trusts no certificate authority")]
    Certificate,
    #[error("DSA (ssh-dss) keys are not accepted")]
    Dsa,
    #[error(
        "the board's SSH server does not accept ECDSA keys of 521 bits. Use \
         ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256, ecdsa-sha2-nistp384, \
         sk-ssh-ed25519@openssh.com or sk-ecdsa-sha2-nistp256@openssh.com"
    )]
    EcdsaCurve,
    #[error(
        "not an accepted public key. Accepted: ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256, \
         ecdsa-sha2-nistp384, sk-ssh-ed25519@openssh.com, \
         sk-ecdsa-sha2-nistp256@openssh.com"
    )]
    NotAKey,
    #[error("the key data is damaged or incomplete")]
    Malformed,
    #[error("the key data is of another type than the word in front of it says")]
    TypeMismatch,
    #[error("the RSA key is shorter than 2048 bits")]
    RsaTooShort,
    #[error("the RSA key is longer than 16384 bits")]
    RsaTooLong,
    #[error("the comment is longer than 256 bytes")]
    CommentTooLong,
    #[error(
        "the comment holds characters that change how text is shown (direction marks, \
         line or paragraph separators)"
    )]
    HiddenCharacters,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{0} is a symbolic link; the daemon does not follow it. Replace it by hand")]
    Symlink(PathBuf),
    #[error("{0} is not what it should be (a plain file in a directory)")]
    WrongKind(PathBuf),
    #[error("{0} is too large for the daemon to handle. Edit it by hand")]
    TooLarge(PathBuf),
    #[error("there are {MAX_KEYS} keys or more already. Remove one first")]
    TooMany,
    #[error("no key with that fingerprint")]
    NotFound,
    #[error(
        "this key is in the file already, but only in a line with options (from=, command=, \
         cert-authority, ...) that limits what it can do. Nothing was changed: remove it \
         first, or edit the file by hand"
    )]
    Restricted,
    #[error("the storage is full: nothing was changed")]
    Full,
    #[error(
        "{path} was changed, but it could not be made sure that the change survives a \
         power cut: {source}. Look at the list again after a restart"
    )]
    NotDurable { path: PathBuf, source: io::Error },
    #[error("could not {what} {path}: {source}")]
    Io {
        what: &'static str,
        path: PathBuf,
        source: io::Error,
    },
}

/// A public key that passed every check, ready to be written.
#[derive(Debug)]
pub struct NewKey {
    key: Key,
    line: String,
}

impl NewKey {
    pub fn parse(input: &str) -> Result<Self, KeyError> {
        // First, so that a pasted private key gets its own answer rather than
        // one about line breaks.
        if looks_private(input) {
            return Err(KeyError::PrivateKey);
        }
        // A trailing newline is how a .pub file ends.
        let line = input.trim();
        if line.is_empty() {
            return Err(KeyError::Empty);
        }
        if line.len() > MAX_LINE_BYTES {
            return Err(KeyError::TooLong);
        }
        if line.chars().any(char::is_control) {
            return Err(KeyError::ControlCharacter);
        }

        let (kind, rest) = split_token(line);
        if !ACCEPTED.contains(&kind) {
            return Err(refuse_kind(kind, rest));
        }
        let (encoded, comment) = split_token(rest);
        let blob = STANDARD.decode(encoded).map_err(|_| KeyError::Malformed)?;
        // The plain form only: the name inside is the word in front, though
        // `sshd` would take an alias of it too.
        if Wire(&blob).string()? != kind.as_bytes() {
            return Err(KeyError::TypeMismatch);
        }
        let parsed = inspect(kind, &blob)?;
        if kind == RSA {
            match parsed.bits {
                Some(bits) if bits < MIN_RSA_BITS => return Err(KeyError::RsaTooShort),
                Some(bits) if bits > MAX_RSA_BITS => return Err(KeyError::RsaTooLong),
                _ => {}
            }
        }
        if comment.len() > MAX_COMMENT_BYTES {
            return Err(KeyError::CommentTooLong);
        }
        if comment.chars().any(is_hidden) {
            return Err(KeyError::HiddenCharacters);
        }

        let mut written = format!("{kind} {}", STANDARD.encode(&parsed.blob));
        if !comment.is_empty() {
            written.push(' ');
            written.push_str(comment);
        }
        Ok(NewKey {
            key: Key {
                fingerprint: fingerprint(&parsed.blob),
                kind: kind.to_string(),
                comment: comment.to_string(),
                bits: parsed.bits,
                options: false,
                cert_authority: false,
            },
            line: written,
        })
    }

    pub fn fingerprint(&self) -> &str {
        &self.key.fingerprint
    }
}

/// PEM and OpenSSH private keys, PuTTY's format, and the body of an OpenSSH
/// private key pasted without its first line (`openssh-key-v1` in base64).
fn looks_private(input: &str) -> bool {
    (input.contains("BEGIN") && input.contains("PRIVATE KEY"))
        || input.contains("PuTTY-User-Key-File")
        || input.contains("b3BlbnNzaC1rZXktdjE")
}

/// Characters that reorder or break shown text without being control
/// characters: they can make one key look like another.
fn is_hidden(c: char) -> bool {
    matches!(
        c,
        '\u{061c}'
            | '\u{200e}'
            | '\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2066}'..='\u{2069}'
    )
}

/// A comment from the file, safe to show: what cannot be seen is written out.
fn shown(comment: &str) -> String {
    let mut out = String::with_capacity(comment.len());
    for c in comment.chars() {
        if c != '\t' && (c.is_control() || is_hidden(c)) {
            out.push_str(&format!("\\u{:04x}", u32::from(c)));
        } else {
            out.push(c);
        }
    }
    out
}

/// Say what is wrong with a line whose first word is not an accepted type.
fn refuse_kind(kind: &str, rest: &str) -> KeyError {
    if kind == DSA {
        KeyError::Dsa
    } else if kind == ECDSA_521 {
        KeyError::EcdsaCurve
    } else if kind.ends_with("-cert-v01@openssh.com") {
        KeyError::Certificate
    } else if kind.starts_with("rsa-sha2-") {
        KeyError::SignatureName
    } else if rest.split([' ', '\t']).any(|word| ACCEPTED.contains(&word)) {
        KeyError::Options
    } else {
        KeyError::NotAKey
    }
}

/// Whether `text` has the form of a fingerprint. Checked before it is looked
/// up or written to the log.
pub fn is_fingerprint(text: &str) -> bool {
    text.strip_prefix("SHA256:").is_some_and(|digest| {
        digest.len() == 43
            && digest
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
    })
}

fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}

fn split_token(text: &str) -> (&str, &str) {
    match text.split_once([' ', '\t']) {
        Some((token, rest)) => (token, rest.trim_start_matches([' ', '\t'])),
        None => (text, ""),
    }
}

/// The SSH wire format (RFC 4251): a length in four bytes, then that many.
struct Wire<'a>(&'a [u8]);

impl<'a> Wire<'a> {
    fn string(&mut self) -> Result<&'a [u8], KeyError> {
        let (length, rest) = self.0.split_first_chunk::<4>().ok_or(KeyError::Malformed)?;
        let length = u32::from_be_bytes(*length) as usize;
        let (value, rest) = rest.split_at_checked(length).ok_or(KeyError::Malformed)?;
        self.0 = rest;
        Ok(value)
    }

    /// A positive integer, without its leading zero bytes.
    fn positive(&mut self) -> Result<&'a [u8], KeyError> {
        let value = self.string()?;
        if value.first().is_some_and(|first| first & 0x80 != 0) {
            return Err(KeyError::Malformed);
        }
        let start = value
            .iter()
            .position(|&byte| byte != 0)
            .ok_or(KeyError::Malformed)?;
        Ok(&value[start..])
    }

    fn end(&self) -> Result<(), KeyError> {
        if self.0.is_empty() {
            Ok(())
        } else {
            Err(KeyError::Malformed)
        }
    }
}

fn put_string(out: &mut Vec<u8>, value: &[u8]) {
    // Every value here came out of a blob whose length fits.
    out.extend_from_slice(&(value.len() as u32).to_be_bytes());
    out.extend_from_slice(value);
}

fn put_positive(out: &mut Vec<u8>, value: &[u8]) {
    if value.first().is_some_and(|first| first & 0x80 != 0) {
        let mut padded = vec![0];
        padded.extend_from_slice(value);
        put_string(out, &padded);
    } else {
        put_string(out, value);
    }
}

fn bit_length(value: &[u8]) -> u32 {
    value
        .first()
        .map_or(0, |first| (value.len() as u32) * 8 - first.leading_zeros())
}

struct Blob {
    bits: Option<u32>,
    /// The blob as OpenSSH writes it: the form the fingerprint is taken over.
    blob: Vec<u8>,
}

/// The type a name stands for. OpenSSH knows some keys under more than one
/// name, both in front of a line and inside the blob, and writes them back
/// under the first.
fn canonical_kind(name: &str) -> Option<&'static str> {
    Some(match name {
        "ssh-ed25519" => ED25519,
        "ssh-rsa" | "rsa-sha2-256" | "rsa-sha2-512" => RSA,
        "ssh-dss" => DSA,
        "ecdsa-sha2-nistp256" => ECDSA_256,
        "ecdsa-sha2-nistp384" => ECDSA_384,
        "ecdsa-sha2-nistp521" => ECDSA_521,
        "sk-ssh-ed25519@openssh.com" => SK_ED25519,
        "sk-ecdsa-sha2-nistp256@openssh.com" | "webauthn-sk-ecdsa-sha2-nistp256@openssh.com" => {
            SK_ECDSA
        }
        _ => return None,
    })
}

/// A name inside a blob. OpenSSH reads it as a C string that may end in a NUL.
fn c_string(value: &[u8]) -> &[u8] {
    value.strip_suffix(&[0]).unwrap_or(value)
}

/// Read a key blob to its end, check that it is a `kind` key, and write it
/// again the way OpenSSH does.
fn inspect(kind: &str, blob: &[u8]) -> Result<Blob, KeyError> {
    let mut wire = Wire(blob);
    let inner = std::str::from_utf8(c_string(wire.string()?))
        .ok()
        .and_then(canonical_kind);
    if inner != Some(kind) {
        return Err(KeyError::TypeMismatch);
    }
    let mut canonical = Vec::with_capacity(blob.len());
    put_string(&mut canonical, kind.as_bytes());
    let bits = match kind {
        ED25519 | SK_ED25519 => {
            let public = wire.string()?;
            if public.len() != 32 {
                return Err(KeyError::Malformed);
            }
            put_string(&mut canonical, public);
            if kind == SK_ED25519 {
                // The FIDO application.
                put_string(&mut canonical, c_string(wire.string()?));
            }
            256
        }
        RSA | DSA => {
            let count = if kind == RSA { 2 } else { 4 };
            let mut numbers = Vec::with_capacity(count);
            for _ in 0..count {
                let number = wire.positive()?;
                put_positive(&mut canonical, number);
                numbers.push(number);
            }
            // RSA is `e, n`: the modulus is second. DSA is `p, q, g, y`.
            bit_length(numbers[if kind == RSA { 1 } else { 0 }])
        }
        ECDSA_256 => ecdsa(
            &mut wire,
            &mut canonical,
            b"nistp256",
            Nid::X9_62_PRIME256V1,
            256,
        )?,
        ECDSA_384 => ecdsa(&mut wire, &mut canonical, b"nistp384", Nid::SECP384R1, 384)?,
        ECDSA_521 => ecdsa(&mut wire, &mut canonical, b"nistp521", Nid::SECP521R1, 521)?,
        SK_ECDSA => {
            let bits = ecdsa(
                &mut wire,
                &mut canonical,
                b"nistp256",
                Nid::X9_62_PRIME256V1,
                256,
            )?;
            // The FIDO application.
            put_string(&mut canonical, c_string(wire.string()?));
            bits
        }
        _ => return Err(KeyError::NotAKey),
    };
    wire.end()?;
    Ok(Blob {
        bits: Some(bits),
        blob: canonical,
    })
}

/// The curve name and an uncompressed point that lies on that curve.
fn ecdsa(
    wire: &mut Wire,
    canonical: &mut Vec<u8>,
    curve: &[u8],
    nid: Nid,
    bits: u32,
) -> Result<u32, KeyError> {
    if c_string(wire.string()?) != curve {
        return Err(KeyError::Malformed);
    }
    let point = wire.string()?;
    if point.len() != 1 + 2 * bits.div_ceil(8) as usize || point[0] != 4 {
        return Err(KeyError::Malformed);
    }
    let on_curve = || -> Result<(), openssl::error::ErrorStack> {
        let group = EcGroup::from_curve_name(nid)?;
        let mut context = BigNumContext::new()?;
        EcPoint::from_bytes(&group, point, &mut context)?;
        Ok(())
    };
    on_curve().map_err(|_| KeyError::Malformed)?;
    put_string(canonical, curve);
    put_string(canonical, point);
    Ok(bits)
}

enum Line {
    /// Blank or a comment.
    Nothing,
    Key(Key),
    Unreadable,
}

/// Read one line of the file the way `sshd` does (`auth_check_authkeys_file`
/// and `auth_check_authkey_line`, OpenSSH 9.9p2): a key, or options and then a
/// key.
fn read_line(line: &[u8]) -> Line {
    // `sshd` holds the line as a C string: a NUL ends it.
    let seen = line.split(|&byte| byte == 0).next().unwrap_or_default();
    let cut = seen.len() < line.len();
    let text = String::from_utf8_lossy(seen);
    let text = text.trim_start_matches([' ', '\t']);
    if text.starts_with('#') || (!cut && text.chars().all(is_c_space)) {
        return Line::Nothing;
    }
    if let Some(key) = read_key(text) {
        return Line::Key(key);
    }
    let Some(rest) = skip_options(text) else {
        return Line::Unreadable;
    };
    match read_key(rest) {
        Some(key) => Line::Key(Key {
            options: true,
            cert_authority: has_cert_authority(text[..text.len() - rest.len()].trim_end()),
            ..key
        }),
        None => Line::Unreadable,
    }
}

/// The white space of C's `isspace`, which OpenSSH's base64 decoder skips.
fn is_c_space(c: char) -> bool {
    matches!(c, ' ' | '\t' | '\n' | '\u{b}' | '\u{c}' | '\r')
}

/// `type base64 [comment]`, split the way OpenSSH's `sshkey_read` splits it:
/// a space or a tab ends the type and the base64, and other white space inside
/// the base64 is skipped. Looser than what can be added, because a key that
/// `sshd` honours must be listed and removable.
fn read_key(text: &str) -> Option<Key> {
    let (token, rest) = text.split_at(text.find([' ', '\t'])?);
    let kind = canonical_kind(token)?;
    let rest = rest.trim_start_matches([' ', '\t']);
    let (encoded, comment) = rest.split_at(rest.find([' ', '\t']).unwrap_or(rest.len()));
    let encoded: String = encoded.chars().filter(|&c| !is_c_space(c)).collect();
    let blob = STANDARD.decode(encoded).ok()?;
    let parsed = inspect(kind, &blob).ok()?;
    Some(Key {
        fingerprint: fingerprint(&parsed.blob),
        kind: kind.to_string(),
        comment: shown(comment.trim_matches(is_c_space)),
        bits: parsed.bits,
        options: false,
        cert_authority: false,
    })
}

/// Whether `cert-authority` is one of the comma-separated options. `sshd`
/// compares option names without regard to case.
fn has_cert_authority(options: &str) -> bool {
    let mut quoted = false;
    let mut escaped = false;
    options
        .split(|c| {
            let separator = c == ',' && !quoted;
            if c == '"' && !escaped {
                quoted = !quoted;
            }
            escaped = c == '\\';
            separator
        })
        .any(|option| option.trim().eq_ignore_ascii_case("cert-authority"))
}

/// What follows the options: they end at the first space outside quotes.
fn skip_options(text: &str) -> Option<&str> {
    let mut quoted = false;
    let mut chars = text.char_indices().peekable();
    while let Some((at, c)) = chars.next() {
        match c {
            '\\' if chars.peek().is_some_and(|&(_, next)| next == '"') => {
                chars.next();
            }
            '"' => quoted = !quoted,
            ' ' | '\t' if !quoted => return Some(text[at..].trim_start_matches([' ', '\t'])),
            _ => {}
        }
    }
    None
}

/// The lines of a file, each with its newline, so that joining them again
/// gives the same bytes.
fn lines(content: &[u8]) -> impl Iterator<Item = &[u8]> {
    content.split_inclusive(|&byte| byte == b'\n')
}

fn parse(content: &[u8]) -> Listing {
    let mut listing = Listing {
        keys: Vec::new(),
        unreadable_lines: Vec::new(),
    };
    for (number, line) in (1..).zip(lines(content)) {
        match read_line(line) {
            Line::Key(key) => listing.keys.push(key),
            Line::Unreadable => listing.unreadable_lines.push(number),
            Line::Nothing => {}
        }
    }
    listing
}

/// Held from reading the file to replacing it, so two requests cannot both
/// start from the same content and lose one of the changes. It is static
/// because each server worker builds its own [`AuthorizedKeys`].
fn changing() -> MutexGuard<'static, ()> {
    static CHANGING: Mutex<()> = Mutex::new(());
    // The guard protects no data, so a poisoned lock is as good as a free one.
    CHANGING.lock().unwrap_or_else(|e| e.into_inner())
}

/// Replaces a file: see [`replace_durably`] for the two errors.
type Replace = fn(&Path, &[u8]) -> io::Result<io::Result<()>>;

fn replace_private(path: &Path, content: &[u8]) -> io::Result<io::Result<()>> {
    replace_durably(path, content, Some(0o600))
}

/// One `authorized_keys` file. Every method blocks.
#[derive(Clone, Debug)]
pub struct AuthorizedKeys {
    path: PathBuf,
    /// [`replace_private`]; a test puts a full or failing disk here.
    replace: Replace,
}

impl AuthorizedKeys {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        AuthorizedKeys {
            path: path.into(),
            replace: replace_private,
        }
    }

    pub fn list(&self) -> Result<Listing, StoreError> {
        Ok(parse(&self.read()?))
    }

    pub fn add(&self, new: NewKey) -> Result<Added, StoreError> {
        let _guard = changing();
        let mut content = self.read()?;
        let present = parse(&content).keys;
        let same = || {
            present
                .iter()
                .filter(|key| key.fingerprint == new.key.fingerprint)
        };
        // A line without options is the key as it was asked for. With only
        // restricted lines, "already there" would promise a login that may
        // not work.
        if let Some(there) = same().find(|key| !key.options) {
            return Ok(Added {
                added: false,
                key: there.clone(),
                keys: present.len(),
            });
        }
        if same().next().is_some() {
            return Err(StoreError::Restricted);
        }
        if present.len() >= MAX_KEYS {
            return Err(StoreError::TooMany);
        }
        if content.last().is_some_and(|&last| last != b'\n') {
            content.push(b'\n');
        }
        content.extend_from_slice(new.line.as_bytes());
        content.push(b'\n');
        if content.len() as u64 > MAX_FILE_BYTES {
            return Err(StoreError::TooLarge(self.path.clone()));
        }
        self.write(&content)?;
        Ok(Added {
            added: true,
            key: new.key,
            keys: present.len() + 1,
        })
    }

    /// Take away every line holding the key with this fingerprint.
    pub fn remove(&self, fingerprint: &str) -> Result<Removed, StoreError> {
        let _guard = changing();
        let content = self.read()?;
        let mut kept = Vec::with_capacity(content.len());
        let mut removed = 0;
        let mut keys = 0;
        for line in lines(&content) {
            match read_line(line) {
                Line::Key(key) if key.fingerprint == fingerprint => {
                    removed += 1;
                    continue;
                }
                Line::Key(_) => keys += 1,
                Line::Nothing | Line::Unreadable => {}
            }
            kept.extend_from_slice(line);
        }
        if removed == 0 {
            return Err(StoreError::NotFound);
        }
        self.write(&kept)?;
        Ok(Removed { removed, keys })
    }

    fn directory(&self) -> &Path {
        self.path.parent().unwrap_or_else(|| Path::new("."))
    }

    fn io(&self, what: &'static str, path: &Path) -> impl FnOnce(io::Error) -> StoreError {
        let path = path.to_path_buf();
        move |source| match source.kind() {
            io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => StoreError::Full,
            _ => StoreError::Io { what, path, source },
        }
    }

    /// Whether the directory is there. A link in its place is refused: a
    /// change of mode or owner would land on whatever it points at.
    fn directory_exists(&self) -> Result<bool, StoreError> {
        let dir = self.directory();
        match std::fs::symlink_metadata(dir) {
            Ok(meta) if meta.is_symlink() => Err(StoreError::Symlink(dir.into())),
            Ok(meta) if !meta.is_dir() => Err(StoreError::WrongKind(dir.into())),
            Ok(_) => Ok(true),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
            Err(e) => Err(self.io("look at", dir)(e)),
        }
    }

    /// The content of the file; empty when there is none.
    fn read(&self) -> Result<Vec<u8>, StoreError> {
        if !self.directory_exists()? {
            return Ok(Vec::new());
        }
        // O_NOFOLLOW: a link is an error here, not a file to read and then
        // copy. O_NONBLOCK: a FIFO in this place must not hang the request.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK)
            .open(&self.path);
        let file = match file {
            Ok(file) => file,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) if e.raw_os_error() == Some(nix::libc::ELOOP) => {
                return Err(StoreError::Symlink(self.path.clone()))
            }
            Err(e) => return Err(self.io("open", &self.path)(e)),
        };
        let meta = file.metadata().map_err(self.io("look at", &self.path))?;
        if !meta.is_file() {
            return Err(StoreError::WrongKind(self.path.clone()));
        }
        let mut content = Vec::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_end(&mut content)
            .map_err(self.io("read", &self.path))?;
        if content.len() as u64 > MAX_FILE_BYTES {
            return Err(StoreError::TooLarge(self.path.clone()));
        }
        Ok(content)
    }

    /// Make the directory what `sshd` accepts (`StrictModes`): ours, 0700.
    fn prepare_directory(&self) -> Result<(), StoreError> {
        let dir = self.directory();
        if !self.directory_exists()? {
            DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(self.io("create", dir))?;
            // The new name must reach the media too, or a power cut takes the
            // directory and the file in it.
            if let Some(parent) = dir.parent() {
                std::fs::File::open(parent)
                    .and_then(|parent| parent.sync_all())
                    .map_err(self.io("sync", parent))?;
            }
        }
        let meta = std::fs::symlink_metadata(dir).map_err(self.io("look at", dir))?;
        if meta.mode() & 0o7777 != 0o700 {
            std::fs::set_permissions(dir, Permissions::from_mode(0o700))
                .map_err(self.io("set the mode of", dir))?;
        }
        // SAFETY: geteuid takes nothing, touches no memory and cannot fail.
        let me = unsafe { nix::libc::geteuid() };
        if meta.uid() != me {
            std::os::unix::fs::chown(dir, Some(me), None)
                .map_err(self.io("set the owner of", dir))?;
        }
        Ok(())
    }

    /// Replace the file. The new one belongs to the daemon's user, root.
    fn write(&self, content: &[u8]) -> Result<(), StoreError> {
        self.prepare_directory()?;
        (self.replace)(&self.path, content)
            .map_err(self.io("write", &self.path))?
            .map_err(|source| StoreError::NotDurable {
                path: self.path.clone(),
                source,
            })
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    // Public keys made for these tests; their private halves were never kept.
    // The fingerprints and sizes are what `ssh-keygen -lf` printed for them.
    pub const ED25519_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8g ed25519@test";
    pub const ED25519_FP: &str = "SHA256:mKqU+0K8OhKmA8bBQi9Rz0Q5l7/g160hIP+rJYSTNj4";
    pub const OTHER_KEY: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1+f4CBgoOE other@test";
    pub const OTHER_FP: &str = "SHA256:1W2ewS2tqP5kZ7+6mzLn3s+beB4JAo9hmPJAzbJwIZ8";
    const RSA2048_KEY: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCo9wqnsM+A2l3R80Gl2lMPq9W8jjeRekErTssmMHkx8pwjuE8qnuePRNNUhMLYEkQJAGQ1wn8dqKEhNxnUYqkLZCiAF/BxrCmwBfdz8Bc0imBc19i4Ln6XtRTuzJZQZwwy3nRuL+Dewuu98DsYIbamS9LR1cBNAKyG7nNLrdVcQbCtwVg0+MneEriZU2sTfNMMysGwuKzr7BVqBBm2vBpKmNVWqXVKmhaPkQem1TYN51gTlghWpgO0Dtyrbb/kuOxFNAt12SFH6L+QAW8fQjWWRzJzRNBWUFfUg4sY++6rD3yo3EuX5op4XvzhZDrMlovw9mU1cE5pc2vuzJ8/LGMf rsa2048@test";
    const RSA2048_FP: &str = "SHA256:wJ4CHdXymBpNupRPni1H6Ci1eQMYMH5LmTnVINtynXE";
    const RSA1024_KEY: &str = "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQDoXvqc87hnsVbL8joQipPFTftFPfYmoJpl4V4oe0atMCNPU+UhDHYutEmIHdD6Y7+fC8onjWD24K69gfqrTVN8feBtaloZD7+g5yLvqmJHDig/gWTEf80hpPU/1dBVH1u8rDgzOgEP9CvN31k6Fq/xA5nWx3Fu5mxSTIhQQ80L/Q== rsa1024@test";
    const RSA1024_FP: &str = "SHA256:m2nTLxa0u2ThI9h/F6JyMPVooR6xwRzG35j37YPMQms";
    const ECDSA256_KEY: &str = "ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPWCYP7KdPwbZliCl7ucyKzAMNsQUTMy271Ym/6VVI32NKAgye+7qwd5Ofq+O4/0vKs7TwYfTvRpRt3brXLa5cE= ecdsa256@test";
    const ECDSA384_KEY: &str = "ecdsa-sha2-nistp384 AAAAE2VjZHNhLXNoYTItbmlzdHAzODQAAAAIbmlzdHAzODQAAABhBAbHBX3geqA1sRu1jH+FdGPHc4Wb2PG3zrh4F81IxVOtpbAGI1SlN0SBNf7sAOidaKPfzd9CJgogAVVQLCxTnC+j2jtm4AsYj4e7laXqgTrF4LKEJVPKSgfArKvg1GCmww== ecdsa384@test";
    const ECDSA384_FP: &str = "SHA256:d8HmcWyFWcAo4xazFPCKOU0r+pAR46g4a+9OLTXCbYQ";
    const ECDSA521_KEY: &str = "ecdsa-sha2-nistp521 AAAAE2VjZHNhLXNoYTItbmlzdHA1MjEAAAAIbmlzdHA1MjEAAACFBAEjL1LQ9SlrwUN2TxLgj9w9fimib3d7armqruO5qx8CFTMBoGs8Aboqlex4D/cFyiyZuUbLegSRHLeEa7BwPsBCpAF8O680HPS8qMleOK7m02xB6MAj0rD3vl2GB87visR1eiMjQBXXd4qFzpTLPC2dQy5x5z7zavyNiIV5deH59Dsr6w== ecdsa521@test";
    const SK_ED25519_KEY: &str = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj9AAAAABHNzaDo= sk_ed25519@test";
    const SK_ECDSA_KEY: &str = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBPwWRvuMPQm5UjEOkhbAtTBWCzobfqi12vioOGLsJmMm2uOMnhiM/C+WuqzDheY6SixjCffJaougYQECLnuMWYcAAAAEc3NoOg== sk_ecdsa@test";

    fn blob_of(line: &str) -> Vec<u8> {
        STANDARD
            .decode(line.split(' ').nth(1).expect("a blob"))
            .expect("base64")
    }

    /// An `authorized_keys` in a directory of its own, `.ssh` not yet there.
    fn store() -> (tempfile::TempDir, AuthorizedKeys) {
        let dir = tempfile::TempDir::with_prefix("ssh-keys").expect("temp dir");
        let store = AuthorizedKeys::new(dir.path().join(".ssh/authorized_keys"));
        (dir, store)
    }

    fn put(store: &AuthorizedKeys, content: &[u8]) {
        std::fs::create_dir_all(store.directory()).unwrap();
        std::fs::write(&store.path, content).unwrap();
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().mode() & 0o7777
    }

    fn new(line: &str) -> NewKey {
        NewKey::parse(line).expect("a good key")
    }

    #[test]
    fn every_accepted_type_reads_as_ssh_keygen_reads_it() {
        for (line, fingerprint, bits) in [
            (ED25519_KEY, ED25519_FP, 256),
            (RSA2048_KEY, RSA2048_FP, 2048),
            (
                ECDSA256_KEY,
                "SHA256:y2shK0bj2JRoanMXESjovZkWap+OgzuzwB/K03dk5cA",
                256,
            ),
            (ECDSA384_KEY, ECDSA384_FP, 384),
            (
                SK_ED25519_KEY,
                "SHA256:c/3vAQK71VH3tiPw+eWPowglqzC45ljISgdYDmpjCGE",
                256,
            ),
            (
                SK_ECDSA_KEY,
                "SHA256:bre1hO5Z6N1y3XS9eFd5mqzBmO0OGIJa2o9UoBx8tUk",
                256,
            ),
        ] {
            let parsed = new(line);
            assert_eq!(parsed.key.fingerprint, fingerprint, "{line}");
            assert_eq!(parsed.key.bits, Some(bits), "{line}");
            assert!(is_fingerprint(&parsed.key.fingerprint));
            assert_eq!(parsed.line, line, "written as it was sent");
        }
    }

    /// The list follows `PubkeyAcceptedAlgorithms` in the firmware's
    /// `sshd_config`: ssh-ed25519, rsa-sha2-256/512 (the key type `ssh-rsa`),
    /// ecdsa-sha2-nistp256, ecdsa-sha2-nistp384 and the two `sk-` types. A key
    /// of any other type could be added and would never log in.
    #[test]
    fn the_accepted_types_are_those_sshd_on_the_board_accepts() {
        assert_eq!(
            ACCEPTED,
            [
                "ssh-ed25519",
                "ssh-rsa",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "sk-ssh-ed25519@openssh.com",
                "sk-ecdsa-sha2-nistp256@openssh.com",
            ]
        );
        let error = NewKey::parse(ECDSA521_KEY).unwrap_err();
        assert_eq!(error, KeyError::EcdsaCurve);
        for kind in ACCEPTED {
            assert!(error.to_string().contains(kind), "{kind}");
            assert!(KeyError::NotAKey.to_string().contains(kind), "{kind}");
        }
    }

    #[test]
    fn a_damaged_or_mislabelled_p384_key_is_refused() {
        let blob = blob_of(ECDSA384_KEY);
        let point = &blob[blob.len() - 97..];
        // The same point under another curve name inside the blob.
        let with_curve = |curve: &[u8], point: &[u8]| {
            let mut blob = Vec::new();
            put_string(&mut blob, ECDSA_384.as_bytes());
            put_string(&mut blob, curve);
            put_string(&mut blob, point);
            blob
        };
        assert_eq!(with_curve(b"nistp384", point), blob);
        let mut off_curve = blob.clone();
        *off_curve.last_mut().unwrap() ^= 1;
        let mut compressed = vec![2 | (point[96] & 1)];
        compressed.extend_from_slice(&point[1..49]);
        let p256 = blob_of(ECDSA256_KEY);
        for (what, damaged) in [
            ("nistp256 as curve", with_curve(b"nistp256", point)),
            ("nistp521 as curve", with_curve(b"nistp521", point)),
            (
                "a P-256 point",
                with_curve(b"nistp384", &p256[p256.len() - 65..]),
            ),
            ("compressed", with_curve(b"nistp384", &compressed)),
            ("truncated", blob[..blob.len() - 1].to_vec()),
            ("no point", blob[..blob.len() - 101].to_vec()),
            ("off the curve", off_curve),
            ("trailing byte", [&blob[..], &[0]].concat()),
        ] {
            let line = format!("{ECDSA_384} {}", STANDARD.encode(damaged));
            assert_eq!(
                NewKey::parse(&line).unwrap_err(),
                KeyError::Malformed,
                "{what}"
            );
        }
        // A P-521 key does not get in under the P-384 name.
        let p521 = ECDSA521_KEY.split(' ').nth(1).unwrap();
        assert_eq!(
            NewKey::parse(&format!("{ECDSA_384} {p521}")).unwrap_err(),
            KeyError::TypeMismatch
        );
    }

    #[test]
    fn a_larger_ecdsa_key_added_by_hand_is_listed_and_removable() {
        let (_dir, store) = store();
        put(
            &store,
            format!("{ECDSA384_KEY}\n{ECDSA521_KEY}\n").as_bytes(),
        );
        let listing = store.list().unwrap();
        assert!(listing.unreadable_lines.is_empty());
        let shown: Vec<_> = listing
            .keys
            .iter()
            .map(|k| (k.fingerprint.as_str(), k.bits))
            .collect();
        let p521 = "SHA256:cLOAPwO5oGkSyDdPzEz3U+DrLRdaslW6doXg2me/ajQ";
        assert_eq!(shown, [(ECDSA384_FP, Some(384)), (p521, Some(521))]);
        assert_eq!(store.remove(ECDSA384_FP).unwrap().keys, 1);
        assert_eq!(store.remove(p521).unwrap().keys, 0);
    }

    #[test]
    fn a_trailing_newline_is_not_part_of_the_key() {
        let parsed = new(&format!("{ED25519_KEY}\r\n"));
        assert_eq!(parsed.line, ED25519_KEY);
        assert_eq!(parsed.key.comment, "ed25519@test");
    }

    #[test]
    fn what_is_not_one_acceptable_public_key_is_refused() {
        let ed = ED25519_KEY.split(' ').nth(1).unwrap();
        let rsa = RSA2048_KEY.split(' ').nth(1).unwrap();
        let mut trailing = blob_of(ED25519_KEY);
        trailing.push(0);
        let mut off_curve = blob_of(ECDSA256_KEY);
        *off_curve.last_mut().unwrap() ^= 1;
        let cases = [
            (String::new(), KeyError::Empty),
            ("  \n".into(), KeyError::Empty),
            ("hello".into(), KeyError::NotAKey),
            ("ssh-ed25519".into(), KeyError::Malformed),
            ("ssh-ed25519 not*base64".into(), KeyError::Malformed),
            (
                format!("ssh-ed25519 {}", &ed[..ed.len() - 4]),
                KeyError::Malformed,
            ),
            (
                format!("ssh-ed25519 {}", STANDARD.encode(trailing)),
                KeyError::Malformed,
            ),
            (
                format!("ecdsa-sha2-nistp256 {}", STANDARD.encode(off_curve)),
                KeyError::Malformed,
            ),
            (format!("ssh-ed25519 {rsa}"), KeyError::TypeMismatch),
            (format!("ssh-rsa {ed}"), KeyError::TypeMismatch),
            (RSA1024_KEY.into(), KeyError::RsaTooShort),
            (format!("rsa-sha2-256 {rsa}"), KeyError::SignatureName),
            (format!("rsa-sha2-512 {rsa}"), KeyError::SignatureName),
            (format!("ssh-dss {ed}"), KeyError::Dsa),
            (
                format!("ssh-ed25519-cert-v01@openssh.com {ed}"),
                KeyError::Certificate,
            ),
            (
                format!("command=\"/bin/sh\" {ED25519_KEY}"),
                KeyError::Options,
            ),
            (
                format!("from=\"10.0.0.1\" {ED25519_KEY}"),
                KeyError::Options,
            ),
            (format!("no-pty {ED25519_KEY}"), KeyError::Options),
            (
                format!("{ED25519_KEY}\n{OTHER_KEY}"),
                KeyError::ControlCharacter,
            ),
            (format!("{ED25519_KEY}\rx"), KeyError::ControlCharacter),
            (
                format!("{ED25519_KEY}\u{1b}[2J"),
                KeyError::ControlCharacter,
            ),
            (format!("{ED25519_KEY}\0x"), KeyError::ControlCharacter),
            (
                format!("ssh-ed25519 {ed} {}", "c".repeat(MAX_COMMENT_BYTES + 1)),
                KeyError::CommentTooLong,
            ),
            (
                format!("ssh-ed25519 {ed} {}", "c".repeat(MAX_LINE_BYTES)),
                KeyError::TooLong,
            ),
        ];
        for (input, expected) in cases {
            assert_eq!(NewKey::parse(&input).unwrap_err(), expected, "{input:?}");
        }
    }

    #[test]
    fn a_private_key_has_its_own_refusal_that_repeats_none_of_it() {
        let secret = "c2VjcmV0c2VjcmV0";
        for input in [
            format!("-----BEGIN OPENSSH PRIVATE KEY-----\n{secret}\n-----END OPENSSH PRIVATE KEY-----\n"),
            format!("-----BEGIN RSA PRIVATE KEY-----\n{secret}"),
            format!("-----BEGIN ENCRYPTED PRIVATE KEY----- {secret}"),
            format!("---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\n{secret}"),
            format!("PuTTY-User-Key-File-3: ssh-ed25519\n{secret}"),
            format!("b3BlbnNzaC1rZXktdjEAAAAA{secret}"),
        ] {
            let error = NewKey::parse(&input).unwrap_err();
            assert_eq!(error, KeyError::PrivateKey, "{input}");
            assert!(!error.to_string().contains(secret));
        }
    }

    #[test]
    fn a_missing_directory_is_an_empty_list_and_is_created_by_the_first_key() {
        let (_dir, store) = store();
        let listing = store.list().unwrap();
        assert!(listing.keys.is_empty());
        assert!(!store.directory().exists(), "a read creates nothing");

        let added = store.add(new(ED25519_KEY)).unwrap();
        assert!(added.added);
        assert_eq!(added.keys, 1);
        assert_eq!(
            std::fs::read_to_string(&store.path).unwrap(),
            format!("{ED25519_KEY}\n")
        );
        assert_eq!(mode_of(store.directory()), 0o700);
        assert_eq!(mode_of(&store.path), 0o600);
    }

    #[test]
    fn open_modes_are_closed_when_the_file_is_changed() {
        let (_dir, store) = store();
        put(&store, b"");
        std::fs::set_permissions(store.directory(), Permissions::from_mode(0o775)).unwrap();
        std::fs::set_permissions(&store.path, Permissions::from_mode(0o664)).unwrap();
        store.add(new(ED25519_KEY)).unwrap();
        assert_eq!(mode_of(store.directory()), 0o700);
        assert_eq!(mode_of(&store.path), 0o600);
    }

    /// What a person wrote by hand: comments, options, a line nobody can
    /// read, odd spacing, CRLF, a byte that is not UTF-8, no final newline.
    fn by_hand() -> Vec<u8> {
        let mut content = Vec::new();
        content.extend_from_slice(b"# the laptops\r\n\r\n");
        content.extend_from_slice(
            format!("from=\"10.0.0.0/8\",command=\"echo \\\"a b\\\"\"  {OTHER_KEY}  \r\n")
                .as_bytes(),
        );
        content.extend_from_slice(b"this is not a key\n");
        content.extend_from_slice(b"# caf\xe9 \xff\n");
        content.extend_from_slice(b"ssh-ed25519 truncated\n");
        content.extend_from_slice(RSA1024_KEY.as_bytes());
        content
    }

    /// Every line of the file is a key in the list, a numbered unreadable
    /// line, blank, or a comment.
    #[test]
    fn a_hand_edited_file_is_listed_with_nothing_hidden() {
        let (_dir, store) = store();
        put(&store, &by_hand());
        let listing = store.list().unwrap();
        // Lines 1 and 5 are comments, 2 is blank, 3 and 7 are keys.
        assert_eq!(listing.unreadable_lines, [4, 6]);
        assert_eq!(lines(&by_hand()).count(), 7);
        let shown: Vec<_> = listing
            .keys
            .iter()
            .map(|k| {
                (
                    k.fingerprint.as_str(),
                    k.comment.as_str(),
                    k.bits,
                    k.options,
                )
            })
            .collect();
        assert_eq!(
            shown,
            [
                (OTHER_FP, "other@test", Some(256), true),
                (RSA1024_FP, "rsa1024@test", Some(1024), false),
            ]
        );
    }

    #[test]
    fn adding_and_removing_leaves_every_other_byte_alone() {
        let (_dir, store) = store();
        let original = by_hand();
        put(&store, &original);

        store.add(new(ED25519_KEY)).unwrap();
        let mut expected = original.clone();
        expected.push(b'\n');
        expected.extend_from_slice(format!("{ED25519_KEY}\n").as_bytes());
        assert_eq!(std::fs::read(&store.path).unwrap(), expected);

        let removed = store.remove(ED25519_FP).unwrap();
        assert_eq!((removed.removed, removed.keys), (1, 2));
        let mut expected = original.clone();
        expected.push(b'\n');
        assert_eq!(std::fs::read(&store.path).unwrap(), expected);

        // A line in the middle, with its options.
        store.remove(OTHER_FP).unwrap();
        let start = b"# the laptops\r\n\r\n".len();
        let end = start + expected[start..].iter().position(|&b| b == b'\n').unwrap() + 1;
        expected.drain(start..end);
        assert_eq!(std::fs::read(&store.path).unwrap(), expected);
    }

    #[test]
    fn a_key_that_is_there_is_not_added_again() {
        let (_dir, store) = store();
        let content = format!("no-pty {OTHER_KEY}\n{ED25519_KEY}\n");
        put(&store, content.as_bytes());
        std::fs::set_permissions(&store.path, Permissions::from_mode(0o644)).unwrap();

        // The same key under another comment is the same key.
        let same = ED25519_KEY.replace("ed25519@test", "another name");
        let added = store.add(new(&same)).unwrap();
        assert!(!added.added);
        assert_eq!(added.keys, 2);
        assert_eq!(added.key.comment, "ed25519@test", "the line that is there");
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), content);
        assert_eq!(mode_of(&store.path), 0o644, "nothing changed");
    }

    #[test]
    fn a_key_that_is_there_only_with_options_is_refused_and_flagged() {
        let (_dir, store) = store();
        for (options, is_ca) in [
            ("no-pty", false),
            ("from=\"10.0.0.1,cert-authority\"", false),
            ("command=\"a \\\",cert-authority,\"", false),
            ("cert-authority", true),
            ("no-pty,CERT-AUTHORITY,principals=\"a,b\"", true),
        ] {
            let content = format!("{options} {ED25519_KEY}\n");
            put(&store, content.as_bytes());
            let listed = &store.list().unwrap().keys[0];
            assert!(listed.options, "{options}");
            assert_eq!(listed.cert_authority, is_ca, "{options}");
            assert!(
                matches!(store.add(new(ED25519_KEY)), Err(StoreError::Restricted)),
                "{options}"
            );
            assert_eq!(std::fs::read_to_string(&store.path).unwrap(), content);
        }
    }

    /// The lines that OpenSSH reads although they are not the plain form.
    /// Each must be listed under the key's one fingerprint, so that removing
    /// it leaves no line that lets the key in.
    #[test]
    fn every_spelling_sshd_honours_is_listed_and_removed() {
        let (_dir, store) = store();
        let rsa = RSA2048_KEY.split(' ').nth(1).unwrap();
        let ed = ED25519_KEY.split(' ').nth(1).unwrap();
        let sk = SK_ECDSA_KEY.split(' ').nth(1).unwrap();
        // The same RSA key with an alias as the name inside.
        let renamed = |line: &str, from: &str, to: &[u8]| {
            let mut blob = Vec::new();
            put_string(&mut blob, to);
            blob.extend_from_slice(&blob_of(line)[4 + from.len()..]);
            STANDARD.encode(blob)
        };
        let inner_alias = renamed(RSA2048_KEY, RSA, b"rsa-sha2-256");
        let inner_nul = renamed(ED25519_KEY, ED25519, b"ssh-ed25519\0");
        let webauthn = "webauthn-sk-ecdsa-sha2-nistp256@openssh.com";
        let split = |b64: &str, with: &str| format!("{}{with}{}", &b64[..10], &b64[10..]);
        let sk_fp = new(SK_ECDSA_KEY).key.fingerprint;
        for (fingerprint, spellings) in [
            (
                RSA2048_FP,
                vec![
                    format!("rsa-sha2-256 {rsa} c"),
                    format!("no-pty rsa-sha2-512 {rsa} c"),
                    format!("ssh-rsa {inner_alias} c"),
                    format!("rsa-sha2-512 {inner_alias}"),
                ],
            ),
            (
                ED25519_FP,
                vec![
                    format!("ssh-ed25519 {} c", split(ed, "\u{c}")),
                    format!("ssh-ed25519 {}\r\u{b} c", split(ed, "\r")),
                    format!("ssh-ed25519 {ed}\u{b} c"),
                    format!("ssh-ed25519\t{ed}\0junk"),
                    format!("ssh-ed25519 {ed} c\0 more"),
                    format!("ssh-ed25519 {inner_nul} c"),
                    format!("  from=\"a b\"\t ssh-ed25519 {ed}\u{c}"),
                ],
            ),
            (
                sk_fp.as_str(),
                vec![
                    format!("{webauthn} {sk} c"),
                    format!("sk-ecdsa-sha2-nistp256@openssh.com {sk}"),
                ],
            ),
        ] {
            let mut content = b"# keep\n".to_vec();
            for line in &spellings {
                content.extend_from_slice(line.as_bytes());
                content.push(b'\n');
            }
            put(&store, &content);
            let listing = store.list().unwrap();
            assert!(listing.unreadable_lines.is_empty(), "{spellings:?}");
            assert_eq!(listing.keys.len(), spellings.len());
            for (key, line) in listing.keys.iter().zip(&spellings) {
                assert_eq!(key.fingerprint, fingerprint, "{line:?}");
            }
            assert_eq!(store.remove(fingerprint).unwrap().keys, 0);
            assert_eq!(std::fs::read(&store.path).unwrap(), b"# keep\n");
        }
    }

    #[test]
    fn what_sshd_would_not_read_is_reported_by_line_number() {
        let (_dir, store) = store();
        let ed = ED25519_KEY.split(' ').nth(1).unwrap();
        put(
            &store,
            format!(
                "ssh-ed25519\0 {ed}\n\0ssh-ed25519 {ed}\ncommand=\"open ssh-ed25519 {ed}\n\
                 SSH-ED25519 {ed}\nssh-ed25519\u{c}{ed} c\n\u{c}\n"
            )
            .as_bytes(),
        );
        let listing = store.list().unwrap();
        assert!(listing.keys.is_empty(), "{:?}", listing.keys);
        assert_eq!(listing.unreadable_lines, [1, 2, 3, 4, 5]);
    }

    #[test]
    fn hidden_characters_are_refused_when_new_and_written_out_when_listed() {
        for hidden in [
            '\u{61c}', '\u{200e}', '\u{200f}', '\u{2028}', '\u{2029}', '\u{202a}', '\u{202e}',
            '\u{2066}', '\u{2069}',
        ] {
            let line = format!("{ED25519_KEY}{hidden}x");
            assert_eq!(
                NewKey::parse(&line).unwrap_err(),
                KeyError::HiddenCharacters,
                "{hidden:?}"
            );
        }
        // Ordinary non-Latin text stays.
        new(&format!("{ED25519_KEY} \u{43c}\u{43e}\u{439} \u{5d0}"));

        let (_dir, store) = store();
        put(
            &store,
            format!("{ED25519_KEY} a\u{202e}b\u{2028}c\u{1b}d\n").as_bytes(),
        );
        assert_eq!(
            store.list().unwrap().keys[0].comment,
            "ed25519@test a\\u202eb\\u2028c\\u001bd"
        );
    }

    #[test]
    fn a_full_or_failing_disk_is_never_reported_as_done() {
        let (_dir, mut store) = store();
        let content = format!("{ED25519_KEY}\n{OTHER_KEY}\n");
        put(&store, content.as_bytes());

        store.replace = |_, _| Err(io::Error::from_raw_os_error(nix::libc::ENOSPC));
        assert!(matches!(store.remove(ED25519_FP), Err(StoreError::Full)));
        assert!(matches!(store.add(new(RSA2048_KEY)), Err(StoreError::Full)));

        store.replace = |_, _| Err(io::Error::from_raw_os_error(nix::libc::EIO));
        assert!(matches!(
            store.remove(ED25519_FP),
            Err(StoreError::Io { .. })
        ));

        // Replaced, but the directory did not reach the media.
        store.replace = |_, _| Ok(Err(io::Error::from_raw_os_error(nix::libc::EIO)));
        assert!(matches!(
            store.remove(ED25519_FP),
            Err(StoreError::NotDurable { .. })
        ));
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), content);
    }

    #[test]
    fn removing_takes_every_line_with_that_key_and_the_last_one_too() {
        let (_dir, store) = store();
        put(
            &store,
            format!("{ED25519_KEY}\n# keep\nno-pty {ED25519_KEY}\n").as_bytes(),
        );
        let removed = store.remove(ED25519_FP).unwrap();
        assert_eq!((removed.removed, removed.keys), (2, 0));
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), "# keep\n");
        assert!(matches!(
            store.remove(ED25519_FP),
            Err(StoreError::NotFound)
        ));
    }

    #[test]
    fn the_number_of_keys_is_limited() {
        let (_dir, store) = store();
        let content = format!("{OTHER_KEY}\n").repeat(MAX_KEYS);
        put(&store, content.as_bytes());
        assert!(matches!(
            store.add(new(ED25519_KEY)),
            Err(StoreError::TooMany)
        ));
        assert_eq!(std::fs::read_to_string(&store.path).unwrap(), content);
        // One that is there is still not an error.
        assert!(!store.add(new(OTHER_KEY)).unwrap().added);
    }

    #[test]
    fn a_huge_file_is_left_alone() {
        let (_dir, store) = store();
        put(&store, &vec![b'#'; MAX_FILE_BYTES as usize + 1]);
        assert!(matches!(store.list(), Err(StoreError::TooLarge(_))));
        assert!(matches!(
            store.add(new(ED25519_KEY)),
            Err(StoreError::TooLarge(_))
        ));
    }

    #[test]
    fn a_symlink_at_the_file_is_not_followed() {
        let (dir, store) = store();
        let target = dir.path().join("elsewhere");
        std::fs::write(&target, format!("{OTHER_KEY}\n")).unwrap();
        std::fs::create_dir_all(store.directory()).unwrap();
        std::os::unix::fs::symlink(&target, &store.path).unwrap();

        assert!(matches!(store.list(), Err(StoreError::Symlink(_))));
        assert!(matches!(
            store.add(new(ED25519_KEY)),
            Err(StoreError::Symlink(_))
        ));
        assert!(matches!(
            store.remove(OTHER_FP),
            Err(StoreError::Symlink(_))
        ));
        assert_eq!(
            std::fs::read_to_string(&target).unwrap(),
            format!("{OTHER_KEY}\n")
        );
        assert!(std::fs::symlink_metadata(&store.path).unwrap().is_symlink());
    }

    #[test]
    fn a_symlinked_directory_or_a_directory_as_the_file_is_refused() {
        let (dir, linked) = store();
        let elsewhere = dir.path().join("elsewhere");
        std::fs::create_dir(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, linked.directory()).unwrap();
        assert!(matches!(
            linked.add(new(ED25519_KEY)),
            Err(StoreError::Symlink(_))
        ));
        assert_eq!(std::fs::read_dir(&elsewhere).unwrap().count(), 0);

        let (_dir, store) = store();
        std::fs::create_dir_all(&store.path).unwrap();
        assert!(matches!(store.list(), Err(StoreError::WrongKind(_))));
    }

    #[test]
    fn keys_added_at_the_same_time_are_all_there() {
        let (_dir, store) = store();
        let keys: Vec<String> = (0..16u8)
            .map(|n| {
                let mut blob = Vec::new();
                put_string(&mut blob, ED25519.as_bytes());
                put_string(&mut blob, &[n; 32]);
                format!("ssh-ed25519 {} key{n}", STANDARD.encode(blob))
            })
            .collect();
        std::thread::scope(|scope| {
            for key in &keys {
                // Each thread has its own value, as each server worker does.
                let store = store.clone();
                scope.spawn(move || store.add(new(key)).unwrap());
            }
        });
        assert_eq!(store.list().unwrap().keys.len(), keys.len());
    }
}
