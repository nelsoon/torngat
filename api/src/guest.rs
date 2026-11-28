//! What a guest is given at its first boot, through the metadata service (cloud-init): SSH public
//! keys and user data.

use base64::Engine;

/// SSH public keys an instance can have.
pub const MAX_SSH_KEYS: usize = 32;
/// Longest SSH public key line (a 16384-bit RSA key is under 3 KiB).
const MAX_SSH_KEY_LEN: usize = 8192;
/// Largest user data, in bytes.
pub const MAX_USER_DATA: usize = 64 * 1024;

/// Key types OpenSSH accepts in `authorized_keys` today (DSA is gone).
const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Whether `line` is one OpenSSH public key: `TYPE BASE64 [COMMENT]`, no `authorized_keys`
/// options, one line, no control or hidden characters, and a key blob of that type.
pub fn is_ssh_key(line: &str) -> bool {
    if line.len() > MAX_SSH_KEY_LEN || line.chars().any(crate::is_hidden) {
        return false;
    }
    let mut parts = line.splitn(3, ' ');
    let (Some(kind), Some(blob)) = (parts.next(), parts.next()) else {
        return false;
    };
    if !KEY_TYPES.contains(&kind) {
        return false;
    }
    let Ok(blob) = base64::engine::general_purpose::STANDARD.decode(blob) else {
        return false;
    };
    // The blob starts with its type, as an SSH string (a 32-bit big-endian length, then bytes).
    let Some((len, rest)) = blob.split_first_chunk::<4>() else {
        return false;
    };
    let len = u32::from_be_bytes(*len) as usize;
    rest.get(..len) == Some(kind.as_bytes()) && rest.len() > len
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str =
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAINQ9QFLifAUDeIhOKWd3Wirj6tesOrGlrJtQ4rm3nxA4";

    #[test]
    fn keys() {
        assert!(is_ssh_key(ED25519));
        assert!(is_ssh_key(&format!("{ED25519} alice@laptop")));
        assert!(is_ssh_key(&format!("{ED25519} a comment with spaces")));
        for bad in [
            "",
            "ssh-ed25519",
            "ssh-dss AAAAB3NzaC1kc3MAAAA=",
            // authorized_keys options.
            &format!("command=\"/bin/sh\" {ED25519}"),
            // Two lines.
            &format!("{ED25519}\n{ED25519}"),
            &format!("{ED25519} x\ry"),
            // Not base64, or a blob of another type.
            "ssh-ed25519 !!!!",
            "ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAINQ9QFLifAUDeIhOKWd3Wirj6tesOrGlrJtQ4rm3nxA4",
            // Only the type in the blob.
            "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5",
            &format!("{ED25519} {}", "x".repeat(MAX_SSH_KEY_LEN)),
        ] {
            assert!(!is_ssh_key(bad), "{bad:?}");
        }
    }
}
