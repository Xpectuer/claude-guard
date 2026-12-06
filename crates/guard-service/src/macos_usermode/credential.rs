//! The privileged side exports one fixed legacy file to its invoking user's
//! anonymous pipe. All target opens and writes are performed by the user.
use super::PrivateDir;
use sha2::{Digest, Sha256};
use shared_types::{open_teamkey_from_bytes, VerifyingKey};
use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Seek, Write};
use std::os::fd::AsRawFd;
use std::process::{Command, Stdio};
use zeroize::Zeroizing;

const MAX_CREDENTIAL: usize = 48 * 1024;
const MAGIC: &[u8; 8] = b"CGKEY001";
const HEADER: usize = MAGIC.len() + 4 + 32;
pub const IMPORT_FLAG: &str = "--import-legacy-teamkey";
pub const IMPORT_SIGNED_FLAG: &str = "--import-teamkey-stdin";
const EXPORTER: &str = include_str!("export-legacy-teamkey.pl");

fn verify(bytes: &[u8], signer: &VerifyingKey) -> io::Result<()> {
    open_teamkey_from_bytes(bytes, signer)
        .map(|_| ())
        .map_err(|_| io::Error::other("signed credential failed validation"))
}

fn payload(frame: &[u8]) -> io::Result<&[u8]> {
    if frame.len() <= HEADER || frame.len() > HEADER + MAX_CREDENTIAL || !frame.starts_with(MAGIC) {
        return Err(io::Error::other("invalid credential transfer frame"));
    }
    let size = u32::from_be_bytes(frame[8..12].try_into().unwrap()) as usize;
    let bytes = &frame[HEADER..];
    if size != bytes.len() || frame[12..HEADER] != Sha256::digest(bytes)[..] {
        return Err(io::Error::other(
            "credential transfer was incomplete or changed",
        ));
    }
    Ok(bytes)
}

fn write_and_verify(file: &mut File, bytes: &[u8], signer: &VerifyingKey) -> io::Result<()> {
    file.write_all(bytes)?;
    file.sync_all()?;
    file.rewind()?;
    let mut readback = Zeroizing::new(Vec::new());
    file.take(MAX_CREDENTIAL as u64 + 1)
        .read_to_end(&mut readback)?;
    if readback.as_slice() != bytes {
        return Err(io::Error::other("credential write and readback differ"));
    }
    verify(&readback, signer)
}

pub fn import_for_user(signer: &VerifyingKey) -> io::Result<()> {
    install_with(signer, |file| {
        eprintln!("旧版凭据仍保留。允许复制经签名的凭据给当前用户，并仅由该用户读取。校验失败时将停在此步，旧版继续使用。");
        let frame = receive()?;
        write_and_verify(file, payload(&frame)?, signer)
    })
}

pub fn import_signed(mut input: impl Read, signer: &VerifyingKey) -> io::Result<()> {
    install_with(signer, |file| {
        let mut bytes = Zeroizing::new(Vec::new());
        (&mut input)
            .take((MAX_CREDENTIAL + 1) as u64)
            .read_to_end(&mut bytes)?;
        if bytes.is_empty() || bytes.len() > MAX_CREDENTIAL {
            return Err(io::Error::other("invalid signed credential size"));
        }
        write_and_verify(file, &bytes, signer)
    })
}

fn install_with(
    signer: &VerifyingKey,
    prepare: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let dir = PrivateDir::product(true)?;
    // Refuse an existing file before asking the administrator for access.
    match dir.open_private(c"teamkey.bin", false) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
        _ => {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "user credential path is occupied",
            ))
        }
    }
    let temp = CString::new(format!(
        ".teamkey.{}",
        hex::encode(rand::random::<[u8; 16]>())
    ))
    .expect("temporary credential name is hexadecimal");
    let mut file = dir.open_private(&temp, true)?;
    let result = (|| {
        prepare(&mut file)?;
        dir.commit_new(&temp, c"teamkey.bin", &file)?;
        let final_check = (|| {
            let mut bytes = Zeroizing::new(Vec::new());
            dir.open_private(c"teamkey.bin", false)?
                .take((MAX_CREDENTIAL + 1) as u64)
                .read_to_end(&mut bytes)?;
            if bytes.len() > MAX_CREDENTIAL {
                return Err(io::Error::other("committed credential is oversized"));
            }
            verify(&bytes, signer)
        })();
        if let Err(error) = final_check {
            dir.unlink_if_same(c"teamkey.bin", &file)?;
            dir.sync()?;
            return Err(error);
        }
        Ok(())
    })();
    if result.is_err() {
        dir.unlink_if_same(&temp, &file)?;
    }
    result
}

fn receive() -> io::Result<Zeroizing<Vec<u8>>> {
    let (reader, writer) = io::pipe()?;
    let mut meta: libc::stat = unsafe { std::mem::zeroed() };
    if unsafe { libc::fstat(writer.as_raw_fd(), &mut meta) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let mut command = Command::new("/usr/bin/sudo");
    command
        .args(["--", "/usr/bin/perl", "-T", "-e", EXPORTER, "--"])
        .args([meta.st_dev.to_string(), meta.st_ino.to_string()])
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::from(writer));
    let mut producer = command.spawn()?;
    // Command retains its configured writer until drop.
    drop(command);
    let mut frame = Zeroizing::new(Vec::new());
    let read = reader
        .take((HEADER + MAX_CREDENTIAL + 1) as u64)
        .read_to_end(&mut frame);
    let status = producer.wait()?;
    read?;
    if !status.success() {
        return Err(io::Error::other(
            "legacy credential producer did not complete",
        ));
    }
    Ok(frame)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn credential_frame_rejects_truncation_and_changed_bytes() {
        let bytes = b"synthetic credential frame";
        let mut frame = MAGIC.to_vec();
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(&Sha256::digest(bytes));
        frame.extend_from_slice(bytes);
        assert_eq!(payload(&frame).unwrap(), bytes);
        assert!(payload(&frame[..frame.len() - 1]).is_err());
        frame[HEADER] ^= 1;
        assert!(payload(&frame).is_err());
    }

    #[test]
    fn commit_preserves_existing_credential_and_refuses_symlink() {
        use std::os::unix::fs::PermissionsExt;
        let fixture = tempfile::Builder::new()
            .permissions(std::fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let path = fixture.path().canonicalize().unwrap();
        let uid = unsafe { libc::geteuid() };
        let dir = PrivateDir::open(&path, uid).unwrap();
        let mut old = dir.open_private(c"teamkey.bin", true).unwrap();
        old.write_all(b"existing").unwrap();
        let mut temp = dir.open_private(c".teamkey.new", true).unwrap();
        temp.write_all(b"new").unwrap();
        temp.sync_all().unwrap();
        let err = dir
            .commit_new(c".teamkey.new", c"teamkey.bin", &temp)
            .unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(
            std::fs::read(path.join("teamkey.bin")).unwrap(),
            b"existing"
        );
        std::os::unix::fs::symlink(path.join("teamkey.bin"), path.join("link")).unwrap();
        assert!(dir.open_private(c"link", false).is_err());
        dir.unlink_if_same(c".teamkey.new", &temp).unwrap();
        assert!(!path.join(".teamkey.new").exists());
    }
}
