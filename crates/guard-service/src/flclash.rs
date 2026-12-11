//! Read-only admission evidence, scoped to one console session and one process lifetime.
use std::collections::BTreeMap;

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Instance {
    pub pid: u32,
    pub started: (u64, u64),
    pub uid: u32,
    pub image: std::path::PathBuf,
    pub signing_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Evidence {
    /// The candidate cannot be excluded, but no authenticated effective-mode source is available.
    Unknown,
    /// Only a provider that has bound its peer and applied generation to this console may emit this.
    Effective {
        source: String,
        applied_generation: String,
        tun: Option<bool>,
    },
}

#[derive(Debug, Default, Eq, PartialEq)]
pub struct Sample {
    pub console: Option<(u32, i64, i64)>,
    pub complete: bool,
    pub instances: BTreeMap<Instance, Evidence>,
}

pub use shared_types::ipc::FlClashRefusal as Refusal;

#[cfg(any(target_os = "macos", test))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Admission {
    Absent,
    AllTunOff,
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn unknown() -> Refusal {
    Refusal {
        unknown: true,
        ..Default::default()
    }
}

#[cfg(any(target_os = "macos", test))]
pub(crate) fn decide(a: &Sample, b: &Sample) -> Result<Admission, Refusal> {
    if !a.complete || !b.complete || a.console.is_none() || a != b {
        return Err(unknown());
    }
    if a.instances.is_empty() {
        return Ok(Admission::Absent);
    }
    let mut tun_on = false;
    let mut unverified = false;
    for evidence in a.instances.values() {
        match evidence {
            Evidence::Effective {
                source,
                applied_generation,
                tun: Some(enabled),
            } if !source.is_empty() && !applied_generation.is_empty() => tun_on |= enabled,
            _ => unverified = true,
        }
    }
    if tun_on {
        return Err(Refusal {
            unknown_after_verified_tun_on: true,
            ..unknown()
        });
    }
    if unverified {
        return Err(unknown());
    }
    Ok(Admission::AllTunOff)
}

/// Darwin returns the identifier of the running code in a big-endian length-prefixed blob.
#[cfg(target_os = "macos")]
fn signing_id(pid: i32) -> Option<String> {
    extern "C" {
        fn csops(pid: i32, op: u32, buffer: *mut libc::c_void, size: usize) -> i32;
    }
    const CS_OPS_IDENTITY: u32 = 11;
    let mut blob = [0u8; 1024];
    if unsafe { csops(pid, CS_OPS_IDENTITY, blob.as_mut_ptr().cast(), blob.len()) } != 0 {
        return None;
    }
    let end = u32::from_be_bytes(blob[4..8].try_into().ok()?) as usize;
    let ident = std::ffi::CStr::from_bytes_with_nul(blob.get(8..end)?)
        .ok()?
        .to_str()
        .ok()?;
    if ident.is_empty() {
        return None;
    }
    Some(ident.to_owned())
}

#[cfg(target_os = "macos")]
fn process_info(pid: u32) -> Option<libc::proc_bsdinfo> {
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of_val(&info) as i32;
    let n = unsafe {
        libc::proc_pidinfo(
            pid as i32,
            libc::PROC_PIDTBSDINFO,
            0,
            (&mut info as *mut libc::proc_bsdinfo).cast(),
            size,
        )
    };
    (n == size && info.pbi_pid == pid).then_some(info)
}

/// Identity recorded while the controller belongs to the spawned child. A name or PID
/// alone never establishes ownership.
#[cfg(target_os = "macos")]
pub fn live_identity(pid: u32) -> Option<Instance> {
    let info = process_info(pid)?;
    if info.pbi_start_tvsec == 0 || info.pbi_status == 5 {
        return None;
    }
    Some(Instance {
        pid,
        started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
        uid: info.pbi_uid,
        image: crate::platform_user::resolve_unix_pid_executable_path(pid).ok()?,
        signing_id: Some(signing_id(pid as i32)?),
    })
}

#[cfg(target_os = "macos")]
pub fn system_sample(until: std::time::Instant) -> Sample {
    // No authorized controller discovery currently binds this console, image and applied generation.
    enumerate_with(until, |_, _| Evidence::Unknown)
}

#[cfg(target_os = "macos")]
fn enumerate_with(
    until: std::time::Instant,
    mut read_mode: impl FnMut(&Instance, (u32, i64, i64)) -> Evidence,
) -> Sample {
    use crate::platform_user::{
        resolve_interactive_console_stamp, resolve_unix_pid_executable_path,
    };
    let mut sample = Sample {
        console: resolve_interactive_console_stamp(),
        ..Default::default()
    };
    let Some(console) = sample.console else {
        return sample;
    };
    // At the cap a full buffer is indistinguishable from truncation.
    let mut pids = vec![0i32; 65536];
    let count = unsafe {
        libc::proc_listallpids(
            pids.as_mut_ptr().cast(),
            std::mem::size_of_val(pids.as_slice()) as i32,
        )
    };
    if count <= 0 || count as usize >= pids.len() {
        return sample;
    }
    pids.truncate(count as usize);
    sample.complete = pids.contains(&(std::process::id() as i32)) && pids.contains(&1);
    for pid in pids.into_iter().filter(|&p| p > 0) {
        if std::time::Instant::now() >= until {
            sample.complete = false;
            break;
        }
        let Some(info) = process_info(pid as u32) else {
            sample.complete = false;
            continue;
        };
        if info.pbi_status == 5 {
            continue;
        } // Darwin SZOMB
        let Ok(image) = resolve_unix_pid_executable_path(pid as u32) else {
            sample.complete = false;
            continue;
        };
        let signing_id = signing_id(pid);
        sample.complete &= signing_id.is_some();
        let id = signing_id
            .as_deref()
            .unwrap_or_default()
            .to_ascii_lowercase();
        let path = image.to_string_lossy().to_ascii_lowercase();
        if id == "com.follow.clash"
            || id.contains("flclash")
            || path.contains("flclash")
            || image
                .file_name()
                .is_some_and(|f| f.eq_ignore_ascii_case("mihomo"))
        {
            let instance = Instance {
                pid: pid as u32,
                started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
                uid: info.pbi_uid,
                image,
                signing_id,
            };
            // Name and path matches only nominate candidates. Recheck that all fields
            // were collected from the same live image before any positive attribution.
            let evidence = if live_identity(instance.pid).as_ref() != Some(&instance) {
                sample.complete = false;
                Evidence::Unknown
            } else {
                read_mode(&instance, console)
            };
            sample.instances.insert(instance, evidence);
        }
    }
    sample.complete &= sample.console == resolve_interactive_console_stamp();
    sample
}

#[cfg(test)]
mod tests {
    use super::*;

    fn effective(tun: Option<bool>) -> Evidence {
        Evidence::Effective {
            source: "test-only peer".into(),
            applied_generation: "1".into(),
            tun,
        }
    }

    fn sample(readings: &[Evidence]) -> Sample {
        let mut result = Sample {
            console: Some((501, 1, 1)),
            complete: true,
            ..Default::default()
        };
        for (n, reading) in readings.iter().enumerate() {
            result.instances.insert(
                Instance {
                    pid: n as u32 + 1,
                    started: (10, 9),
                    uid: if n == 0 { 0 } else { 501 },
                    image: "/fixture/core".into(),
                    signing_id: Some("fixture".into()),
                },
                reading.clone(),
            );
        }
        result
    }

    #[test]
    fn aggregate_all_instances_without_treating_unknown_as_off() {
        let off = effective(Some(false));
        assert_eq!(decide(&sample(&[]), &sample(&[])), Ok(Admission::Absent));
        let closed = sample(&[off.clone(), off.clone()]);
        assert_eq!(decide(&closed, &closed), Ok(Admission::AllTunOff));
        for readings in [
            vec![off.clone(), effective(Some(true))],
            vec![off, Evidence::Unknown],
            vec![effective(Some(true)), Evidence::Unknown],
            vec![effective(None)],
        ] {
            let s = sample(&readings);
            assert_eq!(decide(&s, &s).unwrap_err().codes(), ["MODE_UNKNOWN"]);
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn system_sample_does_not_accept_an_expired_budget() {
        let expired = system_sample(std::time::Instant::now());
        assert!(!expired.complete);
        assert_eq!(decide(&expired, &expired).unwrap_err(), unknown());
    }

    #[test]
    fn pid_reuse_or_vanished_instance_invalidates_even_matching_tun_values() {
        let a = sample(&[effective(Some(false))]);
        let mut b = sample(&[effective(Some(false))]);
        let (mut identity, evidence) = b.instances.pop_first().unwrap();
        assert_eq!(decide(&a, &b).unwrap_err(), unknown());
        identity.started.0 += 1;
        b.instances.insert(identity, evidence);
        assert_eq!(decide(&a, &b).unwrap_err(), unknown());
    }

    #[test]
    fn changed_generation_console_or_incomplete_enumeration_refuses() {
        let initial = sample(&[effective(Some(false))]);
        let mut changed = sample(&[effective(Some(false))]);
        if let Evidence::Effective {
            applied_generation, ..
        } = changed.instances.values_mut().next().unwrap()
        {
            applied_generation.push('2');
        }
        assert_eq!(
            decide(&initial, &changed).unwrap_err().codes(),
            ["MODE_UNKNOWN"]
        );
        let mut changed = sample(&[]);
        changed.complete = false;
        assert!(decide(&changed, &changed).is_err());
        changed.complete = true;
        changed.console = None;
        assert!(decide(&changed, &changed).is_err());
        changed.console = Some((502, 2, 2));
        assert!(decide(&sample(&[]), &changed).is_err());
    }
}
