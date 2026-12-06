//! The only browser control channel is inherited by the new browser process.
//! No remote debugging listener, OS open-url call or invocation of an existing browser.
mod launch;
use super::{audit, cdp};
pub use launch::Child;
use launch::Launch;
use serde_json::{json, Value};
use std::{
    fs, io, os::unix::net::UnixStream as Socket, path::Path, process::Command, time::Duration,
};
#[cfg(any(test, not(feature = "release-channel")))]
use std::{
    fs::File,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
};
#[cfg(any(test, not(feature = "release-channel")))]
use tempfile::TempDir;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixStream},
    task::JoinSet,
    time::timeout,
};

const BROWSER: &str = "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome";

pub enum Profile {
    #[cfg(any(test, not(feature = "release-channel")))]
    Temporary { dir: TempDir, _lock: File },
    #[cfg(feature = "release-channel")]
    Managed(Box<guard_service::macos_usermode::profile::ManagedPersistent>),
}
impl Profile {
    fn path(&self) -> &Path {
        match self {
            #[cfg(any(test, not(feature = "release-channel")))]
            Self::Temporary { dir, .. } => dir.path(),
            #[cfg(feature = "release-channel")]
            Self::Managed(p) => p.path(),
        }
    }
    #[cfg(feature = "release-channel")]
    pub fn record_release(&self) -> io::Result<()> {
        match self {
            Self::Managed(p) => p.record_release(),
            #[cfg(test)]
            Self::Temporary { .. } => Err(io::Error::other("expected persistent profile")),
        }
    }
    #[cfg(feature = "release-channel")]
    pub fn managed_mut(
        &mut self,
    ) -> io::Result<&mut guard_service::macos_usermode::profile::ManagedPersistent> {
        match self {
            Self::Managed(profile) => Ok(profile),
            #[cfg(test)]
            Self::Temporary { .. } => Err(io::Error::other("expected persistent profile")),
        }
    }
}

impl Profile {
    #[cfg(any(test, not(feature = "release-channel")))]
    pub fn reserve(slot: &Path) -> io::Result<Self> {
        if !slot.is_absolute() {
            return Err(io::Error::other("Chrome 专用目录须为绝对路径"));
        }
        match fs::DirBuilder::new().mode(0o700).create(slot) {
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => (),
            result => result?,
        }
        let lock = File::options()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
            .open(slot)?;
        let meta = lock.metadata()?;
        if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
            return Err(io::Error::other(
                "Chrome 专用目录必须属于当前用户且权限为 0700",
            ));
        }
        lock.try_lock()
            .map_err(|_| io::Error::other("Chrome 专用目录被占用，已拒绝启动"))?;
        if fs::read_dir(slot)?.next().is_some() {
            return Err(io::Error::other("专用目录非空，请核对现有会话；已拒绝启动"));
        }
        // Chrome never receives a previously used directory, even after a crash.
        let dir = tempfile::Builder::new()
            .prefix("session-")
            .tempdir_in(slot.canonicalize()?)?;
        Ok(Self::Temporary { dir, _lock: lock })
    }
}

pub struct Browser {
    pub child: Child,
    pipe: cdp::Pipe,
    seq: u64,
}

#[cfg(feature = "release-channel")]
pub(super) struct PreparedBrowser(Launch, cdp::Pipe);

#[cfg(feature = "release-channel")]
impl PreparedBrowser {
    pub(super) fn launch(self, audit: Option<&mut audit::Audit>) -> io::Result<Browser> {
        Browser::spawn_prepared(Ok((self.0, self.1)), audit)
    }
}

impl Browser {
    #[cfg(any(test, not(feature = "release-channel")))]
    pub fn spawn(
        profile: &Profile,
        port: u16,
        headless: bool,
        audit: Option<&mut audit::Audit>,
    ) -> io::Result<Self> {
        Self::spawn_prepared(
            Self::prepare(Path::new(BROWSER), profile, port, headless),
            audit,
        )
    }

    #[cfg(feature = "release-channel")]
    pub(super) fn prepare_managed(
        profile: &Profile,
        port: u16,
        audit: Option<&mut audit::Audit>,
    ) -> io::Result<PreparedBrowser> {
        match Self::prepare(Path::new(BROWSER), profile, port, false) {
            Ok((command, pipe)) => Ok(PreparedBrowser(command, pipe)),
            Err(error) => {
                if let Some(audit) = audit {
                    audit.setup_failed();
                }
                Err(error)
            }
        }
    }

    fn spawn_prepared(
        prepared: io::Result<(Launch, cdp::Pipe)>,
        mut audit: Option<&mut audit::Audit>,
    ) -> io::Result<Self> {
        if let (Err(_), Some(audit)) = (&prepared, &mut audit) {
            audit.setup_failed();
        }
        let (cmd, pipe) = prepared?;
        Ok(Self {
            child: audit::record_spawn(audit, || cmd.spawn(), Child::id)?,
            pipe,
            seq: 0,
        })
    }

    fn prepare(
        browser: &Path,
        profile: &Profile,
        port: u16,
        headless: bool,
    ) -> io::Result<(Launch, cdp::Pipe)> {
        #[cfg(feature = "release-channel")]
        match profile {
            Profile::Managed(p) => p.recheck_for_spawn()?,
            #[cfg(test)]
            Profile::Temporary { .. } => (),
        }
        let (parent, child_socket) = Socket::pair()?;
        parent.set_nonblocking(true)?;
        let pipe = cdp::Pipe::new(UnixStream::from_std(parent)?);
        let mut cmd = Command::new(browser);
        cmd.env_clear();
        #[cfg(feature = "release-channel")]
        let own_group = matches!(profile, Profile::Managed(_));
        #[cfg(not(feature = "release-channel"))]
        let own_group = false;
        for key in ["HOME", "TMPDIR", "LANG", "PATH"] {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        cmd.arg(format!("--user-data-dir={}", profile.path().display()))
            .arg(format!("--proxy-server=http://127.0.0.1:{port}"))
            .args([
                "--remote-debugging-pipe",
                "--enable-automation",
                "--no-first-run",
                "--no-default-browser-check",
                "--disable-quic",
                "--disable-extensions",
                "--disable-background-networking",
                "--disable-sync",
            ]);
        if headless {
            cmd.arg("--headless=new");
        }
        cmd.arg("about:blank");
        Ok((Launch::prepare(&cmd, child_socket.into(), own_group)?, pipe))
    }

    // CDP pipe messages are NUL-delimited. Bound both the read and the whole handshake.
    async fn call(
        &mut self,
        method: &str,
        params: Value,
        session: Option<&str>,
    ) -> io::Result<Value> {
        self.seq += 1;
        let mut request = json!({"id":self.seq,"method":method,"params":params});
        if let Some(s) = session {
            request["sessionId"] = s.into();
        }
        let mut bytes = serde_json::to_vec(&request)?;
        bytes.push(0);
        self.pipe.stream.write_all(&bytes).await?;
        loop {
            // Startup has no event subscriptions. The same reader is handed
            // to observation after the guarded navigation is queued.
            let msg = self.pipe.frame().await?;
            if msg["id"].as_u64() == Some(self.seq) {
                return msg
                    .get("result")
                    .cloned()
                    .ok_or_else(|| io::Error::other(format!("Chrome 拒绝 {method}")));
            }
        }
    }

    async fn blank(&mut self, profile: &Profile, port: u16) -> io::Result<(String, String)> {
        let args = self
            .call("Browser.getBrowserCommandLine", json!({}), None)
            .await?;
        let args = args["arguments"]
            .as_array()
            .ok_or_else(|| io::Error::other("无法核对实例参数"))?;
        for expected in [
            format!("--user-data-dir={}", profile.path().display()),
            format!("--proxy-server=http://127.0.0.1:{port}"),
        ] {
            let prefix = expected.split_once('=').unwrap().0;
            let values: Vec<_> = args
                .iter()
                .filter_map(Value::as_str)
                .filter(|v| v.split('=').next() == Some(prefix))
                .collect();
            if values != [expected.as_str()] {
                return Err(io::Error::other("Chrome 实例目录或固定代理不符"));
            }
        }
        let owner = fs::read_link(profile.path().join("SingletonLock"))?;
        let owner_pid = owner
            .to_str()
            .and_then(|s| s.rsplit_once('-'))
            .and_then(|(_, pid)| pid.parse::<u32>().ok());
        if self.child.try_wait()?.is_some() || owner_pid.is_none() || owner_pid != self.child.id() {
            return Err(io::Error::other(
                "Chrome 资料目录的实际持有者与本轮子进程不符",
            ));
        }
        let targets = self.call("Target.getTargets", json!({}), None).await?;
        let pages: Vec<_> = targets["targetInfos"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|t| t["type"] == "page")
            .collect();
        let [page] = pages.as_slice() else {
            return Err(io::Error::other("无法唯一识别空白页"));
        };
        if page["url"] != "about:blank" {
            return Err(io::Error::other("Chrome 初始页面非空白页"));
        }
        let target = page["targetId"]
            .as_str()
            .ok_or_else(|| io::Error::other("缺少页面身份"))?
            .to_owned();
        let attached = self
            .call(
                "Target.attachToTarget",
                json!({"targetId":target,"flatten":true}),
                None,
            )
            .await?;
        let session = attached["sessionId"]
            .as_str()
            .ok_or_else(|| io::Error::other("无法关联 Chrome 实例"))?
            .to_owned();
        Ok((target, session))
    }

    pub async fn verify(
        &mut self,
        profile: &Profile,
        listener: &TcpListener,
    ) -> io::Result<(String, String)> {
        let (target, session) = self.blank(profile, listener.local_addr()?.port()).await?;
        // Only the inherited pipe receives this per-launch challenge. It never goes upstream.
        let host = format!("{:032x}.invalid", rand::random::<u128>());
        let js = format!("void fetch('https://{host}/',{{mode:'no-cors'}}).catch(()=>{{}})");
        self.call("Runtime.evaluate", json!({"expression":js}), Some(&session))
            .await?;
        observe_connect(listener, &host).await?;
        if self.child.try_wait()?.is_some() {
            return Err(io::Error::other("Chrome 实例提前退出"));
        }
        Ok((target, session))
    }

    pub fn into_parts(self, target: String, session: String) -> (Child, cdp::Observation) {
        let observation = cdp::Observation::new(self.pipe, self.seq, target, session);
        (self.child, observation)
    }

    pub fn into_child(self) -> Child {
        self.child
    }

    #[cfg(test)]
    pub(super) fn handshake_fixture() -> (Self, UnixStream) {
        let child = tokio::process::Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        let (pipe, peer) = UnixStream::pair().unwrap();
        (
            Self {
                child: Child::Tokio(child),
                pipe: cdp::Pipe::new(pipe),
                seq: 0,
            },
            peer,
        )
    }

    pub async fn navigate(&mut self, session: &str, url: &str) -> io::Result<()> {
        // Queue in the verified blank page; actual target loading needs the gateway event loop.
        let expression = format!(
            "location.href === 'about:blank' && (setTimeout(()=>location.replace({}),0),true)",
            serde_json::to_string(url)?
        );
        let result = self
            .call(
                "Runtime.evaluate",
                json!({"expression":expression,"returnByValue":true}),
                Some(session),
            )
            .await?;
        if result["result"]["value"] != true {
            return Err(io::Error::other("空白页已失效，取消目标导航"));
        }
        Ok(())
    }
}

// During startup other requests receive no forwarding. A slow unrelated client
// must not block Chrome's challenge, nor allocate an unbounded number of readers.
async fn observe_connect(listener: &TcpListener, host: &str) -> io::Result<()> {
    let expected = format!("CONNECT {host}:443 HTTP/1.1\r\n");
    let mut readers = JoinSet::new();
    loop {
        tokio::select! {
            Some(result)=readers.join_next(), if !readers.is_empty()=> {
                if matches!(result,Ok(Ok(ref line)) if line==expected.as_bytes()) {return Ok(());}
            }
            client=listener.accept(), if readers.len()<32=>{
                let (stream,_)=client?;
                readers.spawn(async move {
                    let mut line=Vec::new();
                    let mut reader=BufReader::new(stream);
                    timeout(Duration::from_secs(1),(&mut reader).take(1024).read_until(b'\n',&mut line)).await??;
                    reader.get_mut().write_all(b"HTTP/1.1 502 Rejected\r\nConnection: close\r\nContent-Length: 0\r\n\r\n").await?;
                    Ok::<_,io::Error>(line)
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::audit::Entry;

    #[tokio::test]
    async fn chrome_audit_covers_setup_spawn_failure_success_and_closed_sink() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()
            .unwrap();
        let missing = dir.path().join("missing");
        let executable = dir.path().join("fixture");
        let marker = executable.with_extension("ran");
        fs::write(
            &executable,
            b"#!/bin/sh\nIFS= read -r request <&3 || exit 21\nprintf 'reply:%s\\n' \"$request\" >&4 || exit 22\nprintf ran > \"$0.ran\"\nexit 23\n",
        )
        .unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let first_profile = Profile::reserve(&dir.path().join("first")).unwrap();
        let second_profile = Profile::reserve(&dir.path().join("second")).unwrap();
        let (first, mut retry) = audit::tests::file(Entry::Chrome);
        let (second, mut concurrent) = audit::tests::file(Entry::Chrome);
        let ((), ()) = tokio::join!(
            async {
                let fail = Err(io::Error::other("fixture setup failed"));
                assert!(Browser::spawn_prepared(fail, Some(&mut retry)).is_err());
                let absent = fs::symlink_metadata(&missing).unwrap_err();
                assert_eq!(absent.raw_os_error(), Some(libc::ENOENT));
                let prepared = Browser::prepare(&missing, &first_profile, 1, true).unwrap();
                match Browser::spawn_prepared(Ok(prepared), Some(&mut retry)) {
                    Err(error) => {
                        eprintln!("absent target: {missing:?}, lstat={absent}, spawn={error}");
                        assert_eq!(error.raw_os_error(), Some(libc::ENOENT));
                    }
                    Ok(mut browser) => {
                        let pid = browser.child.id();
                        let status = browser.child.wait().await.unwrap();
                        let after = fs::symlink_metadata(&missing);
                        let mut bytes = [0u8; 16];
                        let count = browser.pipe.stream.get_ref().try_read(&mut bytes);
                        panic!("absent target {missing:?}: lstat={absent}, spawn returned pid={pid:?}, wait={status}, post-wait lstat={after:?}, control pipe read={count:?} bytes={bytes:?}");
                    }
                }
                let prepared = Browser::prepare(&executable, &first_profile, 1, true).unwrap();
                let mut browser = Browser::spawn_prepared(Ok(prepared), Some(&mut retry)).unwrap();
                let pid = browser.child.id();
                browser.pipe.stream.write_all(b"fixture\n").await.unwrap();
                let mut reply = String::new();
                timeout(
                    Duration::from_secs(3),
                    browser.pipe.stream.read_line(&mut reply),
                )
                .await
                .unwrap()
                .unwrap();
                assert_eq!(reply, "reply:fixture\n");
                let status = browser.child.wait().await.unwrap();
                assert_eq!(browser.child.id(), None);
                assert_eq!(browser.child.wait().await.unwrap(), status);
                let observed = fs::read_to_string(&marker).unwrap();
                eprintln!(
                    "valid target: {executable:?}, pid={pid:?}, wait={status}, marker={observed}"
                );
                assert_eq!(status.code(), Some(23));
                assert_eq!(observed, "ran");
                retry.finish(0).await;
            },
            async {
                let prepared =
                    Browser::prepare(Path::new("/usr/bin/true"), &second_profile, 1, true);
                let mut child = Browser::spawn_prepared(prepared, Some(&mut concurrent))
                    .unwrap()
                    .child;
                assert!(child.wait().await.unwrap().success());
                concurrent.finish(0).await;
            }
        );
        let (first, second) = tokio::join!(audit::tests::read(&first), audit::tests::read(&second));
        assert_ne!(first[0]["run_id"], second[0]["run_id"]);
        assert_eq!(first[1]["spawn"], "setup_failed");
        assert_eq!(first[3]["spawn"], "failed");
        assert_eq!(first.last().unwrap()["spawn_attempts"], 2);
        assert_eq!(second.last().unwrap()["spawn_attempts"], 1);

        let mut closed = audit::tests::closed(Entry::Chrome);
        let prepared = Browser::prepare(Path::new("/usr/bin/true"), &second_profile, 1, true);
        let mut child = Browser::spawn_prepared(prepared, Some(&mut closed))
            .unwrap()
            .child;
        assert!(child.wait().await.unwrap().success());
        closed.finish(0).await;
    }

    #[test]
    fn occupied_slot_and_stale_profile_are_refused() {
        let root = tempfile::tempdir().unwrap();
        let slot = root.path().join("chrome");
        let profile = Profile::reserve(&slot).unwrap();
        assert!(Profile::reserve(&slot).is_err());
        assert!(profile.path().is_dir());
        drop(profile);
        fs::write(slot.join("SingletonLock"), b"control").unwrap();
        assert!(Profile::reserve(&slot).is_err());
        assert_eq!(fs::read(slot.join("SingletonLock")).unwrap(), b"control");
    }

    #[tokio::test]
    async fn wrong_challenge_does_not_verify_proxy() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut stream = tokio::net::TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        stream
            .write_all(b"CONNECT other.invalid:443 HTTP/1.1\r\n\r\n")
            .await
            .unwrap();
        let probe = observe_connect(&listener, "this-generation.invalid");
        let response = async {
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            assert!(bytes.starts_with(b"HTTP/1.1 502"));
        };
        tokio::pin!(probe);
        tokio::select! { result=&mut probe => panic!("unrelated CONNECT accepted: {result:?}"), r=timeout(Duration::from_secs(2),response)=>r.unwrap() }
        assert!(timeout(Duration::from_millis(50), probe).await.is_err());
    }

    #[tokio::test]
    #[ignore = "requires installed macOS Chrome; only navigates to a local fragment"]
    async fn real_chrome_verifies_proxy_before_local_test_navigation() {
        let root = tempfile::tempdir().unwrap();
        let profile = Profile::reserve(&root.path().join("slot")).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut browser =
            Browser::spawn(&profile, listener.local_addr().unwrap().port(), true, None).unwrap();
        let wrong = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert!(
            timeout(Duration::from_secs(5), browser.verify(&profile, &wrong))
                .await
                .unwrap()
                .is_err()
        );
        let (_, session) = timeout(Duration::from_secs(10), browser.verify(&profile, &listener))
            .await
            .unwrap()
            .unwrap();
        assert!(Profile::reserve(&root.path().join("slot")).is_err());
        let url = "about:blank#guard-chrome-fixture";
        browser.navigate(&session, url).await.unwrap();
        timeout(Duration::from_secs(4), async {
            loop {
                let r = browser
                    .call(
                        "Runtime.evaluate",
                        json!({"expression":"location.href","returnByValue":true}),
                        Some(&session),
                    )
                    .await
                    .unwrap();
                if r["result"]["value"] == url {
                    break;
                }
                tokio::task::yield_now().await;
            }
        })
        .await
        .unwrap();
        browser.child.kill().await.unwrap();
        assert!(browser.navigate(&session, url).await.is_err());
    }
}
