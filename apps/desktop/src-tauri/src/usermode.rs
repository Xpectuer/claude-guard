use serde::{Deserialize, Serialize};
use shared_types::managed_session::{
    bundle::Bundle, macos::process_identity, Cleanup, Creation, Delivery, Entry, Event, Frame,
    IncompleteFirstUseScan, Observation, ProcessIdentity, SupervisedRun, MAX_FRAME_BYTES,
    STALE_AFTER,
};
use std::io;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{TrayIcon, TrayIconBuilder};
use tauri::{AppHandle, Manager, State, WindowEvent};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::oneshot;
use tokio::time::{timeout, timeout_at, Instant};

const TEAM: &str = match option_env!("CLAUDE_GUARD_DEVELOPER_TEAM_ID") {
    Some(team) => team,
    None => "",
};
const MANAGED: &str = "user_mode_managed_chrome";
const DAILY: &str = "user_mode_daily_chrome";
const SHOW: &str = "user_mode_show";
const QUIT: &str = "user_mode_quit";
const NORMAL_CHROME: &str = "/Applications/Google Chrome.app";
const WAIT_FOR_EXIT: Duration = Duration::from_secs(15);

#[derive(Default)]
struct Model {
    phase: Phase,
    detail: Option<String>,
    stop: Option<oneshot::Sender<()>>,
    supervising: bool,
    supervisor_generation: u64,
    tray: Option<TrayIcon>,
    wants_quit: bool,
    exit_ready: bool,
    chrome_proof: Option<ProofExpiry>,
    chrome_proof_round: u64,
    chrome_proof_lost: bool,
    unconfirmed_run: Option<SupervisedRun>,
    unidentified_runner: bool,
}

#[derive(Clone, Copy)]
struct ProofExpiry {
    utc: i64,
    monotonic: Instant,
}

impl ProofExpiry {
    fn new(utc: i64, now: i64, monotonic_now: Instant, gate_remaining: Duration) -> Option<Self> {
        let remaining = utc.checked_sub(now).filter(|remaining| *remaining > 0)?;
        let remaining = Duration::from_millis(remaining as u64).min(gate_remaining);
        if remaining.is_zero() {
            return None;
        }
        Some(Self {
            utc,
            monotonic: monotonic_now.checked_add(remaining)?,
        })
    }

    fn current(self, now: i64, monotonic_now: Instant) -> bool {
        now < self.utc && monotonic_now < self.monotonic
    }
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    Preparing,
    Recovering,
    CheckingFirstUse,
    FirstUseUnconfirmed,
    Resetting,
    Confirm(PathBuf),
    Connecting,
    Created,
    Released,
    Unverified,
    Held,
    Stopping,
    Finished,
    Refused,
    Unconfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
enum Light {
    Green,
    Yellow,
    Red,
    Gray,
}

#[derive(Serialize)]
struct Indicator {
    light: Light,
    label: &'static str,
}

fn cli_indicator(
    entries: &[shared_types::entry_status::EntryStatus],
    now: i64,
) -> (Indicator, Option<i64>, Option<String>) {
    use Light::*;
    let mut pending = false;
    let mut failed = false;
    let mut deadline = None;
    let mut proof_id = None;
    for entry in entries
        .iter()
        .filter(|entry| entry.entry == "cli" && !entry.baseline)
    {
        let valid = entry
            .remaining_ms
            .zip(entry.expires_ms)
            .zip(entry.matched_round)
            .filter(|((ms, utc), _)| {
                entry.valid
                    && (1..=shared_types::entry_status::PROOF_LIFETIME_MS).contains(ms)
                    && *utc > now
            });
        if let Some(((remaining, utc), round)) = valid {
            let expiry = utc.min(now.saturating_add(remaining as i64));
            if deadline.is_none_or(|current| expiry > current) {
                deadline = Some(expiry);
                proof_id = Some(format!("{}:{round}", entry.generation));
            }
        } else if entry.outcome == "pending" {
            pending = true;
        } else {
            failed = true;
        }
    }
    let (light, label) = if deadline.is_some() {
        (Green, "已验证")
    } else if failed {
        (Red, "未验证")
    } else if pending {
        (Yellow, "等待本代证明")
    } else {
        (Gray, "未观测到受管会话")
    };
    (Indicator { light, label }, deadline, proof_id)
}

#[derive(Serialize)]
struct Snapshot {
    chrome: Indicator,
    cli: Indicator,
    observed_at_ms: i64,
    chrome_expires_at_ms: Option<i64>,
    cli_expires_at_ms: Option<i64>,
    chrome_proof_id: Option<String>,
    cli_proof_id: Option<String>,
    max_proof_lifetime_ms: u64,
    detail: Option<String>,
    confirm_first: bool,
    can_reset: bool,
    can_recover: bool,
    can_start: bool,
    can_stop: bool,
}

impl Model {
    fn can_change_profile(&self) -> bool {
        !self.exit_ready
            && !self.supervising
            && matches!(self.phase, Phase::Idle | Phase::Refused | Phase::Finished)
    }

    fn can_recover(&self) -> bool {
        !self.exit_ready
            && !self.supervising
            && matches!(
                self.phase,
                Phase::Idle
                    | Phase::Refused
                    | Phase::Finished
                    | Phase::Unconfirmed
                    | Phase::FirstUseUnconfirmed
            )
    }

    fn expire_chrome_proof(&mut self, now: i64, monotonic_now: Instant) {
        if self.phase == Phase::Released && self.chrome_proof.is_none()
            || self
                .chrome_proof
                .is_some_and(|proof| !proof.current(now, monotonic_now))
        {
            self.revoke_chrome_proof();
        }
    }

    fn record_chrome_proof(
        &mut self,
        round: u64,
        expiry: i64,
        now: i64,
        mono_now: Instant,
        gate_remaining: Duration,
    ) {
        if round <= self.chrome_proof_round || self.phase == Phase::Stopping {
            return;
        }
        self.chrome_proof_round = round;
        self.chrome_proof = ProofExpiry::new(expiry, now, mono_now, gate_remaining);
        self.chrome_proof_lost = self.chrome_proof.is_none();
        if self.chrome_proof.is_some() && self.phase == Phase::Unverified {
            self.phase = Phase::Released;
        }
    }

    fn begin_stopping(&mut self) {
        self.revoke_chrome_proof();
        self.phase = Phase::Stopping;
    }

    fn revoke_chrome_proof(&mut self) {
        self.chrome_proof_lost = true;
        self.chrome_proof = None;
        if self.phase == Phase::Released {
            self.phase = Phase::Unverified;
        }
    }

    fn consume_quit(&mut self) -> bool {
        if std::mem::take(&mut self.wants_quit) {
            self.exit_ready = true;
            return true;
        }
        false
    }

    fn begin_supervisor(&mut self, send: oneshot::Sender<()>) -> u64 {
        self.supervisor_generation += 1;
        self.stop = Some(send);
        self.supervising = true;
        self.phase = Phase::Connecting;
        self.chrome_proof = None;
        self.chrome_proof_round = 0;
        self.chrome_proof_lost = false;
        self.supervisor_generation
    }

    fn owns_supervisor(&self, generation: u64) -> bool {
        self.supervising && self.supervisor_generation == generation
    }

    fn finish_supervisor(
        &mut self,
        generation: u64,
        phase: Phase,
        detail: String,
        expected: Option<SupervisedRun>,
    ) -> bool {
        if !self.owns_supervisor(generation) {
            return false;
        }
        self.unidentified_runner = phase == Phase::Unconfirmed && expected.is_none();
        self.unconfirmed_run = if phase == Phase::Unconfirmed {
            expected
        } else {
            None
        };
        self.phase = phase;
        self.detail = Some(detail);
        self.stop = None;
        self.supervising = false;
        matches!(self.phase, Phase::Finished | Phase::Refused) && self.consume_quit()
    }

    fn request_quit(&mut self) -> bool {
        if matches!(
            self.phase,
            Phase::Idle | Phase::Refused | Phase::Finished | Phase::Preparing | Phase::Confirm(_)
        ) {
            self.exit_ready = true;
            self.wants_quit = false;
            if matches!(self.phase, Phase::Preparing | Phase::Confirm(_)) {
                self.phase = Phase::Idle;
            }
            return true;
        }
        self.wants_quit = true;
        request_stop(self);
        false
    }

    fn begin_recovery(&mut self) -> io::Result<Option<SupervisedRun>> {
        if self.unidentified_runner {
            return Err(io::Error::other("未取得本轮运行者身份，无法确认关闭"));
        }
        if !self.can_recover() {
            return Err(io::Error::other("会话正在运行或资料操作尚未结束"));
        }
        self.phase = if self.supervisor_generation == 0
            && self.unconfirmed_run.is_none()
            && matches!(
                self.phase,
                Phase::Idle | Phase::Refused | Phase::FirstUseUnconfirmed
            ) {
            Phase::CheckingFirstUse
        } else {
            Phase::Recovering
        };
        Ok(self.unconfirmed_run.clone())
    }

    fn finish_recovery(&mut self, result: &io::Result<String>) -> bool {
        match result {
            Ok(detail) => {
                self.phase = Phase::Idle;
                self.unconfirmed_run = None;
                self.detail = Some(detail.clone());
                self.consume_quit()
            }
            Err(error) => {
                self.phase = if self.phase == Phase::CheckingFirstUse
                    && IncompleteFirstUseScan::is_reported_by(error)
                {
                    Phase::FirstUseUnconfirmed
                } else {
                    Phase::Unconfirmed
                };
                self.detail = Some(if self.wants_quit {
                    format!("退出仍在等待关闭确认。已保留登录资料，请重新检查占用。{error}")
                } else {
                    format!("已保留登录资料。{error}")
                });
                false
            }
        }
    }

    fn snapshot(
        &mut self,
        entries: &[shared_types::entry_status::EntryStatus],
        now: i64,
        mono_now: Instant,
    ) -> Snapshot {
        self.expire_chrome_proof(now, mono_now);
        use Light::*;
        let (cli, cli_expires_at_ms, cli_proof_id) = cli_indicator(entries, now);
        let (light, label) = match self.phase {
            Phase::Idle => (Gray, "未启动"),
            Phase::Finished => (Gray, "已关闭"),
            Phase::Preparing | Phase::Confirm(_) => (Yellow, "首用检查"),
            Phase::Recovering | Phase::CheckingFirstUse => (Yellow, "正在核对占用"),
            Phase::FirstUseUnconfirmed => (Red, "首次占用检查未完成"),
            Phase::Resetting => (Yellow, "正在重置"),
            Phase::Connecting | Phase::Created if self.chrome_proof_lost => (Red, "未验证"),
            Phase::Connecting => (Yellow, "等待本代证明"),
            Phase::Created => (Yellow, "已创建，待放行"),
            Phase::Released => (Green, "已验证"),
            Phase::Unverified => (Red, "未验证"),
            Phase::Held => (Red, "已创建，未放行"),
            Phase::Refused => (Red, "启动被拒绝"),
            Phase::Stopping => (Yellow, "正在结束"),
            Phase::Unconfirmed => (Red, "关闭未证实"),
        };
        Snapshot {
            chrome: Indicator { light, label },
            cli,
            observed_at_ms: now,
            chrome_expires_at_ms: self.chrome_deadline().map(|proof| {
                // Cap the published deadline by the remaining monotonic lifetime.
                let remaining = proof.monotonic.saturating_duration_since(mono_now);
                proof
                    .utc
                    .min(now.saturating_add(remaining.as_millis() as i64))
            }),
            cli_expires_at_ms,
            cli_proof_id,
            chrome_proof_id: self
                .chrome_deadline()
                .map(|_| format!("{}:{}", self.supervisor_generation, self.chrome_proof_round)),
            max_proof_lifetime_ms: shared_types::entry_status::PROOF_LIFETIME_MS,
            detail: self.detail.clone(),
            confirm_first: matches!(self.phase, Phase::Confirm(_)),
            can_reset: self.can_change_profile(),
            can_recover: self.can_recover(),
            can_start: self.can_change_profile(),
            can_stop: self.stop.is_some(),
        }
    }

    fn chrome_deadline(&self) -> Option<ProofExpiry> {
        self.chrome_proof.filter(|_| self.phase == Phase::Released)
    }
}

fn revoke_stream_proof(store: &Store, generation: u64) {
    let mut state = store.lock().unwrap_or_else(|e| e.into_inner());
    if state.owns_supervisor(generation) {
        state.revoke_chrome_proof();
    }
}

type Store = Mutex<Model>;

async fn expire_stream_proof(store: &Store, generation: u64, deadline: ProofExpiry) {
    tokio::time::sleep_until(deadline.monotonic).await;
    let mut state = store.lock().unwrap_or_else(|e| e.into_inner());
    if state.owns_supervisor(generation) {
        state.expire_chrome_proof(utc_ms(), Instant::now());
    }
}

#[tauri::command]
async fn usermode_snapshot(state: State<'_, Store>) -> Result<Snapshot, String> {
    let entries = crate::entry_observation::sessions().await;
    Ok(state
        .lock()
        .map_err(|e| e.to_string())?
        .snapshot(&entries, utc_ms(), Instant::now()))
}

fn display(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn configure_runner(path: &Path) -> Command {
    let mut command = Command::new(path);
    command.stdin(Stdio::null()).stderr(Stdio::null());
    command
}

async fn verified_runner() -> io::Result<PathBuf> {
    tokio::task::spawn_blocking(|| Bundle::installed("claude-guard-ui", TEAM)?.user_connect())
        .await
        .map_err(io::Error::other)?
}

#[derive(Deserialize)]
struct Preflight {
    needs_initial_sign_in: bool,
    profile_path: String,
}

async fn preflight() -> io::Result<(PathBuf, Preflight)> {
    let runner = verified_runner().await?;
    let output = timeout(
        Duration::from_secs(5),
        configure_runner(&runner)
            .arg("--preflight-chrome")
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    if !output.status.success() || output.stdout.len() > MAX_FRAME_BYTES {
        return Err(io::Error::other(
            "请核对 Chrome、已导入的凭据和隔离资料目录",
        ));
    }
    Ok((runner, serde_json::from_slice(&output.stdout)?))
}

#[tauri::command]
async fn usermode_prepare_chrome(app: AppHandle) -> Result<(), String> {
    let state = app.state::<Store>();
    {
        let mut state = state.lock().map_err(|e| e.to_string())?;
        if !state.can_change_profile() {
            return Err("隔离会话或首用检查正在进行".into());
        }
        state.phase = Phase::Preparing;
        state.detail = None;
    }
    let result = preflight().await;
    let mut state = state.lock().map_err(|e| e.to_string())?;
    if state.phase != Phase::Preparing {
        return Ok(());
    }
    match result {
        Ok((runner, preflight)) => {
            state.detail = Some(format!("隔离资料保留在 {}", preflight.profile_path));
            if preflight.needs_initial_sign_in {
                state.phase = Phase::Confirm(runner);
            } else {
                spawn_supervisor(&app, &mut state, runner);
            }
            Ok(())
        }
        Err(error) => {
            state.phase = Phase::Refused;
            let error = format!("启动前检查失败：{error}");
            state.detail = Some(error.clone());
            Err(error)
        }
    }
}

async fn run_recovery(
    path: &Path,
    run: Option<&SupervisedRun>,
    allow_uninitialized: bool,
    limit: Duration,
) -> io::Result<String> {
    let first_use = run.is_none() && allow_uninitialized;
    let mut command = configure_runner(path);
    command.arg("--recover-chrome-profile");
    if let Some(run) = run {
        command.arg(run.to_string());
    } else if first_use {
        command.arg("--allow-uninitialized");
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()?;
    let mut stdout = child.stdout.take().expect("configured stdout pipe");
    let mut stderr = child.stderr.take().expect("configured stderr pipe");
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let completed = timeout(limit, async {
        tokio::try_join!(
            child.wait(),
            stdout.read_to_end(&mut out),
            stderr.read_to_end(&mut err)
        )
    })
    .await;
    let status = match completed {
        Ok(result) => result?.0,
        Err(_) => {
            // Only a reaped checker can grant eligibility to start a fresh scan.
            if child.try_wait()?.is_none() {
                child.kill().await?;
            }
            let error = io::Error::new(io::ErrorKind::TimedOut, "占用检查超时，检查进程已退出");
            return Err(if first_use {
                io::Error::other(IncompleteFirstUseScan(error))
            } else {
                error
            });
        }
    };
    if !status.success() {
        let error = io::Error::other(String::from_utf8_lossy(&err).trim().to_owned());
        if first_use && status.code() == Some(i32::from(IncompleteFirstUseScan::EXIT_CODE)) {
            return Err(io::Error::other(IncompleteFirstUseScan(error)));
        }
        return Err(error);
    }
    Ok(String::from_utf8_lossy(&out).trim().to_owned())
}

#[tauri::command]
async fn usermode_recover_chrome(app: AppHandle) -> Result<(), String> {
    let store = app.state::<Store>();
    let (run, allow_uninitialized) = {
        let mut state = store.lock().map_err(|e| e.to_string())?;
        let run = state.begin_recovery().map_err(|e| e.to_string())?;
        (run, state.phase == Phase::CheckingFirstUse)
    };
    let result: io::Result<String> = async {
        let path = verified_runner().await?;
        run_recovery(&path, run.as_ref(), allow_uninitialized, WAIT_FOR_EXIT).await
    }
    .await;
    let exit = store
        .lock()
        .map_err(|e| e.to_string())?
        .finish_recovery(&result);
    if exit {
        app.exit(0);
    } else if result.is_err() {
        display(&app);
    }
    result.map(|_| ()).map_err(|error| error.to_string())
}

#[tauri::command]
fn usermode_confirm_chrome(app: AppHandle) -> Result<(), String> {
    let state = app.state::<Store>();
    let mut state = state.lock().map_err(|e| e.to_string())?;
    let Phase::Confirm(runner) = &state.phase else {
        return Err("首用确认已失效".into());
    };
    let runner = runner.clone();
    spawn_supervisor(&app, &mut state, runner);
    Ok(())
}

#[tauri::command]
fn usermode_cancel_chrome(state: State<'_, Store>) -> Result<(), String> {
    let mut state = state.lock().map_err(|e| e.to_string())?;
    if matches!(state.phase, Phase::Confirm(_)) {
        state.phase = Phase::Idle;
    }
    Ok(())
}

#[tauri::command]
async fn usermode_daily_chrome() -> Result<(), String> {
    let status = Command::new("/usr/bin/open")
        .args(["-a", NORMAL_CHROME])
        .stdin(Stdio::null())
        .status()
        .await
        .map_err(|e| e.to_string())?;
    if !status.success() {
        return Err("无法打开日常 Chrome。请确认 Google Chrome 已安装。".into());
    }
    Ok(())
}

#[tauri::command]
async fn usermode_import_credential(bytes: Vec<u8>) -> Result<(), String> {
    let bytes = zeroize::Zeroizing::new(bytes);
    if bytes.is_empty() || bytes.len() > 48 * 1024 {
        return Err("请选择有效的签名凭据文件".into());
    }
    let path = verified_runner().await.map_err(|e| e.to_string())?;
    let mut child = configure_runner(&path)
        .arg("--import-teamkey-stdin")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| e.to_string())?;
    let result: io::Result<()> = timeout(Duration::from_secs(5), async {
        let mut input = child
            .stdin
            .take()
            .ok_or_else(|| io::Error::other("凭据输入管道不可用"))?;
        input.write_all(&bytes).await?;
        drop(input);
        if !child.wait().await?.success() {
            return Err(io::Error::other("凭据校验失败或已有凭据"));
        }
        Ok(())
    })
    .await
    .map_err(|_| "凭据导入超时".to_owned())?;
    result.map_err(|error| error.to_string())
}

#[tauri::command]
fn usermode_stop_chrome(state: State<'_, Store>) -> Result<(), String> {
    let mut state = state.lock().map_err(|e| e.to_string())?;
    request_stop(&mut state);
    Ok(())
}

fn request_stop(state: &mut Model) {
    if let Some(stop) = state.stop.take() {
        state.begin_stopping();
        let _ = stop.send(());
    }
}

#[tauri::command]
async fn usermode_reset_profile(app: AppHandle) -> Result<(), String> {
    let state = app.state::<Store>();
    {
        let mut state = state.lock().map_err(|e| e.to_string())?;
        if !state.can_change_profile() {
            return Err("隔离会话尚未证实关闭".into());
        }
        state.phase = Phase::Resetting;
    }
    let result: io::Result<()> = async {
        let runner = verified_runner().await?;
        let status = configure_runner(&runner)
            .arg("--reset-chrome-profile")
            .status()
            .await?;
        if !status.success() {
            return Err(io::Error::other("无法核实无占用、资料归属或重置结果"));
        }
        Ok(())
    }
    .await;
    let mut state = state.lock().map_err(|e| e.to_string())?;
    state.phase = Phase::Idle;
    state.detail = Some(match &result {
        Ok(()) => "已重置隔离资料。首次需要重新登录一次，之后保持登录。".into(),
        Err(error) => error.to_string(),
    });
    if result.is_ok() && state.consume_quit() {
        drop(state);
        app.exit(0);
    }
    result.map_err(|error| error.to_string())
}

fn utc_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

fn spawn_supervisor(app: &AppHandle, state: &mut Model, path: PathBuf) {
    let (send, recv) = oneshot::channel();
    let generation = state.begin_supervisor(send);
    let run_id = hex::encode(rand::random::<[u8; 16]>());
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let mut expected = None;
        let result = supervise(&app, path, &run_id, generation, recv, &mut expected).await;
        let (phase, detail) =
            result.unwrap_or_else(|error| (Phase::Unconfirmed, error.to_string()));
        let state = app.state::<Store>();
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        if state.finish_supervisor(generation, phase, detail, expected) {
            drop(state);
            app.exit(0);
        }
    });
}

fn terminate(child: &Child, identity: ProcessIdentity, uid: u32) -> io::Result<()> {
    if child.id() != Some(identity.pid) || process_identity(identity.pid, uid)? != Some(identity) {
        return Err(io::Error::other("user-connect 进程身份已变化"));
    }
    if unsafe { libc::kill(identity.pid as libc::pid_t, libc::SIGTERM) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

async fn check_closed(runner: &Path, run: &SupervisedRun) -> bool {
    matches!(
        timeout(WAIT_FOR_EXIT,
            configure_runner(runner).arg("--verify-closed-run").arg(run.to_string()).kill_on_drop(true).status()
        ).await, Ok(Ok(status)) if status.success()
    )
}

async fn supervise(
    app: &AppHandle,
    path: PathBuf,
    run_id: &str,
    generation: u64,
    mut stop: oneshot::Receiver<()>,
    expected: &mut Option<SupervisedRun>,
) -> io::Result<(Phase, String)> {
    let mut child = match configure_runner(&path)
        .args(["--launch-chrome", "--session-run-id", run_id])
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            return Ok((
                Phase::Unconfirmed,
                format!("无法确认会话运行器是否已启动：{error}"),
            ))
        }
    };
    let uid = unsafe { libc::geteuid() };
    let pid = child
        .id()
        .ok_or_else(|| io::Error::other("会话进程句柄已失效"))?;
    let identity = match process_identity(pid, uid) {
        Ok(Some(identity)) => identity,
        _ => {
            drop(child.stdout.take());
            let _ = child.wait().await;
            return Ok((Phase::Unconfirmed, "会话进程身份未证实".into()));
        }
    };
    let run = SupervisedRun {
        run_id: run_id.into(),
        runner: identity,
    };
    *expected = Some(run.clone());
    let pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("会话状态管道缺失"))?;
    let mut reader = BufReader::new(pipe);
    let mut observation = Observation::new(run_id.to_owned(), identity, Entry::Chrome)?;
    let mut stop_seen = false;
    let mut stop_deadline = None;
    let mut terminal = None;
    let mut line = Vec::with_capacity(512);
    let mut freshness = Instant::now() + STALE_AFTER;
    let mut target = None;
    let store = app.state::<Store>();
    loop {
        let limit = stop_deadline.map_or(freshness, |stop: Instant| stop.min(freshness));
        let proof_deadline = store
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .chrome_deadline();
        let max = (MAX_FRAME_BYTES - line.len()) as u64;
        let mut bounded = (&mut reader).take(max);
        tokio::select! {
            _ = &mut stop, if !stop_seen => {
                stop_seen = true;
                stop_deadline = Some(Instant::now() + WAIT_FOR_EXIT);
                let _ = terminate(&child, identity, uid);
                continue;
            }
            _ = tokio::time::sleep_until(limit) => {
                observation.interrupt();
                break;
            }
            _ = async { expire_stream_proof(&store, generation, proof_deadline.unwrap()).await },
                if proof_deadline.is_some() =>
            {
                continue;
            }
            result = bounded.read_until(b'\n', &mut line) => {
                match result {
                    Ok(0) if line.is_empty() && observation.is_finished() => break,
                    Ok(_) if line.last() == Some(&b'\n') => (),
                    _ => {
                        observation.interrupt();
                        break;
                    }
                }
            }
        }
        let frame = Frame::decode(&line).and_then(|frame| observation.accept(frame));
        line.clear();
        freshness = Instant::now() + STALE_AFTER;
        let Ok(event) = frame else {
            observation.interrupt();
            break;
        };
        let mut state = store.lock().unwrap_or_else(|e| e.into_inner());
        if !state.owns_supervisor(generation) {
            observation.interrupt();
            break;
        }
        match event {
            Event::ProofVerified {
                round,
                expires_at_ms,
                expires_at_uptime_ns,
            } => {
                let mono_now = Instant::now();
                let remaining = shared_types::managed_session::macos::uptime_ns()
                    .map(|uptime| Duration::from_nanos(expires_at_uptime_ns.saturating_sub(uptime)))
                    .unwrap_or_default();
                state.record_chrome_proof(round, expires_at_ms, utc_ms(), mono_now, remaining);
            }
            Event::ProofLost => state.revoke_chrome_proof(),
            Event::TargetCreated { process, .. } => {
                target = Some(process);
                if state.phase != Phase::Stopping {
                    state.phase = Phase::Created;
                }
            }
            Event::TargetReleased if state.phase != Phase::Stopping => {
                state.phase = Phase::Released
            }
            Event::TargetHeld if state.phase != Phase::Stopping => state.phase = Phase::Held,
            Event::Stopping => {
                stop_deadline.get_or_insert_with(|| Instant::now() + WAIT_FOR_EXIT);
                state.begin_stopping();
            }
            Event::Finished {
                creation,
                cleanup,
                reason,
                ..
            } => {
                terminal = Some((creation, cleanup, reason));
            }
            _ => (),
        }
        state.expire_chrome_proof(utc_ms(), Instant::now());
    }
    drop(reader);
    revoke_stream_proof(&app.state::<Store>(), generation);
    if !observation.is_finished() && !stop_seen {
        let _ = terminate(&child, identity, uid);
    }
    // Continued heartbeats are liveness evidence. They cannot extend a
    // cleanup already underway or the UI's deadline for reporting uncertainty.
    let deadline = stop_deadline.unwrap_or_else(|| Instant::now() + WAIT_FOR_EXIT);
    let reaped = matches!(timeout_at(deadline, child.wait()).await, Ok(Ok(_)));
    if !reaped {
        {
            let state = app.state::<Store>();
            let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
            if state.owns_supervisor(generation) {
                state.phase = Phase::Unconfirmed;
                state.detail = Some("等待会话退出超时，仍持有进程句柄。".into());
            }
        }
        let _ = child.wait().await;
    }
    let target_gone = target
        .is_none_or(|id| process_identity(id.pid, uid).is_ok_and(|observed| observed != Some(id)));
    let mut outcome = match observation.records() {
        (Creation::Created, Delivery::Released) => "已创建并放行".to_owned(),
        (Creation::Created, Delivery::Withheld) => "已创建，未放行".to_owned(),
        (Creation::Created, _) => "已创建，放行未证实".to_owned(),
        _ => "创建未证实".to_owned(),
    };
    if let Some((creation, cleanup, reason)) = terminal {
        if reaped
            && target_gone
            && observation.is_finished()
            && cleanup == Cleanup::Confirmed
            && check_closed(&path, &run).await
        {
            if creation == Creation::Absent {
                outcome = "启动被拒绝，目标未创建".into();
            }
            return Ok((
                if creation == Creation::Absent {
                    Phase::Refused
                } else {
                    Phase::Finished
                },
                format!("{outcome}。会话已关闭（{reason}）。"),
            ));
        }
    }
    Ok((Phase::Unconfirmed, format!("{outcome}。关闭未证实。")))
}

fn quit(app: &AppHandle) {
    let store = app.state::<Store>();
    let mut state = store.lock().unwrap_or_else(|e| e.into_inner());
    if state.exit_ready {
        return;
    }
    let exit = state.request_quit();
    drop(state);
    if exit {
        app.exit(0);
    } else {
        display(app);
    }
}

pub fn run() {
    let context = tauri::generate_context!("usermode/tauri.conf.json");
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--print-embedded-frontend"))
    {
        use base64::{engine::general_purpose::STANDARD, Engine as _};
        let assets = context.assets();
        let files: std::collections::BTreeMap<_, _> = assets
            .iter()
            .map(|(name, _)| {
                let contents = assets.get(&name.as_ref().into()).expect("embedded asset");
                (name.into_owned(), STANDARD.encode(contents))
            })
            .collect();
        println!(
            "CLAUDE_GUARD_EMBEDDED_FRONTEND_V1\n{}",
            serde_json::to_string(&files).expect("serialize embedded assets")
        );
        return;
    }
    tauri::Builder::default()
        .manage(Store::default())
        .setup(|app| {
            let show = MenuItem::with_id(app, SHOW, "显示主窗口", true, None::<&str>)?;
            let managed =
                MenuItem::with_id(app, MANAGED, "打开 Claude 专用窗口", true, None::<&str>)?;
            let daily = MenuItem::with_id(
                app,
                DAILY,
                "打开日常 Chrome（不受保护）",
                true,
                None::<&str>,
            )?;
            let quit_item = MenuItem::with_id(app, QUIT, "退出 Claude Guard", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show, &managed, &daily, &quit_item])?;
            let mut tray = TrayIconBuilder::with_id("claude-guard-usermode")
                .menu(&menu)
                .tooltip("Claude Guard");
            if let Some(icon) = app.default_window_icon() {
                tray = tray.icon(icon.clone());
            }
            let tray = tray
                .on_menu_event(|app, event| match event.id().as_ref() {
                    SHOW => display(app),
                    MANAGED => {
                        display(app);
                        tauri::async_runtime::spawn(usermode_prepare_chrome(app.clone()));
                    }
                    DAILY => {
                        let app = app.clone();
                        tauri::async_runtime::spawn(async move {
                            if let Err(error) = usermode_daily_chrome().await {
                                let state = app.state::<Store>();
                                state.lock().unwrap_or_else(|e| e.into_inner()).detail =
                                    Some(error);
                                display(&app);
                            }
                        });
                    }
                    QUIT => quit(app),
                    _ => (),
                })
                .build(app)?;
            app.state::<Store>()
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .tray = Some(tray);
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                api.prevent_close();
                let _ = window.hide();
            }
        })
        .invoke_handler(tauri::generate_handler![
            usermode_snapshot,
            usermode_prepare_chrome,
            usermode_confirm_chrome,
            usermode_cancel_chrome,
            usermode_daily_chrome,
            usermode_import_credential,
            usermode_stop_chrome,
            usermode_reset_profile,
            usermode_recover_chrome,
        ])
        .build(context)
        .expect("error while building user-mode UI")
        .run(|app, event| {
            if let tauri::RunEvent::ExitRequested { api, .. } = event {
                let state = app.state::<Store>();
                let ready = state.lock().unwrap_or_else(|e| e.into_inner()).exit_ready;
                if !ready {
                    api.prevent_exit();
                    quit(app);
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cli_entry(deadline: Option<i64>) -> shared_types::entry_status::EntryStatus {
        shared_types::entry_status::EntryStatus {
            entry: "cli".into(),
            generation: "a".repeat(32),
            round: 0,
            observed_at_ms: None,
            outcome: if deadline.is_some() {
                "matched"
            } else {
                "pending"
            }
            .into(),
            last_success_ms: None,
            expires_ms: deadline,
            remaining_ms: deadline.map(|_| 15000),
            matched_round: deadline.map(|_| 1),
            valid: deadline.is_some(),
            baseline: false,
        }
    }

    #[test]
    fn cli_after_wall_clock_rollback_uses_remaining_gate_lifetime() {
        let mut entry = cli_entry(Some(16000));
        entry.remaining_ms = Some(14000);
        let (indicator, deadline, proof) = cli_indicator(std::slice::from_ref(&entry), -9000);
        assert_eq!(indicator.light, Light::Green);
        assert_eq!(deadline, Some(5000));
        assert_eq!(proof, Some(format!("{}:1", entry.generation)));
        entry.remaining_ms = None;
        assert_eq!(cli_indicator(&[entry], -9000).0.light, Light::Red);
    }

    #[test]
    fn indicators_require_live_evidence_for_their_own_entry() {
        let mut model = Model {
            phase: Phase::Created,
            ..Model::default()
        };
        let now = Instant::now();
        model.record_chrome_proof(1, 110, 100, now, Duration::from_secs(15));
        assert_eq!(model.snapshot(&[], 100, now).chrome.light, Light::Yellow);
        model.phase = Phase::Released;
        let mut entry = cli_entry(None);
        let snapshot = model.snapshot(&[entry.clone()], 100, now);
        assert_eq!(
            (snapshot.chrome.light, snapshot.cli.light),
            (Light::Green, Light::Yellow)
        );
        entry.outcome = "wrong_exit".into();
        assert_eq!(cli_indicator(&[entry.clone()], 100).0.light, Light::Red);
        entry.baseline = true;
        assert_eq!(cli_indicator(&[entry], 100).0.light, Light::Gray);
        let snapshot = model.snapshot(&[cli_entry(Some(120))], 110, now);
        assert_eq!(
            (snapshot.chrome.light, snapshot.cli.light),
            (Light::Red, Light::Green)
        );
        model.phase = Phase::Refused;
        assert_eq!(model.snapshot(&[], 110, now).chrome.light, Light::Red);
    }

    #[tokio::test]
    async fn chrome_proof_expires_between_frames_without_a_snapshot_request() {
        let now = utc_ms();
        let proof =
            ProofExpiry::new(now + 20, now, Instant::now(), Duration::from_secs(15)).unwrap();
        let store = Store::new(Model {
            supervising: true,
            phase: Phase::Released,
            chrome_proof: Some(proof),
            ..Model::default()
        });
        expire_stream_proof(&store, 0, proof).await;
        let model = store.lock().unwrap();
        assert!(model.phase == Phase::Unverified);
        assert!(model.chrome_proof.is_none());
    }

    #[test]
    fn timeout_holds_generation_until_return_and_late_completion_is_ignored() {
        let mut model = Model::default();
        let (stop, _rx) = oneshot::channel();
        let old = model.begin_supervisor(stop);
        request_stop(&mut model);
        model.phase = Phase::Unconfirmed;
        assert!(model.stop.is_none());
        assert!(!model.snapshot(&[], utc_ms(), Instant::now()).can_recover);
        assert!(model.begin_recovery().is_err());
        assert!(!model.finish_supervisor(
            old,
            Phase::Unconfirmed,
            "旧会话已返回".into(),
            Some(SupervisedRun {
                run_id: "a".repeat(32),
                runner: ProcessIdentity {
                    pid: 2,
                    started_seconds: 1,
                    started_microseconds: 1
                }
            })
        ));
        model.begin_recovery().unwrap();
        assert!(model.phase == Phase::Recovering);
        assert!(!model.finish_supervisor(old, Phase::Finished, "迟到".into(), None));
        assert!(model.phase == Phase::Recovering);
        assert!(!model.finish_recovery(&Ok("已恢复".into())));
        let (stop, mut rx) = oneshot::channel();
        let new = model.begin_supervisor(stop);
        assert!(model.owns_supervisor(new) && !model.owns_supervisor(old));
        assert!(!model.finish_supervisor(old, Phase::Unconfirmed, "迟到".into(), None));
        assert!(model.phase == Phase::Connecting);
        request_stop(&mut model);
        assert!(rx.try_recv().is_ok());
    }

    #[tokio::test]
    async fn outer_timeout_reaps_checker_before_first_use_retry_and_keeps_known_run_strict() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let script = temp.path().join("checker");
        let pid_file = script.with_extension("pid");
        std::fs::write(
            &script,
            r#"#!/bin/sh
echo "$$" > "$0.pid"
if [ ! -f "$0.ready" ]; then exec /bin/sleep 30; fi
[ "$1" = "--recover-chrome-profile" ] && [ "$2" = "--allow-uninitialized" ] || exit 1
echo checked
"#,
        )
        .unwrap();
        std::fs::set_permissions(&script, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mut model = Model::default();
        model.begin_recovery().unwrap();
        assert!(!model.request_quit());
        let result = run_recovery(
            &script,
            None,
            model.phase == Phase::CheckingFirstUse,
            Duration::from_millis(250),
        )
        .await;
        assert!(IncompleteFirstUseScan::is_reported_by(
            result.as_ref().unwrap_err()
        ));
        let pid = std::fs::read_to_string(pid_file)
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(
            unsafe { libc::waitpid(pid, std::ptr::null_mut(), libc::WNOHANG) },
            -1
        );
        assert_eq!(
            io::Error::last_os_error().raw_os_error(),
            Some(libc::ECHILD)
        );
        assert!(!model.finish_recovery(&result));
        let run = SupervisedRun {
            run_id: "a".repeat(32),
            runner: ProcessIdentity {
                pid: 5,
                started_seconds: 6,
                started_microseconds: 7,
            },
        };
        let error = run_recovery(&script, Some(&run), true, Duration::from_millis(250))
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
        model.begin_recovery().unwrap();
        std::fs::write(script.with_extension("ready"), "").unwrap();
        let retry = run_recovery(
            &script,
            None,
            model.phase == Phase::CheckingFirstUse,
            WAIT_FOR_EXIT,
        )
        .await;
        assert_eq!(retry.as_deref().unwrap(), "checked");
        assert!(model.finish_recovery(&retry));
        assert!(!model.consume_quit());
    }

    #[test]
    fn first_use_retry_after_scan_error_completes_pending_quit_once() {
        let mut model = Model::default();
        model.begin_recovery().unwrap();
        assert!(model.phase == Phase::CheckingFirstUse);
        assert!(
            !model.finish_recovery(&Err(io::Error::other(IncompleteFirstUseScan(
                io::Error::other("Chrome 参数读取失败")
            ))))
        );
        assert!(!model.request_quit());
        model.begin_recovery().unwrap();
        assert!(model.phase == Phase::CheckingFirstUse);
        assert!(!model.exit_ready);
        assert!(model.finish_recovery(&Ok("重新核验无目录、无遗留会话".into())));
        assert!(!model.wants_quit && model.exit_ready);
        assert!(model.begin_recovery().is_err());
    }

    #[test]
    fn occupied_or_unreadable_first_use_retry_keeps_quit_pending() {
        let mut model = Model::default();
        for reason in ["读取失败", "仍有隔离 Chrome", "进程清单不完整"] {
            model.begin_recovery().unwrap();
            assert!(model.phase == Phase::CheckingFirstUse);
            assert!(
                !model.finish_recovery(&Err(io::Error::other(IncompleteFirstUseScan(
                    io::Error::other(reason)
                ))))
            );
            assert!(!model.request_quit());
            let view = model.snapshot(&[], utc_ms(), Instant::now());
            assert!(view.can_recover && !view.can_start && !model.exit_ready);
            assert!(view.detail.unwrap().contains(reason));
        }
    }

    #[test]
    fn proof_snapshot_expires_at_the_boundary_and_cannot_recover_from_clock_rollback() {
        let start = Instant::now();
        let proof = ProofExpiry::new(1040, 1000, start, Duration::from_secs(15)).unwrap();
        let mut model = Model {
            phase: Phase::Released,
            chrome_proof: Some(proof),
            ..Model::default()
        };
        let last_valid = model.snapshot(
            &[cli_entry(Some(1040))],
            1039,
            start + Duration::from_millis(39),
        );
        assert_eq!(last_valid.chrome.label, "已验证");
        assert_eq!(last_valid.chrome_expires_at_ms, Some(1040));
        assert_eq!(last_valid.cli_expires_at_ms, Some(1040));
        let expired = model.snapshot(&[cli_entry(Some(1040))], 1040, proof.monotonic);
        assert_eq!(
            (expired.chrome.label, expired.cli.label),
            ("未验证", "未验证")
        );
        assert_eq!(
            (expired.chrome_expires_at_ms, expired.cli_expires_at_ms),
            (None, None)
        );
        assert_eq!(
            model.snapshot(&[], 1039, proof.monotonic).chrome.label,
            "未验证"
        );
        model.phase = Phase::Released;
        model.chrome_proof = Some(proof);
        assert_eq!(
            model.snapshot(&[], 900, proof.monotonic).chrome.label,
            "未验证"
        );
    }

    #[test]
    fn late_first_chrome_frame_uses_the_source_deadline_across_wall_clock_rollback() {
        let start = Instant::now();
        let mut model = Model {
            phase: Phase::Released,
            ..Default::default()
        };
        let first = start + Duration::from_secs(1);
        model.record_chrome_proof(1, 115000, 90000, first, Duration::from_secs(14));
        assert_eq!(
            model.snapshot(&[], 90000, first).chrome_expires_at_ms,
            Some(104000)
        );
        let expired = start + Duration::from_secs(15);
        assert_eq!(
            model.snapshot(&[], 104000, expired).chrome.light,
            Light::Red
        );
        model.record_chrome_proof(2, 130000, 104000, expired, Duration::ZERO);
        assert_eq!(
            model.snapshot(&[], 104000, expired).chrome.light,
            Light::Red
        );
        model.record_chrome_proof(3, 119000, 104000, expired, Duration::from_secs(15));
        assert_eq!(
            model.snapshot(&[], 104000, expired).chrome.light,
            Light::Green
        );
    }

    #[test]
    fn repeat_proof_does_not_extend_or_restore_the_original_monotonic_deadline() {
        let start = Instant::now();
        let mut model = Model {
            phase: Phase::Released,
            ..Model::default()
        };
        model.record_chrome_proof(7, 1040, 1000, start, Duration::from_secs(15));
        let after_rollback = start + Duration::from_millis(20);
        model.record_chrome_proof(7, 1040, 880, after_rollback, Duration::from_secs(15));
        assert_eq!(
            model.chrome_deadline().unwrap().monotonic,
            start + Duration::from_millis(40)
        );
        let deadline = start + Duration::from_millis(40);
        assert_eq!(model.snapshot(&[], 900, deadline).chrome.label, "未验证");
        model.record_chrome_proof(7, 1040, 900, deadline, Duration::from_secs(15));
        assert_eq!(model.snapshot(&[], 900, deadline).chrome.label, "未验证");
        model.record_chrome_proof(9, 950, 900, deadline, Duration::from_secs(15));
        assert_eq!(model.snapshot(&[], 900, deadline).chrome.label, "已验证");
        model.begin_stopping();
        model.record_chrome_proof(10, 960, 901, deadline, Duration::from_secs(15));
        assert!(model.chrome_proof.is_none());
        assert_eq!(model.snapshot(&[], 901, deadline).chrome.label, "正在结束");
    }

    #[test]
    fn successful_recovery_consumes_quit_once_and_blocks_new_work() {
        let mut model = Model {
            phase: Phase::Recovering,
            wants_quit: true,
            ..Model::default()
        };
        let recovered = Ok("已恢复".into());
        assert!(model.finish_recovery(&recovered));
        assert!(model.exit_ready && !model.wants_quit);
        assert!(!model.can_change_profile() && !model.can_recover());
        assert!(!model.finish_recovery(&recovered));
    }

    #[test]
    fn early_refusal_recovery_allows_a_retry_or_one_pending_exit() {
        let run = SupervisedRun {
            run_id: "e".repeat(32),
            runner: ProcessIdentity {
                pid: 20,
                started_seconds: 100,
                started_microseconds: 3,
            },
        };
        let recovered = Ok("本轮会话已确认关闭".into());
        for wants_quit in [false, true] {
            let mut model = Model {
                phase: Phase::Unconfirmed,
                unconfirmed_run: Some(run.clone()),
                wants_quit,
                ..Model::default()
            };
            assert_eq!(model.begin_recovery().unwrap(), Some(run.clone()));
            assert_eq!(model.finish_recovery(&recovered), wants_quit);
            assert!(!model.wants_quit);
            assert!(model.unconfirmed_run.is_none());
            assert_eq!(model.can_change_profile(), !wants_quit);
            assert!(!model.finish_recovery(&recovered));
        }
    }

    #[test]
    fn failed_recovery_keeps_window_recoverable_and_quit_waiting() {
        let run = SupervisedRun {
            run_id: "a".repeat(32),
            runner: ProcessIdentity {
                pid: 20,
                started_seconds: 100,
                started_microseconds: 3,
            },
        };
        let mut model = Model {
            phase: Phase::Unconfirmed,
            unconfirmed_run: Some(run.clone()),
            wants_quit: true,
            ..Model::default()
        };
        assert_eq!(model.begin_recovery().unwrap().as_ref(), Some(&run));
        assert!(!model.finish_recovery(&Err(io::Error::other("会话资料目录不可见"))));
        let view = model.snapshot(&[], utc_ms(), Instant::now());
        assert!(view.can_recover && !view.can_start && !model.exit_ready);
        assert!(view.detail.unwrap().contains("退出仍在等待关闭确认"));
        assert!(model.wants_quit);
        assert_eq!(model.begin_recovery().unwrap().as_ref(), Some(&run));
        assert!(model.finish_recovery(&Ok("已恢复".into())));
        assert!(!model.wants_quit);
        assert!(model.unconfirmed_run.is_none());
    }

    #[test]
    fn missing_supervisor_process_identity_cannot_be_recovered_as_a_generic_scan() {
        let mut model = Model {
            phase: Phase::Unconfirmed,
            wants_quit: true,
            unidentified_runner: true,
            ..Model::default()
        };
        assert!(model.begin_recovery().is_err());
        assert!(model.wants_quit && !model.exit_ready);
    }

    #[tokio::test]
    async fn interrupted_stream_loses_proof_before_waiting_for_live_child() {
        let store = Store::new(Model {
            supervising: true,
            phase: Phase::Released,
            ..Model::default()
        });
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        revoke_stream_proof(&store, 0);
        assert!(timeout(Duration::from_millis(20), child.wait())
            .await
            .is_err());
        assert_eq!(
            store
                .lock()
                .unwrap()
                .snapshot(&[], utc_ms(), Instant::now())
                .chrome
                .label,
            "未验证"
        );
        child.kill().await.unwrap();
    }
}
