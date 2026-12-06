use serde::{Deserialize, Serialize};
use shared_types::managed_session::{
    bundle::Bundle, macos::process_identity, Cleanup, Creation, Delivery, Entry, Event, Frame,
    IncompleteFirstUseScan, Observation, ProcessIdentity, MAX_FRAME_BYTES, STALE_AFTER,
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
    tray: Option<TrayIcon>,
    supervisor_generation: u64,
    supervisor_running: bool,
    wants_quit: bool,
    exit_ready: bool,
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    Preparing,
    Resetting,
    Recovering,
    CheckingFirstUse,
    FirstUseUnconfirmed,
    Confirm(PathBuf),
    Connecting,
    Created,
    Released,
    Unverified,
    Held,
    Stopping,
    Finished,
    Unconfirmed,
}

#[derive(Serialize)]
struct Snapshot {
    chrome: &'static str,
    cli: &'static str,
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
            && !self.supervisor_running
            && matches!(self.phase, Phase::Idle | Phase::Finished)
    }

    fn can_recover(&self) -> bool {
        !self.exit_ready
            && !self.supervisor_running
            && (self.can_change_profile()
                || matches!(self.phase, Phase::Unconfirmed | Phase::FirstUseUnconfirmed))
    }

    fn begin_recovery(&mut self) -> Result<bool, String> {
        if !self.can_recover() {
            return Err("会话正在运行或资料操作尚未结束".into());
        }
        let allow_uninitialized = self.supervisor_generation == 0
            && matches!(self.phase, Phase::Idle | Phase::FirstUseUnconfirmed);
        self.phase = if allow_uninitialized {
            Phase::CheckingFirstUse
        } else {
            Phase::Recovering
        };
        Ok(allow_uninitialized)
    }

    fn begin_supervisor(&mut self, stop: oneshot::Sender<()>) -> u64 {
        self.supervisor_generation += 1;
        self.supervisor_running = true;
        self.phase = Phase::Connecting;
        self.stop = Some(stop);
        self.supervisor_generation
    }

    fn owns_supervisor(&self, generation: u64) -> bool {
        self.supervisor_running && self.supervisor_generation == generation
    }

    fn finish_supervisor(&mut self, generation: u64, phase: Phase, detail: String) -> bool {
        if !self.owns_supervisor(generation) {
            return false;
        }
        self.phase = phase;
        self.detail = Some(detail);
        self.stop = None;
        self.supervisor_running = false;
        if self.phase == Phase::Finished && std::mem::take(&mut self.wants_quit) {
            self.exit_ready = true;
            return true;
        }
        false
    }

    fn request_quit(&mut self) -> bool {
        if matches!(
            self.phase,
            Phase::Idle | Phase::Finished | Phase::Preparing | Phase::Confirm(_)
        ) {
            self.exit_ready = true;
            return true;
        }
        self.wants_quit = true;
        request_stop(self);
        false
    }

    fn finish_recovery(&mut self, result: &io::Result<String>) -> bool {
        match result {
            Ok(message) => {
                self.phase = Phase::Idle;
                self.detail = Some(message.clone());
                if std::mem::take(&mut self.wants_quit) {
                    self.exit_ready = true;
                    return true;
                }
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
            }
        }
        false
    }

    fn snapshot(&self, cli: &'static str) -> Snapshot {
        let chrome = match self.phase {
            Phase::Idle => "未启动",
            Phase::Preparing | Phase::Confirm(_) => "首用检查",
            Phase::Recovering | Phase::CheckingFirstUse => "正在检查占用",
            Phase::FirstUseUnconfirmed => "首次占用检查未完成",
            Phase::Resetting => "正在重置",
            Phase::Connecting => "等待本代证明",
            Phase::Created => "已创建，待放行",
            Phase::Released => "已验证",
            Phase::Unverified => "未验证",
            Phase::Held => "已创建，未放行",
            Phase::Stopping => "正在结束",
            Phase::Finished => "已关闭",
            Phase::Unconfirmed => "关闭未证实",
        };
        Snapshot {
            chrome,
            cli,
            detail: self.detail.clone(),
            confirm_first: matches!(self.phase, Phase::Confirm(_)),
            can_reset: self.can_change_profile(),
            can_recover: self.can_recover(),
            can_start: self.can_change_profile(),
            can_stop: self.stop.is_some(),
        }
    }
}

type Store = Mutex<Model>;

#[tauri::command]
async fn usermode_snapshot(state: State<'_, Store>) -> Result<Snapshot, String> {
    let now = utc_ms();
    let cli = if crate::entry_observation::sessions()
        .await
        .iter()
        .any(|entry| {
            entry.entry == "cli"
                && entry.valid
                && !entry.baseline
                && entry.expires_ms.is_some_and(|expiry| expiry > now)
        }) {
        "已验证"
    } else {
        "未验证"
    };
    Ok(state.lock().map_err(|e| e.to_string())?.snapshot(cli))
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
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .output(),
    )
    .await??;
    if !output.status.success() || output.stdout.len() > MAX_FRAME_BYTES {
        return Err(io::Error::other(format!(
            "{}。可点「重新检查占用」，登录资料将保留。",
            String::from_utf8_lossy(&output.stderr).trim()
        )));
    }
    Ok((runner, serde_json::from_slice(&output.stdout)?))
}

#[tauri::command]
async fn usermode_recover_chrome(app: AppHandle) -> Result<(), String> {
    let store = app.state::<Store>();
    let allow_uninitialized = store.lock().map_err(|e| e.to_string())?.begin_recovery()?;
    let result: io::Result<String> = async {
        let path = verified_runner().await?;
        let mut command = configure_runner(&path);
        command.arg("--recover-chrome-profile");
        if allow_uninitialized {
            command.arg("--allow-uninitialized");
        }
        let output = timeout(
            WAIT_FOR_EXIT,
            command
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        if !output.status.success() {
            let error = io::Error::other(String::from_utf8_lossy(&output.stderr).trim().to_owned());
            if allow_uninitialized
                && output.status.code() == Some(i32::from(IncompleteFirstUseScan::EXIT_CODE))
            {
                return Err(io::Error::other(IncompleteFirstUseScan(error)));
            }
            return Err(error);
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
    .await;
    let exit = store
        .lock()
        .map_err(|e| e.to_string())?
        .finish_recovery(&result);
    if exit {
        app.exit(0);
    }
    result.map(|_| ()).map_err(|e| e.to_string())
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
            state.phase = Phase::Idle;
            let error = format!("启动前检查失败：{error}");
            state.detail = Some(error.clone());
            Err(error)
        }
    }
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
        state.phase = Phase::Stopping;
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
    if state.wants_quit && result.is_ok() {
        state.exit_ready = true;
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
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = supervise(&app, path, recv, generation).await;
        let (phase, detail) =
            result.unwrap_or_else(|error| (Phase::Unconfirmed, error.to_string()));
        let state = app.state::<Store>();
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        if state.finish_supervisor(generation, phase, detail) {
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

async fn check_closed(runner: &Path, run_id: &str) -> bool {
    matches!(
        timeout(WAIT_FOR_EXIT,
            configure_runner(runner).args(["--verify-closed-run", run_id]).kill_on_drop(true).status()
        ).await, Ok(Ok(status)) if status.success()
    )
}

async fn supervise(
    app: &AppHandle,
    path: PathBuf,
    mut stop: oneshot::Receiver<()>,
    generation: u64,
) -> io::Result<(Phase, String)> {
    let run_id = hex::encode(rand::random::<[u8; 16]>());
    let mut child = match configure_runner(&path)
        .args(["--launch-chrome", "--session-run-id", &run_id])
        .stdout(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(error) => {
            return Ok((
                Phase::Finished,
                format!("无法启动会话运行器，未创建目标：{error}"),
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
    let pipe = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("会话状态管道缺失"))?;
    let mut reader = BufReader::new(pipe);
    let mut observation = Observation::new(run_id.clone(), identity, Entry::Chrome)?;
    let mut stop_seen = false;
    let mut stop_deadline = None;
    let mut terminal = None;
    let mut line = Vec::with_capacity(512);
    let mut freshness = Instant::now() + STALE_AFTER;
    let mut proof_expiry = None;
    let mut target = None;
    loop {
        let limit = stop_deadline.map_or(freshness, |stop: Instant| stop.min(freshness));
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
        let state = app.state::<Store>();
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        if !state.owns_supervisor(generation) {
            break;
        }
        match event {
            Event::ProofVerified { expires_at_ms, .. } => proof_expiry = Some(expires_at_ms),
            Event::ProofLost => proof_expiry = None,
            Event::TargetCreated { process, .. } => {
                target = Some(process);
                state.phase = Phase::Created;
            }
            Event::TargetReleased => state.phase = Phase::Released,
            Event::TargetHeld => state.phase = Phase::Held,
            Event::Stopping => {
                stop_deadline.get_or_insert_with(|| Instant::now() + WAIT_FOR_EXIT);
                state.phase = Phase::Stopping;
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
        if matches!(state.phase, Phase::Released | Phase::Unverified) {
            state.phase = if proof_expiry.is_some_and(|expiry| expiry > utc_ms()) {
                Phase::Released
            } else {
                Phase::Unverified
            };
        }
    }
    drop(reader);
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
            && check_closed(&path, &run_id).await
        {
            if creation == Creation::Absent {
                outcome = "启动被拒绝，目标未创建".into();
            }
            return Ok((
                Phase::Finished,
                format!("{outcome}。会话已关闭（{reason}）。"),
            ));
        }
    }
    Ok((
        Phase::Unconfirmed,
        format!("{outcome}。上一次会话未确认关闭，已保留登录资料。请点「重新检查占用」。"),
    ))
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

#[cfg(test)]
mod recovery_quit_tests {
    use super::*;

    #[test]
    fn timeout_holds_generation_until_return_and_late_completion_is_ignored() {
        let mut model = Model::default();
        let (stop, _rx) = oneshot::channel();
        let old = model.begin_supervisor(stop);
        request_stop(&mut model);
        model.phase = Phase::Unconfirmed;
        assert!(model.stop.is_none());
        assert!(!model.snapshot("空闲").can_recover);
        assert!(model.begin_recovery().is_err());
        assert!(!model.finish_supervisor(old, Phase::Unconfirmed, "旧会话已返回".into()));
        assert_eq!(model.begin_recovery(), Ok(false));
        assert!(!model.finish_supervisor(old, Phase::Finished, "迟到".into()));
        assert!(model.phase == Phase::Recovering);
        assert!(!model.finish_recovery(&Ok("已恢复".into())));
        let (stop, mut rx) = oneshot::channel();
        let new = model.begin_supervisor(stop);
        assert!(model.owns_supervisor(new) && !model.owns_supervisor(old));
        assert!(!model.finish_supervisor(old, Phase::Unconfirmed, "迟到".into()));
        assert!(model.phase == Phase::Connecting);
        request_stop(&mut model);
        assert!(rx.try_recv().is_ok());
    }

    #[test]
    fn first_use_retry_after_scan_error_completes_pending_quit_once() {
        let mut model = Model::default();
        assert_eq!(model.begin_recovery(), Ok(true));
        assert!(
            !model.finish_recovery(&Err(io::Error::other(IncompleteFirstUseScan(
                io::Error::other("Chrome 参数读取失败")
            ))))
        );
        assert!(!model.request_quit());
        assert_eq!(model.begin_recovery(), Ok(true));
        assert!(!model.exit_ready);
        assert!(model.finish_recovery(&Ok("重新核验无目录、无遗留会话".into())));
        assert!(!model.wants_quit && model.exit_ready);
        assert!(model.begin_recovery().is_err());
    }

    #[test]
    fn occupied_or_unreadable_first_use_retry_keeps_quit_pending() {
        let mut model = Model::default();
        for reason in ["读取失败", "仍有隔离 Chrome", "进程清单不完整"] {
            assert_eq!(model.begin_recovery(), Ok(true));
            assert!(
                !model.finish_recovery(&Err(io::Error::other(IncompleteFirstUseScan(
                    io::Error::other(reason)
                ))))
            );
            assert!(!model.request_quit());
            let view = model.snapshot("空闲");
            assert!(view.can_recover && !view.can_start && !model.exit_ready);
            assert!(view.detail.unwrap().contains(reason));
        }
    }

    #[test]
    fn unconfirmed_real_session_retries_always_require_initialized_storage() {
        let mut model = Model::default();
        let (stop, _rx) = oneshot::channel();
        let generation = model.begin_supervisor(stop);
        assert!(!model.finish_supervisor(generation, Phase::Unconfirmed, "关闭未证实".into()));
        assert!(!model.request_quit());
        for _ in 0..2 {
            assert_eq!(model.begin_recovery(), Ok(false));
            assert!(!model.finish_recovery(&Err(io::Error::other("目录缺失"))));
            assert!(model.wants_quit && !model.exit_ready);
        }
    }

    #[test]
    fn initialized_store_error_does_not_grant_first_use_retry() {
        let mut model = Model::default();
        assert_eq!(model.begin_recovery(), Ok(true));
        assert!(!model.finish_recovery(&Err(io::Error::other("活动记录关闭未证实"))));
        assert!(!model.request_quit());
        assert_eq!(model.begin_recovery(), Ok(false));
    }

    #[test]
    fn first_use_recovery_without_storage_allows_quit() {
        let mut model = Model::default();
        assert_eq!(model.begin_recovery(), Ok(true));
        assert!(!model.finish_recovery(&Ok("尚未初始化隔离资料，未发现遗留会话。".into())));
        assert!(model.phase == Phase::Idle && model.request_quit());
        let mut ambiguous = Model {
            phase: Phase::Unconfirmed,
            ..Default::default()
        };
        assert_eq!(ambiguous.begin_recovery(), Ok(false));
        assert!(!ambiguous.finish_recovery(&Err(io::Error::other("读取失败"))));
        assert!(!ambiguous.request_quit());
    }

    #[test]
    fn pending_quit_consumed_once_after_success() {
        let mut state = Model {
            phase: Phase::Recovering,
            ..Default::default()
        };
        assert!(!state.request_quit());
        assert!(!state.request_quit());
        let recovered = Ok("已恢复".to_string());
        assert!(state.finish_recovery(&recovered));
        assert!(state.exit_ready && !state.wants_quit);
        assert!(!state.snapshot("空闲").can_start);
        assert!(!state.finish_recovery(&recovered));
    }

    #[test]
    fn failed_recovery_keeps_window_and_pending_quit_until_retry() {
        let mut state = Model {
            phase: Phase::Recovering,
            ..Default::default()
        };
        assert!(!state.request_quit());
        assert!(!state.finish_recovery(&Err(io::Error::other("仍被占用"))));
        let view = state.snapshot("空闲");
        assert!(view.can_recover && !view.can_start && !state.exit_ready);
        assert!(view.detail.unwrap().contains("退出仍在等待关闭确认"));
        assert!(state.wants_quit);
        state.phase = Phase::Recovering;
        assert!(state.finish_recovery(&Ok("已恢复".to_string())));
        assert!(!state.wants_quit);
    }
}

pub fn run() {
    let context = tauri::generate_context!("usermode/tauri.conf.json");
    if std::env::args_os().nth(1).as_deref()
        == Some(std::ffi::OsStr::new("--print-frontend-digest"))
    {
        use sha2::{Digest, Sha256};
        let js = context
            .assets()
            .get(&"main.js".into())
            .expect("embedded main.js");
        println!("{}", hex::encode(Sha256::digest(js.as_ref())));
        return;
    }
    tauri::Builder::default()
        .manage(Store::default())
        .setup(|app| {
            let show = MenuItem::with_id(app, SHOW, "显示主窗口", true, None::<&str>)?;
            let managed = MenuItem::with_id(app, MANAGED, "打开隔离 Chrome", true, None::<&str>)?;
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
