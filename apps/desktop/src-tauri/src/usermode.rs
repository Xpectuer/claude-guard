use serde::{Deserialize, Serialize};
use shared_types::managed_session::{
    bundle::Bundle, macos::process_identity, Cleanup, Creation, Delivery, Entry, Event, Frame,
    Observation, ProcessIdentity, MAX_FRAME_BYTES, STALE_AFTER,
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
    proof: ProofState,
    detail: Option<String>,
    stop: Option<oneshot::Sender<()>>,
    tray: Option<TrayIcon>,
    wants_quit: bool,
    exit_ready: bool,
}

#[derive(Default, Clone, Copy)]
enum ProofState {
    #[default]
    Pending,
    Lost,
    VerifiedUntil(i64),
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    Preparing,
    Resetting,
    Recovering,
    Confirm(PathBuf),
    Connecting,
    Created,
    Released,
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

fn cli_indicator(entries: &[shared_types::entry_status::EntryStatus], now: i64) -> Indicator {
    let mut result = Indicator {
        light: Light::Gray,
        label: "未观测到受管会话",
    };
    for entry in entries
        .iter()
        .filter(|entry| entry.entry == "cli" && !entry.baseline)
    {
        if entry.valid && entry.expires_ms.is_some_and(|expiry| expiry > now) {
            return Indicator {
                light: Light::Green,
                label: "已验证",
            };
        }
        if entry.outcome != "pending" {
            result = Indicator {
                light: Light::Red,
                label: "未验证",
            };
        } else if result.light == Light::Gray {
            result = Indicator {
                light: Light::Yellow,
                label: "等待本代证明",
            };
        }
    }
    result
}

#[derive(Serialize)]
struct Snapshot {
    chrome: Indicator,
    cli: Indicator,
    detail: Option<String>,
    confirm_first: bool,
    can_reset: bool,
    can_recover: bool,
    can_start: bool,
    can_stop: bool,
}

impl Model {
    fn can_change_profile(&self) -> bool {
        matches!(self.phase, Phase::Idle | Phase::Finished | Phase::Refused)
    }

    fn snapshot(&self, cli: Indicator, now: i64) -> Snapshot {
        use Light::*;
        let fresh = matches!(self.proof, ProofState::VerifiedUntil(expiry) if expiry > now);
        let (light, label) = match self.phase {
            Phase::Idle => (Gray, "未启动"),
            Phase::Finished => (Gray, "已关闭"),
            Phase::Preparing | Phase::Confirm(_) => (Yellow, "首用检查"),
            Phase::Recovering => (Yellow, "正在检查占用"),
            Phase::Resetting => (Yellow, "正在重置"),
            Phase::Connecting | Phase::Created
                if !fresh && !matches!(self.proof, ProofState::Pending) =>
            {
                (Red, "未验证")
            }
            Phase::Connecting => (Yellow, "等待本代证明"),
            Phase::Created => (Yellow, "已创建，待放行"),
            Phase::Released if fresh => (Green, "已验证"),
            Phase::Released => (Red, "未验证"),
            Phase::Held => (Red, "已创建，未放行"),
            Phase::Refused => (Red, "启动被拒绝"),
            Phase::Stopping => (Yellow, "正在结束"),
            Phase::Unconfirmed => (Red, "关闭未证实"),
        };
        Snapshot {
            chrome: Indicator { light, label },
            cli,
            detail: self.detail.clone(),
            confirm_first: matches!(self.phase, Phase::Confirm(_)),
            can_reset: self.can_change_profile(),
            can_recover: self.stop.is_none()
                && (self.can_change_profile() || self.phase == Phase::Unconfirmed),
            can_start: self.can_change_profile(),
            can_stop: self.stop.is_some(),
        }
    }
}

type Store = Mutex<Model>;

#[tauri::command]
async fn usermode_snapshot(state: State<'_, Store>) -> Result<Snapshot, String> {
    let entries = crate::entry_observation::sessions().await;
    let model = state.lock().map_err(|e| e.to_string())?;
    let now = utc_ms();
    Ok(model.snapshot(cli_indicator(&entries, now), now))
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
    {
        let mut model = store.lock().map_err(|e| e.to_string())?;
        if model.stop.is_some()
            || !(model.can_change_profile() || model.phase == Phase::Unconfirmed)
        {
            return Err("会话正在运行或资料操作尚未结束".into());
        }
        model.phase = Phase::Recovering;
    }
    let result: io::Result<String> = async {
        let path = verified_runner().await?;
        let output = timeout(
            WAIT_FOR_EXIT,
            configure_runner(&path)
                .arg("--recover-chrome-profile")
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        if !output.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).trim().to_string(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_string())
    }
    .await;
    let mut model = store.lock().map_err(|e| e.to_string())?;
    model.phase = if result.is_ok() {
        Phase::Idle
    } else {
        Phase::Unconfirmed
    };
    model.detail = Some(match &result {
        Ok(msg) => msg.clone(),
        Err(e) => format!("已保留登录资料。{e}"),
    });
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
            state.phase = Phase::Refused;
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
    state.stop = Some(send);
    state.proof = ProofState::Pending;
    state.phase = Phase::Connecting;
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let result = supervise(&app, path, recv).await;
        let (phase, detail) =
            result.unwrap_or_else(|error| (Phase::Unconfirmed, error.to_string()));
        let state = app.state::<Store>();
        let mut state = state.lock().unwrap_or_else(|e| e.into_inner());
        state.phase = phase;
        state.detail = Some(detail);
        state.stop = None;
        if state.wants_quit && matches!(state.phase, Phase::Finished | Phase::Refused) {
            state.exit_ready = true;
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
                Phase::Refused,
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
        match event {
            Event::ProofVerified { expires_at_ms, .. } => {
                state.proof = ProofState::VerifiedUntil(expires_at_ms)
            }
            Event::ProofLost => state.proof = ProofState::Lost,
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
    }
    drop(reader);
    // Once the event stream ends it can no longer attest a running session.
    app.state::<Store>()
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .proof = ProofState::Lost;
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
            state.phase = Phase::Unconfirmed;
            state.detail = Some("等待会话退出超时，仍持有进程句柄。".into());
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
                if creation == Creation::Absent {
                    Phase::Refused
                } else {
                    Phase::Finished
                },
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
    if matches!(
        state.phase,
        Phase::Idle | Phase::Finished | Phase::Refused | Phase::Preparing | Phase::Confirm(_)
    ) {
        state.exit_ready = true;
        drop(state);
        app.exit(0);
    } else {
        state.wants_quit = true;
        request_stop(&mut state);
        drop(state);
        display(app);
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
mod indicator_tests {
    use super::*;
    use shared_types::entry_status::EntryStatus;

    #[test]
    fn chrome_requires_release_and_live_proof_at_snapshot_time() {
        let mut state = Model {
            phase: Phase::Created,
            proof: ProofState::VerifiedUntil(100),
            ..Default::default()
        };
        let light = |state: &Model, now| state.snapshot(cli_indicator(&[], now), now).chrome.light;
        assert_eq!(light(&state, 99), Light::Yellow);
        state.phase = Phase::Released;
        assert_eq!(light(&state, 99), Light::Green);
        assert_eq!(light(&state, 100), Light::Red);
        state.proof = ProofState::Lost;
        assert_eq!(light(&state, 99), Light::Red);
        state.phase = Phase::Refused;
        assert_eq!(light(&state, 99), Light::Red);
        state.phase = Phase::Finished;
        assert_eq!(light(&state, 99), Light::Gray);
    }

    #[test]
    fn cli_uses_authenticated_nonbaseline_session_evidence() {
        let mut entry = EntryStatus {
            entry: "cli".into(),
            generation: "a".repeat(32),
            round: 0,
            observed_at_ms: None,
            outcome: "pending".into(),
            last_success_ms: None,
            expires_ms: None,
            valid: false,
            baseline: false,
        };
        let light =
            |entry: &EntryStatus, now| cli_indicator(std::slice::from_ref(entry), now).light;
        assert_eq!(light(&entry, 99), Light::Yellow);
        entry.outcome = "wrong_exit".into();
        assert_eq!(light(&entry, 99), Light::Red);
        entry.valid = true;
        entry.outcome = "matched".into();
        entry.expires_ms = Some(100);
        assert_eq!(light(&entry, 99), Light::Green);
        assert_eq!(light(&entry, 100), Light::Red);
        entry.baseline = true;
        assert_eq!(light(&entry, 99), Light::Gray);
    }
}
