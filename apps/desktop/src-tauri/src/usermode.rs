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
    detail: Option<String>,
    stop: Option<oneshot::Sender<()>>,
    supervising: bool,
    tray: Option<TrayIcon>,
    wants_quit: bool,
    exit_ready: bool,
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Idle,
    Preparing,
    Recovering,
    Resetting,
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
        matches!(self.phase, Phase::Idle | Phase::Finished)
    }

    fn snapshot(&self, cli: &'static str) -> Snapshot {
        let chrome = match self.phase {
            Phase::Idle => "未启动",
            Phase::Preparing | Phase::Confirm(_) => "首用检查",
            Phase::Recovering => "正在核对占用",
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
            can_recover: !self.supervising
                && matches!(
                    self.phase,
                    Phase::Idle | Phase::Finished | Phase::Unconfirmed
                ),
            can_start: self.can_change_profile(),
            can_stop: self.stop.is_some(),
        }
    }
}

fn revoke_stream_proof(store: &Store) {
    let mut model = store.lock().unwrap_or_else(|e| e.into_inner());
    if model.phase == Phase::Released {
        model.phase = Phase::Unverified;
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
            state.phase = Phase::Idle;
            let error = format!("启动前检查失败：{error}");
            state.detail = Some(error.clone());
            Err(error)
        }
    }
}

#[tauri::command]
async fn usermode_recover_chrome(app: AppHandle) -> Result<(), String> {
    let store = app.state::<Store>();
    {
        let mut model = store.lock().map_err(|e| e.to_string())?;
        if !model.snapshot("未验证").can_recover {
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
                .stderr(Stdio::piped())
                .kill_on_drop(true)
                .output(),
        )
        .await??;
        if !output.status.success() {
            return Err(io::Error::other(
                String::from_utf8_lossy(&output.stderr).trim().to_owned(),
            ));
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().to_owned())
    }
    .await;
    let mut model = store.lock().map_err(|e| e.to_string())?;
    model.phase = if result.is_ok() {
        Phase::Idle
    } else {
        Phase::Unconfirmed
    };
    model.detail = Some(match &result {
        Ok(detail) => detail.clone(),
        Err(error) => error.to_string(),
    });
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
    state.supervising = true;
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
        state.supervising = false;
        if state.wants_quit && state.phase == Phase::Finished {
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
    revoke_stream_proof(&app.state::<Store>());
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
                Phase::Finished,
                format!("{outcome}。会话已关闭（{reason}）。"),
            ));
        }
    }
    Ok((Phase::Unconfirmed, format!("{outcome}。关闭未证实。")))
}

fn quit(app: &AppHandle) {
    let store = app.state::<Store>();
    let mut state = store.lock().unwrap_or_else(|e| e.into_inner());
    if matches!(
        state.phase,
        Phase::Idle | Phase::Finished | Phase::Preparing | Phase::Confirm(_)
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
        .build(tauri::generate_context!("tauri.usermode.conf.json"))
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

    #[tokio::test]
    async fn interrupted_stream_loses_proof_before_waiting_for_live_child() {
        let store = Store::new(Model {
            phase: Phase::Released,
            ..Model::default()
        });
        let mut child = Command::new("/bin/sleep")
            .arg("30")
            .kill_on_drop(true)
            .spawn()
            .unwrap();
        revoke_stream_proof(&store);
        assert!(timeout(Duration::from_millis(20), child.wait())
            .await
            .is_err());
        assert_eq!(store.lock().unwrap().snapshot("未验证").chrome, "未验证");
        child.kill().await.unwrap();
    }
}
