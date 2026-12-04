use std::future::Future;
use std::sync::Mutex;

use serde::Serialize;

use crate::tray::ExitPromptPayload;

#[derive(Clone, Serialize)]
pub(crate) struct ExitPrompt {
    pub id: u64,
    #[serde(flatten)]
    payload: ExitPromptPayload,
}

#[derive(Default)]
enum Phase {
    #[default]
    Idle,
    Checking,
    Presenting(ExitPrompt),
    AwaitingConfirmation(ExitPrompt),
    Confirming,
    Blocked(ExitPrompt),
    Exiting,
}

#[derive(Default)]
struct Request {
    last_id: u64,
    phase: Phase,
}

/// Admission is synchronous so repeated menu events cannot queue behind the
/// asynchronous lifecycle lock and start new requests after the first one ends.
#[derive(Default)]
pub(crate) struct ExitRequests(Mutex<Request>);

impl ExitRequests {
    pub fn begin(&self) -> bool {
        let mut state = self.0.lock().unwrap();
        if !matches!(state.phase, Phase::Idle | Phase::Blocked(_)) {
            return false;
        }
        state.phase = Phase::Checking;
        true
    }

    pub fn finish_scan(&self, payload: ExitPromptPayload) -> Option<ExitPrompt> {
        let mut state = self.0.lock().unwrap();
        if !payload.requires_confirmation
            && !payload.status_unknown
            && payload.process_scan_errors.is_empty()
        {
            state.phase = Phase::Exiting;
            return None;
        }
        state.last_id += 1;
        let prompt = ExitPrompt {
            id: state.last_id,
            payload,
        };
        state.phase = Phase::Presenting(prompt.clone());
        Some(prompt)
    }

    pub fn current_prompt(&self) -> Option<ExitPrompt> {
        match &self.0.lock().unwrap().phase {
            Phase::Presenting(prompt)
            | Phase::AwaitingConfirmation(prompt)
            | Phase::Blocked(prompt) => Some(prompt.clone()),
            _ => None,
        }
    }

    pub fn mark_shown(&self, id: u64) -> bool {
        let mut state = self.0.lock().unwrap();
        match &state.phase {
            Phase::Presenting(prompt) if prompt.id == id => {
                state.phase = Phase::AwaitingConfirmation(prompt.clone());
                true
            }
            Phase::AwaitingConfirmation(prompt) | Phase::Blocked(prompt) => prompt.id == id,
            _ => false,
        }
    }

    pub fn abandon_unshown(&self, id: u64) -> bool {
        let mut state = self.0.lock().unwrap();
        if !matches!(&state.phase, Phase::Presenting(prompt) if prompt.id == id) {
            return false;
        }
        state.phase = Phase::Idle;
        true
    }

    pub fn cancel(&self, id: u64) {
        let mut state = self.0.lock().unwrap();
        match &state.phase {
            Phase::AwaitingConfirmation(prompt) | Phase::Blocked(prompt) if prompt.id == id => {
                state.phase = Phase::Idle;
            }
            _ => {}
        }
    }

    pub async fn confirm_with<F, Fut>(
        &self,
        id: u64,
        lifecycle_lock: &tokio::sync::Mutex<()>,
        execute: F,
        exit: impl FnOnce(),
    ) -> Result<(), String>
    where
        F: FnOnce(bool) -> Fut,
        Fut: Future<Output = Result<(), String>>,
    {
        let prompt = {
            let mut state = self.0.lock().unwrap();
            match &state.phase {
                Phase::AwaitingConfirmation(prompt) | Phase::Blocked(prompt) if prompt.id == id => {
                    let prompt = prompt.clone();
                    state.phase = Phase::Confirming;
                    prompt
                }
                _ => return Err("此退出确认已失效或正在处理".into()),
            }
        };
        let _guard = lifecycle_lock.lock().await;
        match execute(prompt.payload.stop_unconfirmed).await {
            Ok(()) => {
                self.0.lock().unwrap().phase = Phase::Exiting;
                exit();
                Ok(())
            }
            Err(err) => {
                self.0.lock().unwrap().phase = Phase::Blocked(prompt);
                Err(err)
            }
        }
    }
}
