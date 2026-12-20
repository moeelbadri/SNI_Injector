use std::{
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub mode: String,
    pub apps: Vec<String>,
}

pub enum Probe {
    Healthy,
    Missing,
    Failed(String),
}

pub enum ConnectError {
    Cancelled,
    Failed(String),
}

pub trait Host {
    type Session: Send + 'static;

    fn probe(&self) -> Probe;
    fn take_session(&self) -> Option<Self::Session>;
    fn finish_error(&self, session: &mut Self::Session);
    fn store_session(&self, session: Self::Session);
    fn connect(&self, request: &Request, stop: &AtomicBool) -> Result<Self::Session, ConnectError>;
    fn set_error(&self, message: String);
    fn clear_error(&self);
    fn last_error(&self) -> Option<String>;
}

#[derive(Clone, Copy)]
pub struct Timing {
    pub poll: Duration,
    pub stop_poll: Duration,
    pub initial_backoff: Duration,
    pub max_backoff: Duration,
    pub stable_after: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Self {
            poll: Duration::from_secs(1),
            stop_poll: Duration::from_millis(250),
            initial_backoff: Duration::from_secs(2),
            max_backoff: Duration::from_secs(10),
            stable_after: Duration::from_secs(10),
        }
    }
}

fn sleep_interruptible(duration: Duration, stop: &AtomicBool, step: Duration) -> bool {
    let deadline = Instant::now() + duration;
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        let wait = (deadline - now).min(step.max(Duration::from_millis(1)));
        thread::sleep(wait);
    }
}

fn sleep_until(deadline: Instant, stop: &AtomicBool, step: Duration) -> bool {
    loop {
        if stop.load(Ordering::SeqCst) {
            return false;
        }
        let now = Instant::now();
        if now >= deadline {
            return true;
        }
        thread::sleep((deadline - now).min(step.max(Duration::from_millis(1))));
    }
}

fn loss_message(existing: Option<String>) -> String {
    match existing {
        Some(message) if message.contains("Reconnecting") => message,
        Some(message) => format!("{message} Reconnecting (attempt 1)…"),
        None => "Connection lost. Reconnecting (attempt 1)…".into(),
    }
}

pub fn run<H: Host>(
    host: H,
    request: Request,
    stop: Arc<AtomicBool>,
    attempt: Arc<AtomicU64>,
    timing: Timing,
) {
    let mut backoff = timing.initial_backoff;
    let mut stable_since: Option<Instant> = None;

    'supervisor: loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        loop {
            if stop.load(Ordering::SeqCst) {
                break 'supervisor;
            }
            match host.probe() {
                Probe::Healthy => {
                    let now = Instant::now();
                    let since = *stable_since.get_or_insert(now);
                    if now.duration_since(since) >= timing.stable_after {
                        backoff = timing.initial_backoff;
                    }
                    if !sleep_until(now + timing.poll, &stop, timing.stop_poll) {
                        break 'supervisor;
                    }
                }
                Probe::Missing => {
                    host.set_error(loss_message(host.last_error()));
                    attempt.store(0, Ordering::SeqCst);
                    break;
                }
                Probe::Failed(error) => {
                    if let Some(mut session) = host.take_session() {
                        host.finish_error(&mut session);
                    }
                    host.set_error(format!(
                        "Connection lost: {error}. Reconnecting (attempt 1)…"
                    ));
                    attempt.store(0, Ordering::SeqCst);
                    break;
                }
            }
        }

        let mut attempt_number: u64 = 0;
        loop {
            if stop.load(Ordering::SeqCst) {
                break 'supervisor;
            }
            attempt_number += 1;
            attempt.store(attempt_number, Ordering::SeqCst);
            if !sleep_interruptible(backoff, &stop, timing.stop_poll) {
                break 'supervisor;
            }
            if stop.load(Ordering::SeqCst) {
                break 'supervisor;
            }
            match host.connect(&request, &stop) {
                Ok(mut session) => {
                    if stop.load(Ordering::SeqCst) {
                        host.finish_error(&mut session);
                        break 'supervisor;
                    }
                    host.store_session(session);
                    host.clear_error();
                    attempt.store(0, Ordering::SeqCst);
                    stable_since = Some(Instant::now());
                    break;
                }
                Err(ConnectError::Cancelled) => break 'supervisor,
                Err(ConnectError::Failed(error)) => {
                    host.set_error(format!(
                        "Reconnect attempt {attempt_number} failed: {error}"
                    ));
                    backoff = (backoff * 2).min(timing.max_backoff);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        collections::VecDeque,
        sync::{mpsc, Mutex},
    };

    #[derive(Clone)]
    struct FakeHost {
        state: Arc<Mutex<FakeState>>,
        attempt: Arc<AtomicU64>,
    }

    #[derive(Default)]
    struct FakeState {
        session: Option<FakeSession>,
        connect_results: VecDeque<Result<(), String>>,
        connect_calls: Vec<(String, Vec<String>, u64)>,
        finish_count: u32,
        store_count: u32,
        errors: Vec<String>,
        last_error: Option<String>,
        connect_waits_for_stop: Option<bool>,
        connect_started: usize,
    }

    struct FakeSession {
        healthy: bool,
        outcome: Option<String>,
    }

    impl FakeHost {
        fn new(attempt: Arc<AtomicU64>) -> Self {
            Self {
                state: Arc::new(Mutex::new(FakeState::default())),
                attempt,
            }
        }

        fn healthy(&self) {
            self.state.lock().unwrap().session = Some(FakeSession {
                healthy: true,
                outcome: None,
            });
        }

        fn drop_connection(&self) {
            if let Some(session) = self.state.lock().unwrap().session.as_mut() {
                session.healthy = false;
            }
        }

        fn lock(&self) -> std::sync::MutexGuard<'_, FakeState> {
            self.state.lock().unwrap()
        }
    }

    impl Host for FakeHost {
        type Session = FakeSession;

        fn probe(&self) -> Probe {
            let mut state = self.state.lock().unwrap();
            let Some(session) = state.session.as_ref() else {
                return Probe::Missing;
            };
            if session.healthy {
                Probe::Healthy
            } else {
                // Mimic the production host: take and finish the dead session exactly once.
                let mut session = state.session.take().unwrap();
                session.outcome = Some("error".into());
                state.finish_count += 1;
                Probe::Failed("child exited".into())
            }
        }

        fn take_session(&self) -> Option<Self::Session> {
            self.state.lock().unwrap().session.take()
        }

        fn finish_error(&self, session: &mut Self::Session) {
            if session.outcome.is_none() {
                session.outcome = Some("error".into());
                self.state.lock().unwrap().finish_count += 1;
            }
        }

        fn store_session(&self, session: Self::Session) {
            let mut state = self.state.lock().unwrap();
            state.session = Some(session);
            state.store_count += 1;
        }

        fn connect(
            &self,
            request: &Request,
            stop: &AtomicBool,
        ) -> Result<Self::Session, ConnectError> {
            let (wait, result) = {
                let mut state = self.state.lock().unwrap();
                state.connect_calls.push((
                    request.mode.clone(),
                    request.apps.clone(),
                    self.attempt.load(Ordering::SeqCst),
                ));
                state.connect_started += 1;
                let wait = state.connect_waits_for_stop.take();
                let result = state.connect_results.pop_front().unwrap_or(Ok(()));
                (wait, result)
            };
            if let Some(return_session) = wait {
                while !stop.load(Ordering::SeqCst) {
                    thread::sleep(Duration::from_millis(1));
                }
                return if return_session {
                    Ok(FakeSession {
                        healthy: true,
                        outcome: None,
                    })
                } else {
                    Err(ConnectError::Cancelled)
                };
            }
            match result {
                Ok(()) => Ok(FakeSession {
                    healthy: true,
                    outcome: None,
                }),
                Err(error) => Err(ConnectError::Failed(error)),
            }
        }

        fn set_error(&self, message: String) {
            let mut state = self.state.lock().unwrap();
            state.errors.push(message.clone());
            state.last_error = Some(message);
        }

        fn clear_error(&self) {
            self.state.lock().unwrap().last_error = None;
        }

        fn last_error(&self) -> Option<String> {
            self.state.lock().unwrap().last_error.clone()
        }
    }

    fn test_timing() -> Timing {
        Timing {
            poll: Duration::from_millis(5),
            stop_poll: Duration::from_millis(2),
            initial_backoff: Duration::from_millis(5),
            max_backoff: Duration::from_millis(15),
            stable_after: Duration::from_millis(20),
        }
    }

    fn wait_until(mut condition: impl FnMut() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !condition() {
            assert!(Instant::now() < deadline, "test condition timed out");
            thread::sleep(Duration::from_millis(2));
        }
    }

    fn spawn(
        host: FakeHost,
        request: Request,
        stop: Arc<AtomicBool>,
        attempt: Arc<AtomicU64>,
        timing: Timing,
    ) -> mpsc::Receiver<()> {
        let (sender, receiver) = mpsc::channel();
        thread::spawn(move || {
            run(host, request, stop, attempt, timing);
            let _ = sender.send(());
        });
        receiver
    }

    #[test]
    fn drops_retry_forever_increment_attempt_and_success_resets_it() {
        let attempt = Arc::new(AtomicU64::new(0));
        let host = FakeHost::new(attempt.clone());
        host.healthy();
        {
            let mut state = host.lock();
            for index in 1..=5 {
                state
                    .connect_results
                    .push_back(Err(format!("boom {index}")));
            }
        }
        let stop = Arc::new(AtomicBool::new(false));
        let _done = spawn(
            host.clone(),
            Request {
                mode: "proxy".into(),
                apps: vec![],
            },
            stop.clone(),
            attempt.clone(),
            test_timing(),
        );
        host.drop_connection();
        wait_until(|| host.lock().connect_calls.len() == 5);
        // Five consecutive failures do not exhaust any retry counter.
        wait_until(|| host.lock().connect_calls.len() == 6);
        wait_until(|| host.lock().session.is_some());
        assert_eq!(attempt.load(Ordering::SeqCst), 0);
        {
            let state = host.lock();
            let attempts: Vec<u64> = state.connect_calls.iter().map(|c| c.2).collect();
            assert_eq!(attempts, vec![1, 2, 3, 4, 5, 6]);
            assert!(state
                .connect_calls
                .iter()
                .all(|c| c.0 == "proxy" && c.1.is_empty()));
            assert_eq!(state.store_count, 1);
            assert_eq!(state.finish_count, 1, "one dead session must finish once");
            assert!(state
                .errors
                .iter()
                .any(|e| e.contains("Connection lost: child exited")));
            assert!(state
                .errors
                .iter()
                .any(|e| e.starts_with("Reconnect attempt 5 failed: boom 5")));
            assert_eq!(state.last_error, None);
        }
        // A second, later drop retries again with the attempt counter reset.
        host.drop_connection();
        wait_until(|| host.lock().session.is_some());
        wait_until(|| host.lock().connect_calls.len() == 7);
        {
            let state = host.lock();
            assert_eq!(state.connect_calls[6].2, 1);
            assert_eq!(state.finish_count, 2);
            assert_eq!(state.store_count, 2);
        }
        stop.store(true, Ordering::SeqCst);
    }

    #[test]
    fn backoff_is_interruptible_by_stop() {
        let attempt = Arc::new(AtomicU64::new(0));
        let host = FakeHost::new(attempt.clone());
        host.healthy();
        let stop = Arc::new(AtomicBool::new(false));
        let done = spawn(
            host.clone(),
            Request {
                mode: "system".into(),
                apps: vec![],
            },
            stop.clone(),
            attempt.clone(),
            Timing {
                initial_backoff: Duration::from_secs(5),
                ..test_timing()
            },
        );
        host.drop_connection();
        wait_until(|| attempt.load(Ordering::SeqCst) == 1);
        let started = Instant::now();
        stop.store(true, Ordering::SeqCst);
        done.recv_timeout(Duration::from_millis(800))
            .expect("supervisor did not stop during backoff");
        assert!(started.elapsed() < Duration::from_millis(800));
        assert_eq!(host.lock().connect_calls.len(), 0);
    }

    #[test]
    fn stop_during_attempt_cancels_and_discards_unstored_session() {
        let attempt = Arc::new(AtomicU64::new(0));
        let host = FakeHost::new(attempt.clone());
        host.lock().connect_waits_for_stop = Some(true);
        let stop = Arc::new(AtomicBool::new(false));
        let done = spawn(
            host.clone(),
            Request {
                mode: "apps".into(),
                apps: vec![r"C:\Apps\browser.exe".into()],
            },
            stop.clone(),
            attempt.clone(),
            test_timing(),
        );
        wait_until(|| host.lock().connect_started == 1);
        stop.store(true, Ordering::SeqCst);
        done.recv_timeout(Duration::from_secs(2))
            .expect("supervisor did not join after cancellation");
        let state = host.lock();
        assert_eq!(
            state.store_count, 0,
            "cancelled tunnel must never be stored"
        );
        assert_eq!(state.finish_count, 1);
        assert_eq!(state.connect_calls[0].0, "apps");
        assert_eq!(
            state.connect_calls[0].1,
            vec![r"C:\Apps\browser.exe".to_string()]
        );
    }

    #[test]
    fn cancelled_connect_returns_without_retrying() {
        let attempt = Arc::new(AtomicU64::new(0));
        let host = FakeHost::new(attempt.clone());
        host.lock().connect_waits_for_stop = Some(false);
        let stop = Arc::new(AtomicBool::new(false));
        let done = spawn(
            host.clone(),
            Request {
                mode: "proxy".into(),
                apps: vec![],
            },
            stop.clone(),
            attempt.clone(),
            test_timing(),
        );
        wait_until(|| host.lock().connect_started == 1);
        stop.store(true, Ordering::SeqCst);
        done.recv_timeout(Duration::from_secs(2))
            .expect("supervisor did not join after cancelled connect");
        let state = host.lock();
        assert_eq!(state.connect_calls.len(), 1);
        assert_eq!(state.store_count, 0);
        assert_eq!(state.finish_count, 0);
    }

    #[test]
    fn missing_session_from_external_cleanup_reconnects_without_double_finish() {
        let attempt = Arc::new(AtomicU64::new(0));
        let host = FakeHost::new(attempt.clone());
        host.healthy();
        let stop = Arc::new(AtomicBool::new(false));
        let done = spawn(
            host.clone(),
            Request {
                mode: "system".into(),
                apps: vec![],
            },
            stop.clone(),
            attempt.clone(),
            test_timing(),
        );
        // Simulate the heartbeat/status path taking and finishing the failed tunnel first.
        {
            let mut state = host.lock();
            let mut session = state.session.take().unwrap();
            session.outcome = Some("error".into());
            state.finish_count += 1;
            state.last_error = Some("Connection lost: status check".into());
        }
        wait_until(|| host.lock().session.is_some());
        {
            let state = host.lock();
            assert_eq!(state.finish_count, 1);
            assert!(state
                .errors
                .iter()
                .any(|e| e == "Connection lost: status check Reconnecting (attempt 1)…"));
        }
        stop.store(true, Ordering::SeqCst);
        let _ = done.recv_timeout(Duration::from_secs(2));
    }
}
