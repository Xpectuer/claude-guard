//! Observation on the browser's existing inherited stream. No interception or auto-attach.
use super::audit::{ChromeEvent, ObservedChromeEvent};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io,
    time::Duration,
};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::UnixStream,
    time::{timeout_at, Instant},
};

const MAX_FRAME_BYTES: usize = 1024 * 1024;
const MAX_DOCUMENT_REQUESTS: usize = 128;

pub struct Pipe {
    pub stream: BufReader<UnixStream>,
    partial: Vec<u8>,
}

impl Pipe {
    pub fn new(stream: UnixStream) -> Self {
        Self {
            stream: BufReader::new(stream),
            partial: Vec::new(),
        }
    }

    pub async fn frame(&mut self) -> io::Result<Value> {
        loop {
            let bytes = self.stream.fill_buf().await?;
            let end = bytes.iter().position(|byte| *byte == 0);
            let len = end.map_or(bytes.len(), |pos| pos + 1);
            if len == 0 || self.partial.len() + len > MAX_FRAME_BYTES {
                return Err(io::Error::other("Chrome 控制通道中断或消息过大"));
            }
            self.partial.extend_from_slice(&bytes[..len]);
            self.stream.consume(len);
            if end.is_some() {
                let parsed = serde_json::from_slice(&self.partial[..self.partial.len() - 1]);
                self.partial.clear();
                return Ok(parsed?);
            }
        }
    }
}

const METHODS: [&str; 3] = ["Page.getFrameTree", "Page.enable", "Network.enable"];
const MAX_PAGES: usize = 32;
const MAX_PENDING: usize = 4 * MAX_PAGES;

#[derive(Clone, Copy)]
enum Reply {
    Discover,
    Attach(u32),
    Subscribe(u32, bool), // The first command supplies the main-frame identity.
}

impl Reply {
    fn page(self) -> Option<u32> {
        match self {
            Self::Discover => None,
            Self::Attach(page) | Self::Subscribe(page, _) => Some(page),
        }
    }
}

struct Page {
    target: String,
    session: Option<String>,
    root: Option<String>,
    requests: HashSet<String>,
    subscribed: bool,
    deadline: Option<Instant>,
}

impl Page {
    fn new(target: String, session: Option<String>) -> Self {
        Self {
            target,
            session,
            root: None,
            requests: HashSet::new(),
            subscribed: false,
            deadline: None,
        }
    }

    fn event(&mut self, method: &str, p: &Value) -> io::Result<Option<ChromeEvent>> {
        use ChromeEvent::*;

        let root = p["frameId"]
            .as_str()
            .is_some_and(|id| Some(id) == self.root.as_deref());
        let event = match method {
            "Page.frameRequestedNavigation" if root => NavigationRequested,
            "Page.frameStartedNavigating" if root => NavigationStarted,
            "Page.navigatedWithinDocument" if root => SameDocumentCommitted,
            "Page.frameNavigated" if p["frame"]["parentId"].is_null() => {
                self.root = Some(required_str(&p["frame"]["id"])?.into());
                NavigationCommitted
            }
            // CDP attributes the open request to the opener session, not to the new page.
            "Page.windowOpen" => WindowOpenRequested,
            "Network.requestWillBeSent" if root && p["type"] == "Document" => {
                self.requests.insert(required_str(&p["requestId"])?.into());
                if self.requests.len() > MAX_DOCUMENT_REQUESTS {
                    return Err(io::Error::other("too many in-flight document requests"));
                }
                DocumentRequest
            }
            "Network.loadingFinished" | "Network.loadingFailed" => {
                let matched = self.requests.remove(required_str(&p["requestId"])?);
                if matched && method == "Network.loadingFailed" && p["canceled"] == true {
                    DocumentRequestCanceled
                } else {
                    return Ok(None);
                }
            }
            _ => return Ok(None),
        };
        Ok(Some(event))
    }
}

pub struct Observation {
    pipe: Pipe,
    output: Vec<u8>,
    written: usize,
    deadline: Instant,
    page_timeout: Duration,
    initial_seq: u64,
    seq: u64,
    highest_page: u32,
    pending: HashMap<u64, Reply>,
    pages: HashMap<u32, Page>,
    discovered: bool,
    pub ready: bool,
    pub lost: bool,
    pub drained: bool,
}

impl Observation {
    pub fn new(pipe: Pipe, seq: u64, target: String, session: String) -> Self {
        let mut observer = Self {
            pipe,
            output: Vec::new(),
            written: 0,
            deadline: Instant::now() + Duration::from_secs(3),
            page_timeout: Duration::from_secs(3),
            initial_seq: seq,
            seq,
            highest_page: 0,
            pending: HashMap::new(),
            pages: HashMap::from([(0, Page::new(target, Some(session.clone())))]),
            discovered: false,
            ready: false,
            lost: false,
            drained: false,
        };
        observer.subscribe(0, &session);
        observer.command(
            "Target.setDiscoverTargets",
            json!({"params":{"discover":true}}),
            Reply::Discover,
        );
        observer
    }

    fn command(&mut self, method: &str, mut command: Value, reply: Reply) {
        self.seq += 1;
        command["method"] = method.into();
        command["id"] = self.seq.into();
        self.output.extend(command.to_string().bytes().chain([0]));
        self.pending.insert(self.seq, reply);
    }

    fn subscribe(&mut self, page: u32, session: &str) {
        for (index, method) in METHODS.iter().enumerate() {
            self.command(
                method,
                json!({"sessionId":session}),
                Reply::Subscribe(page, index == 0),
            );
        }
    }

    pub async fn next(&mut self) -> io::Result<Option<ObservedChromeEvent>> {
        if self.lost {
            // Keep draining already-enabled domains for the original pipe lifetime.
            let read = self.pipe.stream.fill_buf().await.map(<[u8]>::len);
            match read {
                Ok(len) if len != 0 => self.pipe.stream.consume(len),
                _ => self.drained = true,
            }
            return Ok(None);
        }
        let first_page = self
            .pages
            .iter()
            .filter_map(|(&number, page)| page.deadline.map(|deadline| (deadline, number)))
            .min();
        let (deadline, page) = match first_page {
            Some((deadline, number)) if self.ready || deadline < self.deadline => {
                (deadline, Some(number))
            }
            _ if !self.ready => (self.deadline, None),
            _ => return self.exchange().await,
        };
        if deadline > Instant::now() {
            if let Ok(event) = timeout_at(deadline, self.exchange()).await {
                return event;
            }
        }
        match page {
            Some(number) => self.end_page(number, true),
            None => Err(io::ErrorKind::TimedOut.into()),
        }
    }

    async fn exchange(&mut self) -> io::Result<Option<ObservedChromeEvent>> {
        while self.written < self.output.len() {
            let sent = self.pipe.stream.write(&self.output[self.written..]).await?;
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.written += sent;
        }
        self.output.clear();
        self.written = 0;
        let frame = self.pipe.frame().await?;
        self.classify(&frame)
    }

    fn reply(&mut self, id: u64, frame: &Value) -> io::Result<Option<ObservedChromeEvent>> {
        use ChromeEvent::*;

        let Some(reply) = self.pending.remove(&id) else {
            if id > self.initial_seq && id <= self.seq {
                // IDs are never reused. A reply for a retired page cannot add it back.
                return Ok(None);
            }
            return Err(io::Error::other("unexpected observation response"));
        };
        let session = frame["sessionId"].as_str();
        let result = &frame["result"];
        if let Some(number) = reply.page() {
            if self
                .pages
                .get(&number)
                .and_then(|page| page.deadline)
                .is_some_and(|deadline| deadline <= Instant::now())
            {
                return self.end_page(number, true);
            }
        }
        match reply {
            Reply::Discover => {
                if session.is_some() || !result.is_object() {
                    return Err(io::Error::other("CDP target discovery failed"));
                }
                self.discovered = true;
            }
            Reply::Attach(number) => {
                if !self.pages.contains_key(&number) {
                    return Ok(None); // The target closed while the attach was outstanding.
                }
                let Some(new_session) = result["sessionId"].as_str().filter(|id| !id.is_empty())
                else {
                    return self.end_page(number, true);
                };
                if session.is_some() || self.by_session(new_session).is_some() {
                    return Err(io::Error::other("invalid CDP target attachment identity"));
                }
                if self.pending.len() + METHODS.len() > MAX_PENDING {
                    return Err(io::Error::other("too many outstanding observations"));
                }
                self.pages.get_mut(&number).unwrap().session = Some(new_session.into());
                self.subscribe(number, new_session);
            }
            Reply::Subscribe(number, frame_tree) => {
                let Some(page) = self.pages.get_mut(&number) else {
                    return Ok(None);
                };
                if session != page.session.as_deref() {
                    return Err(io::Error::other("unexpected CDP subscription session"));
                }
                if !result.is_object() {
                    if number == 0 {
                        return Err(io::Error::other(
                            "primary CDP observation subscription failed",
                        ));
                    }
                    return self.end_page(number, true);
                }
                if frame_tree && page.root.is_none() {
                    page.root = Some(required_str(&result["frameTree"]["frame"]["id"])?.into());
                }
                if !self
                    .pending
                    .values()
                    .any(|other| other.page() == Some(number))
                {
                    page.subscribed = true;
                    page.deadline = None;
                    if number != 0 {
                        return Ok(Some(scoped(number, PageObservationStarted)));
                    }
                }
            }
        }
        if !self.ready && self.discovered && self.pages[&0].subscribed {
            self.ready = true;
            return Ok(Some(ObservationStarted.into()));
        }
        Ok(None)
    }

    fn by_session(&self, session: &str) -> Option<u32> {
        self.pages.iter().find_map(|(&number, page)| {
            (page.session.as_deref() == Some(session)).then_some(number)
        })
    }

    fn by_target(&self, target: &str) -> Option<u32> {
        self.pages
            .iter()
            .find_map(|(&number, page)| (page.target == target).then_some(number))
    }

    fn end_page(&mut self, number: u32, crashed: bool) -> io::Result<Option<ObservedChromeEvent>> {
        use ChromeEvent::*;
        if number == 0 {
            return Err(io::Error::other("primary observed target ended"));
        }
        let page = self.pages.remove(&number).unwrap();
        self.pending.retain(|_, reply| reply.page() != Some(number));
        let kind = if page.subscribed && !crashed {
            PageObservationEnded
        } else {
            PageObservationUnavailable
        };
        Ok(Some(scoped(number, kind)))
    }

    fn classify(&mut self, frame: &Value) -> io::Result<Option<ObservedChromeEvent>> {
        use ChromeEvent::*;

        if let Some(id) = frame["id"].as_u64() {
            return self.reply(id, frame);
        }
        let method = required_str(&frame["method"])?;
        let p = &frame["params"];

        if let Some(session) = frame["sessionId"].as_str() {
            let Some(number) = self.by_session(session) else {
                return Ok(None);
            };
            let event = self.pages.get_mut(&number).unwrap().event(method, p)?;
            return Ok(event.map(|kind| scoped(number, kind)));
        }

        match method {
            "Target.targetCreated" if p["targetInfo"]["type"] == "page" => {
                let target = required_str(&p["targetInfo"]["targetId"])?;
                if self.by_target(target).is_some() {
                    return Ok(None);
                }
                if self.pages.len() >= MAX_PAGES || self.pending.len() >= MAX_PENDING {
                    return Err(io::Error::other("too many discovered CDP pages"));
                }
                self.highest_page += 1;
                let number = self.highest_page;
                let mut page = Page::new(target.into(), None);
                page.deadline = Some(Instant::now() + self.page_timeout);
                self.pages.insert(number, page);
                // Explicit, passive attachment. No debugger pause, auto-attach or target control.
                self.command(
                    "Target.attachToTarget",
                    json!({"params":{"targetId":target,"flatten":true}}),
                    Reply::Attach(number),
                );
                let kind = if self.discovered {
                    PageTargetCreated
                } else {
                    PageTargetDiscovered
                };
                Ok(Some(scoped(number, kind)))
            }
            "Target.targetDestroyed" | "Target.targetCrashed" => {
                if let Some(number) = self.by_target(required_str(&p["targetId"])?) {
                    return self.end_page(number, method == "Target.targetCrashed");
                }
                Ok(None)
            }
            "Target.detachedFromTarget" => {
                if let Some(number) = self.by_session(required_str(&p["sessionId"])?) {
                    return self.end_page(number, true);
                }
                Ok(None)
            }
            _ => Ok(None),
        }
    }
}

fn scoped(page: u32, kind: ChromeEvent) -> ObservedChromeEvent {
    ObservedChromeEvent {
        kind,
        page: Some(page),
    }
}

fn required_str(value: &Value) -> io::Result<&str> {
    value
        .as_str()
        .filter(|id| !id.is_empty())
        .ok_or_else(|| io::Error::other("missing CDP field"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncReadExt;

    async fn send(stream: &mut UnixStream, frame: Value) {
        let mut bytes = frame.to_string().into_bytes();
        bytes.push(0);
        stream.write_all(&bytes).await.unwrap();
    }

    async fn receive(stream: &mut UnixStream) -> Value {
        let mut buffer = Vec::new();
        loop {
            let byte = stream.read_u8().await.unwrap();
            if byte == 0 {
                return serde_json::from_slice(&buffer).unwrap();
            }
            buffer.push(byte);
        }
    }

    async fn reply_to_subscription(peer: &mut UnixStream, method: &str, session: &str) {
        let command = receive(peer).await;
        assert_eq!(command["method"], method);
        assert_eq!(command["sessionId"], session);
        let result = if method == "Page.getFrameTree" {
            json!({"frameTree":{"frame":{"id":"main"}}})
        } else {
            json!({})
        };
        send(
            peer,
            json!({"id":command["id"],"sessionId":session,"result":result}),
        )
        .await;
    }

    async fn discover(peer: &mut UnixStream, target: &str) {
        send(peer, json!({"method":"Target.targetCreated","params":{"targetInfo":{"type":"page","targetId":target}}})).await;
    }

    async fn commit(peer: &mut UnixStream, session: &str) {
        send(peer, json!({"method":"Page.frameNavigated","sessionId":session,"params":{"frame":{"id":"main"}}})).await;
    }

    #[tokio::test]
    async fn interleaved_frames_keep_same_page_open_and_navigation_stages_separate() {
        use ChromeEvent::*;
        let (reader, mut browser) = UnixStream::pair().unwrap();
        let mut observation =
            Observation::new(Pipe::new(reader), 10, "initial".into(), "owned".into());
        let control = async {
            for command in METHODS.into_iter().chain(["Target.setDiscoverTargets"]) {
                let frame = receive(&mut browser).await;
                assert_eq!(frame["method"], command);
            }
            for frame in [
                json!({"id":11,"sessionId":"owned","result":{"frameTree":{"frame":{"id":"main"}}}}),
                json!({"id":12,"sessionId":"owned","result":{}}),
                json!({"method":"Page.frameRequestedNavigation","sessionId":"owned","params":{"frameId":"main","url":"redact"}}),
                json!({"id":13,"sessionId":"owned","result":{}}),
                json!({"method":"Target.targetCreated","params":{"targetInfo":{"targetId":"initial","type":"page"}}}),
                json!({"id":14,"result":{}}),
                json!({"method":"Page.frameRequestedNavigation","sessionId":"foreign","params":{"frameId":"main"}}),
                json!({"method":"Page.frameRequestedNavigation","sessionId":"owned","params":{"frameId":"subframe"}}),
                json!({"method":"Page.frameStartedNavigating","sessionId":"owned","params":{"frameId":"main"}}),
                json!({"method":"Network.requestWillBeSent","sessionId":"owned","params":{"frameId":"main","requestId":"request","type":"Document"}}),
                json!({"method":"Network.loadingFailed","sessionId":"owned","params":{"requestId":"request","canceled":true}}),
                json!({"method":"Page.frameNavigated","sessionId":"owned","params":{"frame":{"id":"main"}}}),
                json!({"method":"Page.navigatedWithinDocument","sessionId":"owned","params":{"frameId":"main","url":"redact"}}),
                json!({"method":"Page.windowOpen","sessionId":"owned","params":{"url":"redact"}}),
                json!({"method":"Target.targetCreated","params":{"targetInfo":{"targetId":"new","type":"page","url":"redact"}}}),
                json!({"method":"Target.detachedFromTarget","params":{"sessionId":"owned"}}),
            ] {
                send(&mut browser, frame).await;
            }
        };
        let events = async {
            let mut events = Vec::new();
            while let Ok(event) = observation.next().await {
                events.extend(event.map(|event| event.kind));
            }
            events
        };
        let ((), actual) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(control, events)
        })
        .await
        .unwrap();
        assert_eq!(
            actual,
            [
                NavigationRequested,
                ObservationStarted,
                NavigationStarted,
                DocumentRequest,
                DocumentRequestCanceled,
                NavigationCommitted,
                SameDocumentCommitted,
                WindowOpenRequested,
                PageTargetCreated,
            ]
        );
    }

    #[tokio::test]
    async fn initial_target_inventory_deduplicates_primary_and_observes_existing_page() {
        use ChromeEvent::*;
        let (reader, mut peer) = UnixStream::pair().unwrap();
        let mut observer =
            Observation::new(Pipe::new(reader), 0, "primary".into(), "initial".into());
        let commands = async {
            for method in METHODS {
                reply_to_subscription(&mut peer, method, "initial").await;
            }
            let discovery = receive(&mut peer).await;
            assert_eq!(discovery["method"], "Target.setDiscoverTargets");
            for target in ["primary", "existing", "existing", "primary"] {
                discover(&mut peer, target).await;
            }
            send(&mut peer, json!({"id":discovery["id"],"result":{}})).await;
            let attach = receive(&mut peer).await;
            assert_eq!(attach["method"], "Target.attachToTarget");
            assert_eq!(
                attach["params"],
                json!({"targetId":"existing","flatten":true})
            );
            send(
                &mut peer,
                json!({"id":attach["id"],"result":{"sessionId":"existing-session"}}),
            )
            .await;
            for method in METHODS {
                reply_to_subscription(&mut peer, method, "existing-session").await;
            }
            commit(&mut peer, "existing-session").await;
            drop(peer);
        };
        let events = async {
            let mut output = Vec::new();
            while let Ok(event) = observer.next().await {
                output.extend(event);
            }
            output
        };
        let ((), events) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(commands, events)
        })
        .await
        .unwrap();
        assert_eq!(
            events,
            [
                scoped(1, PageTargetDiscovered),
                ObservationStarted.into(),
                scoped(1, PageObservationStarted),
                scoped(1, NavigationCommitted),
            ]
        );
    }

    #[tokio::test]
    async fn page_attach_and_subscription_timeouts_do_not_restore_late_pages() {
        use ChromeEvent::*;
        let (reader, mut peer) = UnixStream::pair().unwrap();
        let mut observer =
            Observation::new(Pipe::new(reader), 0, "primary".into(), "initial".into());
        observer.page_timeout = Duration::from_millis(100);
        let (unavailable, mut timeouts) = tokio::sync::mpsc::unbounded_channel();
        let commands = async {
            for method in METHODS {
                reply_to_subscription(&mut peer, method, "initial").await;
            }
            let discovery = receive(&mut peer).await;
            assert_eq!(discovery["method"], "Target.setDiscoverTargets");
            send(&mut peer, json!({"id":discovery["id"],"result":{}})).await;

            discover(&mut peer, "unresponsive").await;
            let attach = receive(&mut peer).await;
            assert_eq!(attach["method"], "Target.attachToTarget");
            assert_eq!(timeouts.recv().await, Some(1));
            send(
                &mut peer,
                json!({"id":attach["id"],"result":{"sessionId":"stale-attach"}}),
            )
            .await;
            commit(&mut peer, "stale-attach").await;

            discover(&mut peer, "late-subscription").await;
            let attach = receive(&mut peer).await;
            assert_eq!(attach["params"]["targetId"], "late-subscription");
            send(
                &mut peer,
                json!({"id":attach["id"],"result":{"sessionId":"stale-subscription"}}),
            )
            .await;
            for method in &METHODS[..2] {
                reply_to_subscription(&mut peer, method, "stale-subscription").await;
            }
            let last = receive(&mut peer).await;
            assert_eq!(last["method"], "Network.enable");
            assert_eq!(timeouts.recv().await, Some(2));
            send(
                &mut peer,
                json!({"id":last["id"],"sessionId":"stale-subscription","result":{}}),
            )
            .await;
            commit(&mut peer, "stale-subscription").await;
            commit(&mut peer, "initial").await;
            drop(peer);
        };
        let events = async {
            let mut output = Vec::new();
            while let Ok(event) = observer.next().await {
                if let Some(event) = event {
                    if event.kind == PageObservationUnavailable {
                        unavailable.send(event.page.unwrap()).unwrap();
                    }
                    output.push(event);
                }
            }
            output
        };
        let ((), events) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(commands, events)
        })
        .await
        .unwrap();
        assert_eq!(
            events,
            [
                ObservationStarted.into(),
                scoped(1, PageTargetCreated),
                scoped(1, PageObservationUnavailable),
                scoped(2, PageTargetCreated),
                scoped(2, PageObservationUnavailable),
                scoped(0, NavigationCommitted),
            ]
        );
    }

    #[tokio::test]
    async fn new_targets_distinguish_commit_cancel_and_unobserved_on_one_pipe() {
        use ChromeEvent::*;
        let (reader, mut browser) = UnixStream::pair().unwrap();
        let mut observer = Observation::new(
            Pipe::new(reader),
            0,
            "original".into(),
            "original-session".into(),
        );
        let peer = async {
            for method in METHODS.into_iter().chain(["Target.setDiscoverTargets"]) {
                let cmd = receive(&mut browser).await;
                assert_eq!(cmd["method"], method);
                let mut reply = json!({"id":cmd["id"], "result":{}});
                if method != "Target.setDiscoverTargets" {
                    reply["sessionId"] = cmd["sessionId"].clone();
                }
                if method == "Page.getFrameTree" {
                    reply["result"] = json!({"frameTree":{"frame":{"id":"main"}}});
                }
                send(&mut browser, reply).await;
            }
            for (target, session, result) in [
                ("commit", "commit-session", Some(true)),
                ("cancel", "cancel-session", Some(false)),
                ("unseen", "unseen-session", None),
            ] {
                send(
                    &mut browser,
                    json!({"method":"Page.windowOpen","sessionId":"original-session"}),
                )
                .await;
                send(&mut browser, json!({"method":"Target.targetCreated","params":{"targetInfo":{"type":"page","targetId":target}}})).await;
                let attach = receive(&mut browser).await;
                assert_eq!(attach["method"], "Target.attachToTarget");
                assert_eq!(attach["params"], json!({"targetId":target,"flatten":true}));
                // An event from a session we did not attach must not supply a commit.
                send(&mut browser, json!({"method":"Page.frameNavigated","sessionId":"foreign","params":{"frame":{"id":"main"}}})).await;
                if result.is_none() {
                    send(
                        &mut browser,
                        json!({"id":attach["id"],"error":{"code":-32000}}),
                    )
                    .await;
                    send(&mut browser, json!({"method":"Page.frameNavigated","sessionId":session,"params":{"frame":{"id":"main"}}})).await;
                    continue;
                }
                send(
                    &mut browser,
                    json!({"id":attach["id"],"result":{"sessionId":session}}),
                )
                .await;
                for method in METHODS {
                    let cmd = receive(&mut browser).await;
                    assert_eq!(cmd["method"], method);
                    assert_eq!(cmd["sessionId"], session);
                    let result = if method == "Page.getFrameTree" {
                        json!({"frameTree":{"frame":{"id":"main"}}})
                    } else {
                        json!({})
                    };
                    send(
                        &mut browser,
                        json!({"id":cmd["id"], "sessionId":session, "result":result}),
                    )
                    .await;
                }
                match result {
                    Some(true) => {
                        send(&mut browser, json!({"method":"Page.frameNavigated","sessionId":session,"params":{"frame":{"id":"main","url":"redact"}}})).await;
                    }
                    Some(false) => {
                        send(&mut browser, json!({"method":"Network.requestWillBeSent","sessionId":session,"params":{"frameId":"main","requestId":"same-id","type":"Document"}})).await;
                        send(&mut browser, json!({"method":"Network.loadingFailed","sessionId":"commit-session","params":{"requestId":"same-id","canceled":true}})).await;
                        send(&mut browser, json!({"method":"Network.loadingFailed","sessionId":session,"params":{"requestId":"same-id","canceled":true}})).await;
                    }
                    None => unreachable!(),
                }
                send(
                    &mut browser,
                    json!({"method":"Target.targetDestroyed","params":{"targetId":target}}),
                )
                .await;
            }
            drop(browser);
        };
        let collect = async {
            let mut observed = Vec::new();
            while let Ok(event) = observer.next().await {
                observed.extend(event);
            }
            observed
        };
        let ((), observed) = tokio::time::timeout(Duration::from_secs(3), async {
            tokio::join!(peer, collect)
        })
        .await
        .unwrap();
        assert_eq!(
            observed,
            [
                ObservationStarted.into(),
                scoped(0, WindowOpenRequested),
                scoped(1, PageTargetCreated),
                scoped(1, PageObservationStarted),
                scoped(1, NavigationCommitted),
                scoped(1, PageObservationEnded),
                scoped(0, WindowOpenRequested),
                scoped(2, PageTargetCreated),
                scoped(2, PageObservationStarted),
                scoped(2, DocumentRequest),
                scoped(2, DocumentRequestCanceled),
                scoped(2, PageObservationEnded),
                scoped(0, WindowOpenRequested),
                scoped(3, PageTargetCreated),
                scoped(3, PageObservationUnavailable),
            ]
        );
    }

    #[tokio::test]
    async fn partial_frame_survives_select_cancellation_but_not_eof() {
        let (reader, mut writer) = UnixStream::pair().unwrap();
        let mut pipe = Pipe::new(reader);
        writer.write_all(b"{\"id\":").await.unwrap();
        assert!(
            tokio::time::timeout(Duration::from_millis(10), pipe.frame())
                .await
                .is_err()
        );
        writer.write_all(b"17}\0{\"id\":18").await.unwrap();
        assert_eq!(pipe.frame().await.unwrap()["id"], 17);
        drop(writer);
        assert!(pipe.frame().await.is_err());
    }
}
