//! Observation on the browser's existing inherited stream. No interception or auto-attach.
use super::audit::ChromeEvent;
use serde_json::{json, Value};
use std::{collections::HashSet, io, time::Duration};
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

const METHODS: [&str; 4] = [
    "Page.getFrameTree",
    "Page.enable",
    "Network.enable",
    "Target.setDiscoverTargets",
];
const DISCOVERY: usize = METHODS.len() - 1;

pub struct Observation {
    pipe: Pipe,
    output: Vec<u8>,
    written: usize,
    deadline: Instant,
    first_id: u64,
    acked: [bool; METHODS.len()],
    target: String,
    session: String,
    root: Option<String>,
    requests: HashSet<String>,
    pub ready: bool,
    pub lost: bool,
    pub drained: bool,
}

impl Observation {
    pub fn new(pipe: Pipe, seq: u64, target: String, session: String) -> Self {
        let first_id = seq + 1;
        let mut output = Vec::new();
        for (index, method) in METHODS.iter().enumerate() {
            let id = first_id + index as u64;
            let command = if index == DISCOVERY {
                json!({"id":id,"method":method,"params":{"discover":true}})
            } else {
                json!({"id":id,"method":method,"sessionId":session})
            };
            output.extend(command.to_string().bytes().chain([0]));
        }
        Self {
            pipe,
            output,
            written: 0,
            deadline: Instant::now() + Duration::from_secs(3),
            first_id,
            acked: [false; METHODS.len()],
            target,
            session,
            root: None,
            requests: HashSet::new(),
            ready: false,
            lost: false,
            drained: false,
        }
    }

    pub async fn next(&mut self) -> io::Result<Option<ChromeEvent>> {
        if self.lost {
            // A failed observer still consumes pipe bytes so enabled domains
            // cannot back up while the Guard keeps the browser handle alive.
            let read = self.pipe.stream.fill_buf().await.map(<[u8]>::len);
            match read {
                Ok(len) if len != 0 => self.pipe.stream.consume(len),
                _ => self.drained = true,
            }
            return Ok(None);
        }
        if self.ready {
            return self.exchange().await;
        }
        timeout_at(self.deadline, self.exchange()).await?
    }

    async fn exchange(&mut self) -> io::Result<Option<ChromeEvent>> {
        while self.written < self.output.len() {
            let sent = self.pipe.stream.write(&self.output[self.written..]).await?;
            if sent == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            self.written += sent;
        }
        let frame = self.pipe.frame().await?;
        self.classify(&frame)
    }

    fn classify(&mut self, frame: &Value) -> io::Result<Option<ChromeEvent>> {
        use ChromeEvent::*;

        let session = frame["sessionId"].as_str();
        if let Some(id) = frame["id"].as_u64() {
            let index = id
                .checked_sub(self.first_id)
                .filter(|i| *i < METHODS.len() as u64)
                .ok_or_else(|| io::Error::other("unexpected observation response"))?
                as usize;
            let expected = (index != DISCOVERY).then_some(self.session.as_str());
            if self.acked[index] || session != expected || !frame["result"].is_object() {
                return Err(io::Error::other("CDP observation subscription failed"));
            }
            if index == 0 {
                self.root =
                    Some(required_str(&frame["result"]["frameTree"]["frame"]["id"])?.into());
            }
            self.acked[index] = true;
            if self.acked.iter().all(|acked| *acked) {
                self.ready = true;
                return Ok(Some(ObservationStarted));
            }
            return Ok(None);
        }
        let method = required_str(&frame["method"])?;
        let p = &frame["params"];

        if session.is_none() {
            match method {
                "Target.targetCreated" if p["targetInfo"]["type"] == "page" => {
                    let target = required_str(&p["targetInfo"]["targetId"])?;
                    // Discovery sends an initial inventory before acknowledging the subscription.
                    if self.acked[DISCOVERY] && target != self.target {
                        return Ok(Some(PageTargetCreated));
                    }
                }
                "Target.targetDestroyed" | "Target.targetCrashed"
                    if p["targetId"] == self.target =>
                {
                    return Err(io::Error::other("observed target ended"));
                }
                "Target.detachedFromTarget" if p["sessionId"] == self.session => {
                    return Err(io::Error::other("observed target detached"));
                }
                _ => (),
            }
        }
        if session != Some(self.session.as_str()) {
            return Ok(None);
        }
        // The primary attached target is never inferred from a URL. Match its main frame only.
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
            // CDP attributes this request to the page session, not a particular opener frame.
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

    #[tokio::test]
    async fn interleaved_frames_keep_same_page_open_and_navigation_stages_separate() {
        use ChromeEvent::*;
        let (reader, mut browser) = UnixStream::pair().unwrap();
        let mut observation =
            Observation::new(Pipe::new(reader), 10, "initial".into(), "owned".into());
        let control = async {
            for command in METHODS {
                let mut buffer = Vec::new();
                loop {
                    let byte = browser.read_u8().await.unwrap();
                    if byte == 0 {
                        break;
                    }
                    buffer.push(byte);
                }
                let frame: Value = serde_json::from_slice(&buffer).unwrap();
                assert_eq!(frame["method"], command);
            }
            for frame in [
                json!({"id":11,"sessionId":"owned","result":{"frameTree":{"frame":{"id":"main"}}}}),
                json!({"id":12,"sessionId":"owned","result":{}}),
                json!({"method":"Page.frameRequestedNavigation","sessionId":"owned","params":{"frameId":"main","url":"redact"}}),
                json!({"id":13,"sessionId":"owned","result":{}}),
                json!({"method":"Target.targetCreated","params":{"targetInfo":{"targetId":"existing","type":"page"}}}),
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
                events.extend(event);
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
