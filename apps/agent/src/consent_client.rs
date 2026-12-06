//! Explicit foreground diagnostic consent. No remote session capabilities.
use super::{authenticate, fatal, receive, send, tls_config, valid_id, wait, Failure, Result};
use crate::{consent_control::ConsentControl, hello, identity};
use serde::{Deserialize, Deserializer};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    io::{self, BufRead, IsTerminal, Read},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
        Arc, Mutex,
    },
    thread,
    time::{Duration, Instant},
};

#[cfg(feature = "product-session")]
#[path = "consent_client/product_session.rs"]
mod product_session;
#[cfg(feature = "product-session")]
#[path = "consent_client/session_router.rs"]
mod session_router;

#[cfg(feature = "stage7-native-candidate")]
#[path = "consent_client/stage7_control.rs"]
mod stage7_control;
#[cfg(feature = "stage7-native-candidate")]
pub(crate) use stage7_control::{ControlV2, TransportTicket};

pub(super) const PROTOCOL: &str = "eloneal-consent-v1";

#[cfg(any(feature="product-session",target_os="macos"))]
pub struct ProductPasswordAttempt{
    pub request_id:String,
    pub password:zeroize::Zeroizing<String>,
}
// Password request is separate from consent and independently E2E encrypted.
// The server sees neither password nor verifier; only host-local policy can
// produce a verified native decision for one exact pending request.
#[cfg(any(feature="product-session",target_os="macos"))]
fn password_worker(
    trusted:&identity::tls_desktop::TrustedMaterial,
    event:Event,origin:&str,
    supplied:Option<zeroize::Zeroizing<String>>,
    success:mpsc::Sender<String>,
    events:Option<&mpsc::Sender<Value>>,
){
    use crate::link::product_data;
    let host_only=supplied.is_none();
    #[cfg(target_os="macos")]
    if host_only && (!crate::macos_screen_permission(false) || !crate::macos_accessibility(false)) { return; }
    let result=(||->std::result::Result<bool,String>{
        let pins=trusted.current_pins(&event.request_id,&event.requester_id,&event.target_id)
            .map_err(|_|"Не удалось подтвердить удалённое устройство")?;
        let wire=product_data::connect_password(origin,&event.request_id)
            .map_err(|_|"Канал проверки пароля недоступен")?;
        let mut encrypted=identity::tls_desktop::ProductE2e::connect_password(
            trusted,&event.request_id,&event.requester_id,&event.target_id,&pins,wire,
        ).map_err(|_|"Не удалось установить защищённый канал пароля")?;
        let authorized=if let Some(password)=supplied{
            encrypted.present_password(&password)
                .map_err(|_|"Ответ на проверку пароля недоступен")?
        }else{
            encrypted.check_password(crate::product_password::verify)
                .map_err(|_|"Проверка пароля не завершилась")?
        };
        encrypted.shutdown();
        Ok(authorized)
    })();
    match result{
        Ok(true)=>{
            if let Some(events)=events{
                let _=events.send(json!({"type":"password_result",
                    "request_id":event.request_id,"ok":true}));
            }
            // Target-side only: this signals a locally verified credential,
            // NOT a Relay grant. Ordinary consent + Authority remain required.
            if host_only {
                let _=success.send(event.request_id);
            }
        },
        Ok(false)=>{
            if let Some(events)=events{
                let _=events.send(json!({"type":"password_result",
                    "request_id":event.request_id,"ok":false,
                    "message":"Неверный постоянный пароль"}));
            }
        },
        Err(message)=>{
            if !host_only {
                if let Some(events)=events{
                    let _=events.send(json!({"type":"password_result",
                        "request_id":event.request_id,"ok":false,"message":message}));
                }
            }
        },
    }
}

#[cfg(target_os = "macos")]
#[path = "consent_client/macos_viewer.rs"]
mod macos_viewer;

const TICK: Duration = Duration::from_secs(5);
const REMEMBER: Duration = Duration::from_secs(120);
const MAX_REMEMBERED: usize = 1024;

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum State {
    Pending,
    Accepted,
    Ended,
    Declined,
    Cancelled,
    Expired,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct Event {
    request_id: String,
    requester_id: String,
    target_id: String,
    state: State,
    remaining_ms: u64,
}

// Lossless WebP desktop updates cross this boundary only after independent
// Authority permission, consent and peer-pinned E2E TLS have succeeded.
/// UI input is admitted only for the current consented E2E request, and the
/// host still checks it against its current captured monitor geometry.
#[derive(Clone,Debug)]
pub struct ProductInputEvent {
    pub request_id:String,
    pub screen_width:u16,
    pub screen_height:u16,
    pub monitor_id:u16,
    pub x:u16,
    pub y:u16,
    pub kind:u8,
    pub code:u16,
    pub flags:u8,
    pub value:i16,
}

#[derive(Debug)]
pub enum ProductFileWork {
    Send { request_id:String, path:std::path::PathBuf },
    /// E2E Windows directory and file-management request from the Operator.
    ManagerRequest { request_id:String, serial:u64, command:serde_json::Value },
    ManagerUpload { request_id:String, path:std::path::PathBuf, destination:String },
    ManagerDownload { request_id:String, serial:u64, path:String, destination:String },
    Decision { request_id:String, id:u64, accept:bool },
    /// User aborts this exact in-flight transfer without ending the E2E session.
    Cancel { request_id:String, id:u64, direction:String },
}

pub struct ProductScreenTile {
    pub request_id: String,
    pub monitor_id:u16,
    pub sender_id: String,
    pub viewer_id: String,
    pub sequence: u64,
    pub timestamp_us: u64,
    pub screen_width: u16,
    pub screen_height: u16,
    pub x: u16,
    pub y: u16,
    pub width: u16,
    pub height: u16,
    pub reset: bool,
    pub jpeg: bool,
    pub webp: zeroize::Zeroizing<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Outcome {
    Ok,
    Unavailable,
    Busy,
    RateLimited,
    Rejected,
    Capacity,
}

fn required_optional<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<Event>, D::Error> {
    Option::<Event>::deserialize(deserializer)
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Ack {
    #[serde(rename = "type")]
    kind: String,
    seq: u64,
    result: Outcome,
    request_id: String,
    #[serde(deserialize_with = "required_optional")]
    pending: Option<Event>,
    terminal: Vec<Event>,
    next_after: String,
}

#[derive(Debug, PartialEq, Eq)]
enum Action {
    Poll(String),
    Create(String),
    Decide(String, bool),
    Cancel(String),
    End(String),
    Help,
    Quit,
}

fn valid_request(id: &str) -> bool {
    id.len() == 64
        && id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn parse_action(line: &str) -> Option<Action> {
    let fields: Vec<_> = line.split_whitespace().collect();
    match fields.as_slice() {
        ["request", id] if valid_id(id) => Some(Action::Create((*id).to_owned())),
        ["accept", id] if valid_request(id) => Some(Action::Decide((*id).to_owned(), true)),
        ["decline", id] if valid_request(id) => Some(Action::Decide((*id).to_owned(), false)),
        ["cancel", id] if valid_request(id) => Some(Action::Cancel((*id).to_owned())),
        ["end", id] if valid_request(id) => Some(Action::End((*id).to_owned())),
        ["help"] => Some(Action::Help),
        ["quit"] => Some(Action::Quit),
        _ => None,
    }
}

impl Action {
    fn frame(&self, seq: u64) -> Result<Value> {
        match self {
            Self::Poll(after) => Ok(json!({"type":"poll","seq":seq,"after":after})),
            Self::Create(id) => Ok(json!({"type":"create","seq":seq,"target_id":id})),
            Self::Decide(id, accept) => Ok(json!({
                "type":"decide","seq":seq,"request_id":id,
                "decision":if *accept {"accepted"} else {"declined"}
            })),
            Self::Cancel(id) => Ok(json!({"type":"cancel","seq":seq,"request_id":id})),
            Self::End(id) => Ok(json!({"type":"end","seq":seq,"request_id":id})),
            _ => Err(fatal("local action cannot be sent")),
        }
    }
}

fn valid_event(event: &Event, local: &str, pending: bool) -> bool {
    valid_request(&event.request_id)
        && valid_id(&event.requester_id)
        && valid_id(&event.target_id)
        && event.requester_id != event.target_id
        && (event.requester_id == local || event.target_id == local)
        && if pending {
            event.state == State::Pending && (1..=60000).contains(&event.remaining_ms)
        } else {
            event.state != State::Pending && event.remaining_ms == 0
        }
}

fn validate_ack(ack: &Ack, seq: u64, action: &Action, local: &str) -> Result<()> {
    if ack.kind != "ack" || ack.seq != seq || ack.terminal.len() > 4 {
        return Err(fatal("invalid consent acknowledgment"));
    }
    let after = match action {
        Action::Poll(after) => {
            if ack.result != Outcome::Ok || !ack.request_id.is_empty() {
                return Err(fatal("invalid poll result"));
            }
            after.as_str()
        }
        Action::Create(_) | Action::Decide(_, _) | Action::Cancel(_) | Action::End(_) => {
            if ack.result == Outcome::Ok {
                if !valid_request(&ack.request_id) {
                    return Err(fatal("missing operation request ID"));
                }
                if let Action::Decide(id, _) | Action::Cancel(id) | Action::End(id) = action {
                    if id != &ack.request_id {
                        return Err(fatal("operation request ID mismatch"));
                    }
                }
            } else if !ack.request_id.is_empty() {
                return Err(fatal("unexpected operation request ID"));
            }
            ""
        }
        _ => return Err(fatal("invalid local action")),
    };
    if ack
        .pending
        .as_ref()
        .is_some_and(|event| !valid_event(event, local, true))
    {
        return Err(fatal("invalid pending invitation"));
    }
    let mut last = after;
    for event in &ack.terminal {
        if !valid_event(event, local, false)
            || event.request_id.as_str() <= last
            || ack
                .pending
                .as_ref()
                .is_some_and(|p| p.request_id == event.request_id)
        {
            return Err(fatal("invalid terminal event"));
        }
        last = &event.request_id;
    }
    if !ack.next_after.is_empty() && (ack.terminal.len() != 4 || ack.next_after != last) {
        return Err(fatal("invalid event cursor"));
    }
    if ack.result == Outcome::Ok {
        if let Action::Create(target) = action {
            if let Some(event) = &ack.pending {
                if event.request_id != ack.request_id
                    || event.requester_id != local
                    || &event.target_id != target
                {
                    return Err(fatal("created invitation mismatch"));
                }
            }
        }
        if let Action::Decide(id, _) | Action::Cancel(id) | Action::End(id) = action {
            if ack.pending.as_ref().is_some_and(|p| &p.request_id == id) {
                return Err(fatal("completed invitation still pending"));
            }
        }
    }
    if ack.result == Outcome::Ok {
        let expected = match action {
            Action::Decide(_, true) => Some(State::Accepted),
            Action::Decide(_, false) => Some(State::Declined),
            Action::Cancel(_) => Some(State::Cancelled),
            Action::End(_) => Some(State::Ended),
            _ => None,
        };
        if let Some(expected) = expected {
            if ack.terminal.iter().any(|event| {
                event.request_id == ack.request_id
                    && (event.state != expected
                        || match action {
                            Action::Decide(_, _) => event.target_id != local,
                            Action::Cancel(_) => event.requester_id != local,
                            Action::End(_) => {
                                event.requester_id != local && event.target_id != local
                            }
                            _ => true,
                        })
            }) {
                return Err(fatal("operation outcome mismatch"));
            }
        }
    }
    Ok(())
}

struct Prompt {
    event: Event,
    shown: Instant,
    deadline: Instant,
}

// Native, connection-scoped evidence of an actual local action. A routing
// Accepted event cannot create this evidence. It is consumed on acceptance
// and is never sufficient for a remote capability or an authority lease.
#[derive(Clone, Debug, PartialEq, Eq)]
struct LocalIntent {
    request: String,
    viewer: String,
    host: String,
    deadline: Instant,
}

// Only this module can manufacture the non-Clone, consumed evidence.
#[cfg(feature = "stage7-native-candidate")]
pub(crate) struct Stage7Intent(LocalIntent);

#[cfg(feature = "stage7-native-candidate")]
impl Stage7Intent {
    pub(crate) fn into_parts(self) -> (String, String, String, Instant) {
        (self.0.request, self.0.viewer, self.0.host, self.0.deadline)
    }
}

#[derive(Default)]
struct IntentGate {
    pending: Option<LocalIntent>,
}

impl IntentGate {
    fn before_send(&mut self, action: &Action) {
        // Withdrawal is local and takes precedence over any later relay ACK.
        if matches!(action, Action::Create(_) | Action::Decide(_, _) |
            Action::Cancel(_) | Action::End(_) | Action::Quit) {
            self.pending = None;
        }
    }

    fn record_ack(
        &mut self,
        action: &Action,
        ack: &Ack,
        prompt: Option<&Prompt>,
        local: &str,
        sent: Instant,
        now: Instant,
    ) -> Result<()> {
        if ack.result != Outcome::Ok {
            return Ok(());
        }
        let intent = match action {
            Action::Create(target) => LocalIntent {
                request: ack.request_id.clone(),
                viewer: local.to_owned(),
                host: target.clone(),
                deadline: sent + Duration::from_secs(60),
            },
            Action::Decide(id, true) => {
                let p = prompt.ok_or_else(|| fatal("missing local consent prompt"))?;
                if p.event.request_id != *id || p.event.target_id != local ||
                    p.event.request_id != ack.request_id || sent >= p.deadline {
                    return Err(fatal("local consent context mismatch"));
                }
                LocalIntent {
                    request: id.clone(),
                    viewer: p.event.requester_id.clone(),
                    host: p.event.target_id.clone(),
                    deadline: p.deadline,
                }
            }
            _ => return Ok(()),
        };
        if now >= intent.deadline || !valid_request(&intent.request) ||
            !valid_id(&intent.viewer) || !valid_id(&intent.host) ||
            intent.viewer == intent.host {
            return Err(fatal("local consent intent expired or invalid"));
        }
        self.pending = Some(intent);
        Ok(())
    }

    fn take_accepted(&mut self, event: &Event, now: Instant) -> Result<LocalIntent> {
        let intent = self.pending.take().ok_or_else(|| fatal("accepted without local intent"))?;
        if event.state != State::Accepted || now >= intent.deadline ||
            intent.request != event.request_id ||
            intent.viewer != event.requester_id || intent.host != event.target_id {
            return Err(fatal("accepted event does not match fresh local intent"));
        }
        Ok(intent)
    }

    fn consume_accepted(&mut self, event: &Event, now: Instant) -> Result<Instant> {
        Ok(self.take_accepted(event, now)?.deadline)
    }

    // Future native v2 control owner only: after the complete validated
    // routing ACK/batch, including any terminal events, has been applied.
    // Consumes the same actual local action evidence as v1, not a new
    // approval derived from an Accepted event or a UI command alone.
    #[cfg(feature = "stage7-native-candidate")]
    fn consume_stage7<'a>(
        &mut self,
        event: &Event,
        local: &str,
        now: Instant,
        control: &'a ConsentControl,
    ) -> Result<crate::consent_control::Stage7Consent<'a>> {
        let intent = self.take_accepted(event, now)?;
        control.register_stage7(Stage7Intent(intent), local)
            .ok_or_else(|| fatal("native consent withdrawn or already consumed"))
    }

    fn observe_terminal(&mut self, event: &Event) {
        if self.pending.as_ref().is_some_and(|p| p.request == event.request_id) {
            self.pending = None;
        }
    }
}

#[derive(Default)]
struct LocalState {
    multi_viewer: bool, // product GUI only; diagnostic pilot retains exclusivity
    prompt: Option<Prompt>,
    active: HashMap<String,(Event, Instant)>,
    retired: HashMap<String, Instant>,
    terminal: HashMap<String, (Event, Instant)>,
    cursor: String,
}

impl LocalState {
    fn allows(&self, action: &Action, entered: Instant, now: Instant, local: &str) -> bool {
        match action {
            Action::Create(target) => {
                target != local && self.prompt.is_none() &&
                    !self.active.values().any(|(e,_)|e.target_id==local) &&
                    (if self.multi_viewer {self.active.len()<5}else{self.active.is_empty()})
            }
            Action::End(id) => self.active.get(id).is_some_and(|(event, shown)| {
                event.request_id == *id
                    && entered >= *shown
                    && (event.requester_id == local || event.target_id == local)
            }),
            Action::Decide(id, _) | Action::Cancel(id) => self.prompt.as_ref().is_some_and(|p| {
                p.event.request_id == *id
                    && entered >= p.shown
                    && entered < p.deadline
                    && now < p.deadline
                    && match action {
                        Action::Decide(_, _) => p.event.target_id == local,
                        Action::Cancel(_) => p.event.requester_id == local,
                        _ => false,
                    }
            }),
            _ => false,
        }
    }

    #[cfg(test)]
    fn observe(&mut self, ack: Ack, sent: Instant, now: Instant, local: &str) -> Result<()> {
        self.observe_with_reporting(ack, sent, now, local, true)
            .map(|_| ())
    }

    fn observe_with_reporting(
        &mut self,
        ack: Ack,
        sent: Instant,
        now: Instant,
        local: &str,
        console: bool,
    ) -> Result<Vec<Event>> {
        let mut newly_reported = Vec::new();
        self.retired.retain(|_, until| now < *until);
        self.terminal.retain(|_, (_, until)| now < *until);
        let until = now + REMEMBER;
        if let Some(p) = &self.prompt {
            if !ack
                .pending
                .as_ref()
                .is_some_and(|event| event.request_id == p.event.request_id)
            {
                self.retired.insert(p.event.request_id.clone(), until);
                self.prompt = None;
            }
        }
        for event in ack.terminal {
            if event.state == State::Accepted {
                if let Some((active, _)) = self.active.get(&event.request_id) {
                    if active != &event {
                        return Err(fatal("active diagnostic state changed"));
                    }
                } else if self.terminal.contains_key(&event.request_id) {
                    return Err(fatal("ended diagnostic state was replayed as accepted"));
                } else {
                    if self.active.len()>=5 {
                        return Err(fatal("too many concurrent product sessions"));
                    }
                    self.active.insert(event.request_id.clone(),(event.clone(), now));
                    self.retired.insert(event.request_id.clone(), until);
                    newly_reported.push(event.clone());
                    if console {
                        println!("Accepted diagnostic request {}", event.request_id);
                        println!("end {}", event.request_id);
                    }
                }
                continue;
            }
            if event.state == State::Ended {
                if let Some((active, _)) = self.active.get(&event.request_id) {
                    // A replayed historical End may retire only its own
                    // request, never any other accepted E2E session.
                    if active.requester_id != event.requester_id ||
                       active.target_id != event.target_id {
                        return Err(fatal("active diagnostic participant mismatch"));
                    }
                    self.active.remove(&event.request_id);
                }
            } else if self.active.contains_key(&event.request_id) {
                return Err(fatal("active diagnostic state changed unexpectedly"));
            }
            if let Some((previous, _)) = self.terminal.get(&event.request_id) {
                if previous != &event {
                    return Err(fatal("terminal invitation changed"));
                }
            } else {
                if console {
                    println!(
                        "Request {}: {:?} (diagnostic only)",
                        event.request_id, event.state
                    );
                }
                self.retired.insert(event.request_id.clone(), until);
                self.terminal
                    .insert(event.request_id.clone(), (event.clone(), until));
                newly_reported.push(event);
            }
        }
        if let Some(event) = ack.pending {
            if self.retired.contains_key(&event.request_id) {
                return Err(fatal("retired invitation reappeared"));
            }
            // Anchor the deadline to the send time, conservatively charging
            // the entire round trip. Repeated snapshots cannot extend it.
            let deadline = sent + Duration::from_millis(event.remaining_ms);
            if let Some(p) = self.prompt.as_mut() {
                if p.event.request_id != event.request_id
                    || p.event.requester_id != event.requester_id
                    || p.event.target_id != event.target_id
                {
                    return Err(fatal("pending invitation changed"));
                }
                p.deadline = p.deadline.min(deadline);
            } else if deadline > now {
                if console {
                    if event.target_id == local {
                        println!("Incoming diagnostic consent from {}", event.requester_id);
                        println!(
                            "Expires in at most {} ms; no remote access.",
                            (deadline - now).as_millis()
                        );
                        println!("accept {}", event.request_id);
                        println!("decline {}", event.request_id);
                    } else {
                        println!("Outgoing diagnostic request to {}", event.target_id);
                        println!("cancel {}", event.request_id);
                    }
                }
                self.prompt = Some(Prompt {
                    event,
                    shown: now,
                    deadline,
                });
            } else {
                // Record the expired prompt without showing it or permitting
                // a decision, so later snapshots cannot extend the deadline.
                self.prompt = Some(Prompt {
                    event,
                    shown: now,
                    deadline,
                });
            }
        }
        if self.retired.len() > MAX_REMEMBERED || self.terminal.len() > MAX_REMEMBERED {
            return Err(fatal("local consent history capacity exceeded"));
        }
        self.cursor = ack.next_after;
        Ok(newly_reported)
    }
}

fn print_help() {
    println!("Commands: request DEVICE_ID | accept REQUEST_ID | decline REQUEST_ID");
    println!("          cancel REQUEST_ID | end REQUEST_ID | help | quit");
    println!("Diagnostic consent ONLY. No screen, input or actual remote session.");
}

fn input_worker() -> Receiver<(String, Instant)> {
    let (tx, rx) = mpsc::sync_channel(1);
    let _worker = thread::spawn(move || {
        let stdin = io::stdin();
        let mut input = stdin.lock();
        loop {
            let mut line = String::new();
            // Bound even local input. EOF, invalid UTF-8 or an oversized line
            // closes the foreground pilot rather than splitting commands.
            match (&mut input).take(257).read_line(&mut line) {
                Ok(n) if n > 0 && n <= 256 && line.ends_with('\n') => {}
                _ => break,
            }
            let Some(action) = parse_action(&line) else {
                eprintln!("Invalid command. Type help.");
                continue;
            };
            let quit = action == Action::Quit;
            match tx.try_send((line.trim().to_owned(), Instant::now())) {
                Ok(()) if quit => break,
                Ok(()) => {}
                Err(TrySendError::Full(_)) => eprintln!("Command queue busy; enter it again."),
                Err(TrySendError::Disconnected(_)) => break,
            }
        }
    });
    rx
}

// The diagnostic probe has no effect authority. It owns only public
// metadata and a temporary mTLS client. Cancel locally before dispatching
// withdrawal; a delayed network response cannot publish a result.
struct AuthorizationProbe<'scope> {
    control: &'scope ConsentControl,
    cancelled: Arc<AtomicBool>,
    request: String,
    worker: thread::ScopedJoinHandle<'scope, ()>,
}

impl Drop for AuthorizationProbe<'_> {
    fn drop(&mut self) {
        self.control.withdraw(&self.request);
        self.cancelled.store(true, Ordering::Release);
    }
}

fn probe_authorization(
    trusted: &identity::tls_desktop::TrustedMaterial,
    event: Event,
    deadline: Instant,
    cancelled: &AtomicBool,
    stop: &AtomicBool,
    control: &ConsentControl,
    events: &mpsc::Sender<Value>,
    origin: Option<&str>,
    frames: Option<&SyncSender<ProductScreenTile>>,
    input_events: Option<&Arc<Mutex<Receiver<ProductInputEvent>>>>,
    file_events: Option<&Arc<Mutex<Receiver<ProductFileWork>>>>,
) {
    #[cfg(feature="product-session")]
    {
        product_session::run(trusted,event.clone(),deadline,cancelled,stop,control,events,origin,frames,input_events,file_events);
        return;
    }
    #[cfg(target_os = "macos")]
    {
        macos_viewer::run(trusted,event,deadline,cancelled,stop,control,events,origin,frames,input_events,file_events);
        return;
    }
    #[cfg(windows)]
    {
    #[cfg(not(feature="product-session"))]
    let _ = (origin,frames,input_events,file_events);
    let live = || !cancelled.load(Ordering::Acquire)
        && !stop.load(Ordering::Acquire)
        && control.live(&event.request_id,Instant::now());
    let setup_live = || live() && Instant::now() < deadline;
    let report = |kind: &str, ok: bool, error: Option<&str>| {
        if live() {
            let _ = events.send(json!({
                "type":kind,"request_id":event.request_id,"ok":ok,"error":error
            }));
        }
    };
    if !setup_live() { return; }
    let pins = match trusted.current_pins(
        &event.request_id, &event.requester_id, &event.target_id,
    ) {
        Ok(pins) => {
            report("peer_pins",true,None);
            pins
        }
        Err(err) => {
            report("peer_pins",false,Some(&err.to_string()));
            return;
        }
    };
    if !setup_live() { return; }
    let result = trusted.prepare_session_authority(
        &event.request_id, &event.requester_id, &event.target_id, &pins,
    );
    let mut authority = match result {
        Ok(authority) => authority,
        Err(_) => {
            report("authorization_probe",false,Some("independent authority verification failed"));
            return;
        }
    };
    if !setup_live() { return; }
    // Only the separately configured candidate server can return positive
    // observations. This worker never provides media or input capability.
    let Some(admission)=control.begin(&event.request_id,Some(deadline)) else{return;};
    let joined=authority.join().is_ok();
    if !admission.finish(joined,authority.paired_until(Instant::now()),Some(deadline)){
        let _=events.send(json!({"type":"authorization_probe","request_id":event.request_id,"ok":false,"error":"session authorization denied or withdrawn"}));
        let _=authority.stop();
        return;
    }
    let mut paired = false;
    loop {
        if !live() || (!paired && Instant::now() >= deadline) {
            break;
        }
        let now = Instant::now();
        if authority.paired_until(now).is_some() {
            if !paired {
                paired = true;
                report("authorization_probe",true,None);
            }
        } else if paired {
            report("authorization_probe",false,Some("authorization expired"));
            break;
        }
        // Cancellation is observed locally, independent of the next network
        // request. A renewal failure never permits a new join.
        for _ in 0..5 {
            if !live() { break; }
            thread::sleep(Duration::from_millis(100));
        }
        if !live() || (!paired && Instant::now() >= deadline) {
            break;
        }
        let setup=if paired{None}else{Some(deadline)};
        let Some(admission)=control.begin(&event.request_id,setup) else{break;};
        let renewed=authority.renew().is_ok();
        if !admission.finish(renewed,authority.paired_until(Instant::now()),setup){
            report("authorization_probe",false,Some("authorization expired or revoked"));
            break;
        }
    }
    control.withdraw(&event.request_id);
    // Local state and status are closed before waiting on best-effort Stop.
    let _ = events.send(json!({"type":"authorization_probe","request_id":event.request_id,
        "ok":false,"error":"authorization retired"}));
    let _ = authority.stop();
    }
}

fn exchange(
    socket: &mut super::Socket,
    local: &str,
    stop: &AtomicBool,
    input: &Receiver<(String, Instant)>,
    events: Option<&mpsc::Sender<Value>>,
    trusted: Option<&identity::tls_desktop::TrustedMaterial>,
    control: Option<&ConsentControl>,
    origin: Option<&str>,
    frames: Option<&SyncSender<ProductScreenTile>>,
    input_events: Option<&Arc<Mutex<Receiver<ProductInputEvent>>>>,
    file_events: Option<&Arc<Mutex<Receiver<ProductFileWork>>>>,
    #[cfg(any(feature="product-session",target_os="macos"))]
    password_attempts: Option<&Receiver<ProductPasswordAttempt>>,
) -> Result<()> {
    thread::scope(|scope| {
    #[cfg(any(feature="product-session",target_os="macos"))]
    let (password_ok_tx,password_ok_rx)=mpsc::channel::<String>();
    #[cfg(any(feature="product-session",target_os="macos"))]
    let mut password_started=String::new();
    #[cfg(any(feature="product-session",target_os="macos"))]
    let mut host_password_worker:Option<thread::ScopedJoinHandle<'_,()>>=None;
    #[cfg(any(feature="product-session",target_os="macos"))]
    let mut viewer_password_worker:Option<thread::ScopedJoinHandle<'_,()>>=None;
    let mut state=LocalState {multi_viewer:cfg!(feature="product-session"),
        ..LocalState::default()};
    let mut intent = IntentGate::default();
    let mut probes:HashMap<String,AuthorizationProbe<'_>>=HashMap::new();
    #[cfg(feature="product-session")]
    let routes=Arc::new(session_router::Routes::default());
    #[cfg(feature="product-session")]
    let router_shutdown=Arc::new(AtomicBool::new(false));
    #[cfg(feature="product-session")]
    let _router_guard=session_router::Shutdown(router_shutdown.clone());
    #[cfg(feature="product-session")]
    if let (Some(rx),Some(control),Some(events))=(input_events,control,events){
        let rx=rx.clone();
        let routes=routes.clone();
        let shutdown=router_shutdown.clone();
        scope.spawn(move ||routes.input_loop(&rx,&shutdown,stop,control,events));
    }
    #[cfg(feature="product-session")]
    if let (Some(rx),Some(control),Some(events))=(file_events,control,events){
        let rx=rx.clone();
        let routes=routes.clone();
        let shutdown=router_shutdown.clone();
        scope.spawn(move ||routes.file_loop(&rx,&shutdown,stop,control,events));
    }
    for seq in 1..=u64::MAX {
        if wait(stop, TICK) {
            for p in probes.values(){
                p.control.withdraw(&p.request);
                p.cancelled.store(true, Ordering::Release);
            }
            let _ = socket.close(None);
            return Ok(());
        }
        let mut action = Action::Poll(state.cursor.clone());
        match input.try_recv() {
            Err(TryRecvError::Disconnected) => {
                for p in probes.values(){
                    p.control.withdraw(&p.request);
                    p.cancelled.store(true, Ordering::Release);
                }
                let _ = socket.close(None);
                return Ok(());
            }
            Ok((command, entered)) => match parse_action(&command) {
                Some(Action::Quit) => {
                    for p in probes.values(){
                        p.control.withdraw(&p.request);
                        p.cancelled.store(true, Ordering::Release);
                    }
                    let _ = socket.close(None);
                    return Ok(());
                }
                Some(Action::Help) => {
                    if events.is_none() {
                        print_help();
                    }
                }
                Some(candidate) if state.allows(&candidate, entered, Instant::now(), local) => {
                    action = candidate;
                }
                _ => {
                    if events.is_none() {
                        eprintln!("No matching live invitation or invalid local action.");
                    }
                    if let Some(events) = events {
                        let _ = events.send(json!({"type":"action_rejected"}));
                    }
                }
            },
            Err(TryRecvError::Empty) => {}
        }
        let finished:Vec<String>=probes.iter()
            .filter(|(_,p)|p.worker.is_finished())
            .map(|(request,_)|request.clone()).collect();
        for request in finished {
            probes.remove(&request);
            #[cfg(feature="product-session")]
            routes.unregister(&request);
        }
        #[cfg(any(feature="product-session",target_os="macos"))]
        {
            if let Ok(id)=password_ok_rx.try_recv(){
                if let Some(prompt)=state.prompt.as_ref(){
                    if matches!(action,Action::Poll(_)) &&
                       crate::product_password::enabled().unwrap_or(false) &&
                       prompt.event.request_id==id && prompt.event.target_id==local &&
                       state.allows(&Action::Decide(id.clone(),true),
                           Instant::now(),Instant::now(),local){
                        action=Action::Decide(id,true);
                    }
                }
            }
        }
        // Ending ONE request must not retire another E2E session.
        // Creating another request never withdraws existing grants.
        if let Action::End(ref request)=action {
            if let Some(p)=probes.get(request){
                p.control.withdraw(&p.request);
                p.cancelled.store(true,Ordering::Release);
            }
        }
        intent.before_send(&action);
        let frame = action.frame(seq)?;
        let sent = Instant::now();
        send(socket, frame)?;
        let ack: Ack = receive(socket)?;
        validate_ack(&ack, seq, &action, local)?;
        intent.record_ack(&action, &ack, state.prompt.as_ref(), local, sent, Instant::now())?;
        let operation = if matches!(action, Action::Poll(_)) {
            None
        } else {
            Some((
                format!("{:?}", ack.result).to_ascii_lowercase(),
                ack.request_id.clone(),
            ))
        };
        if events.is_none() {
            println!("Heartbeat {seq}: ACK");
            if !matches!(action, Action::Poll(_)) {
                println!("Operation: {:?} {}", ack.result, ack.request_id);
            }
        }
        let changed =
            state.observe_with_reporting(ack, sent, Instant::now(), local, events.is_none())?;
        if let Some(control) = control {
            if !control.refresh(sent,Instant::now()) {
                return Err(fatal("routing freshness lost; local authorization retired"));
            }
        }
        #[cfg(any(feature="product-session",target_os="macos"))]
        {
            if let (Some(prompt),Some(trusted),Some(origin))=
                (state.prompt.as_ref(),trusted,origin){
                if prompt.deadline>Instant::now() {
                    // Host establishes one pending-only E2E password channel
                    // ONLY after an explicit saved-password opt-in.
                    if prompt.event.target_id==local &&
                       password_started!=prompt.event.request_id &&
                       crate::product_password::enabled().unwrap_or(false) {
                        password_started=prompt.event.request_id.clone();
                        let event=prompt.event.clone();
                        let success=password_ok_tx.clone();
                        host_password_worker=Some(scope.spawn(move ||{
                            password_worker(trusted,event,origin,None,success,events);
                        }));
                    }
                    if prompt.event.requester_id==local {
                        if let Some(rx)=password_attempts{
                            if let Ok(attempt)=rx.try_recv(){
                                if attempt.request_id==prompt.event.request_id &&
                                   !viewer_password_worker.as_ref().is_some_and(|w|!w.is_finished()) {
                                    let event=prompt.event.clone();
                                    let success=password_ok_tx.clone();
                                    viewer_password_worker=Some(scope.spawn(move ||{
                                        password_worker(trusted,event,origin,
                                            Some(attempt.password),success,events);
                                    }));
                                }
                            }
                        }
                    }
                }
            }
        }
        // Do not emit an accepted event or contact Authority until the
        // native worker has consumed matching local intent. On failure the
        // caller closes the link; no diagnostic state survives reconnect.
        let mut accepted_deadline = None;
        for event in &changed {
            if event.state == State::Accepted {
                accepted_deadline = Some(intent.consume_accepted(event, Instant::now())?);
            } else {
                intent.observe_terminal(event);
                if let Some(p)=probes.get(&event.request_id){
                    p.control.withdraw(&p.request);
                    p.cancelled.store(true,Ordering::Release);
                }
                if let Some(control) = control {
                    control.withdraw(&event.request_id);
                }
            }
        }
        // Never start a probe for an accepted request already retired
        // in the same response batch.
        let accepted_deadline = accepted_deadline.filter(|_| {
            changed.iter().any(|e| e.state == State::Accepted &&
                !changed.iter().any(|other| other.request_id == e.request_id &&
                    other.state != State::Accepted))
        });
        let mut accepted_deadline = accepted_deadline;
        if let Some(events) = events {
            if let Some((result, request_id)) = operation {
                let _ = events
                    .send(json!({"type":"operation","result":result,"request_id":request_id}));
            }
            for event in changed {
                let _ = events.send(json!({"type":"terminal",
                    "request_id":event.request_id,
                    "requester_id":event.requester_id,
                    "target_id":event.target_id,
                    "state":format!("{:?}", event.state).to_ascii_lowercase()}));
                if event.state == State::Accepted {
                    if let (Some(trusted), Some(deadline), Some(control)) = (trusted, accepted_deadline.take(), control) {
                        if !control.live(&event.request_id,Instant::now()) { continue; }
                        // Each E2E session has its own Authority worker and
                        // exact request-ID keyed input/file receivers.
                        if !probes.contains_key(&event.request_id) && probes.len()<5 {
                            let cancelled=Arc::new(AtomicBool::new(false));
                            let cancel=cancelled.clone();
                            let request=event.request_id.clone();
                            #[cfg(feature="product-session")]
                            {
                                if let Some((session_input,session_files))=routes.register(&request){
                                    let worker=scope.spawn(move || {
                                        probe_authorization(trusted,event,deadline,&cancel,stop,
                                            control,events,origin,frames,Some(&session_input),Some(&session_files));
                                    });
                                    probes.insert(request.clone(),AuthorizationProbe{
                                        control,cancelled,request,worker
                                    });
                                }else{
                                    let _=events.send(json!({"type":"product_session",
                                        "request_id":request,"ok":false,
                                        "message":"session routing capacity exhausted"}));
                                }
                            }
                            #[cfg(not(feature="product-session"))]
                            {
                                let worker=scope.spawn(move || {
                                    probe_authorization(trusted,event,deadline,&cancel,stop,
                                        control,events,origin,frames,input_events,file_events);
                                });
                                probes.insert(request.clone(),AuthorizationProbe{
                                    control,cancelled,request,worker
                                });
                            }
                        }else{
                            let _=events.send(json!({"type":"authorization_probe",
                                "request_id":event.request_id,"ok":false,
                                "error":"concurrent session limit reached"}));
                        }
                    }
                }
            }
            if let Some(prompt) = state
                .prompt
                .as_ref()
                .filter(|p| p.deadline > Instant::now())
            {
                let _ = events.send(json!({"type":"pending",
                    "request_id":prompt.event.request_id,
                    "requester_id":prompt.event.requester_id,
                    "target_id":prompt.event.target_id,
                    "remaining_ms":prompt.deadline.saturating_duration_since(Instant::now()).as_millis() as u64}));
            } else {
                let _ = events.send(json!({"type":"idle"}));
            }
        }
    }
    Err(fatal("sequence exhausted"))
    })
}

// Deliberately no automatic reconnect in this first interactive pilot.
// A new explicit invocation is needed after link loss, dropping all input
// and prompt state. The ordinary --connect mode still reconnects normally.
pub fn run(address: &str) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err("consent pilot requires an interactive local console".into());
    }
    let (mut url, host) = hello::endpoint(address)?;
    if !hello::probe(address)?.registration_enabled {
        return Err("restricted server pilot is unavailable".into());
    }
    let key = identity::registration_key()?;
    let config = tls_config().map_err(super::failure_text)?;
    url.set_scheme("wss").map_err(|_| "invalid WSS scheme")?;
    url.set_path("/v1/devices/connect");
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    ctrlc::set_handler(move || flag.store(true, Ordering::SeqCst))?;
    let (mut socket, welcome) =
        authenticate(&url, &host, config, &key, PROTOCOL, &None).map_err(super::failure_text)?;
    println!("Authenticated: {}", welcome.device_id);
    print_help();
    let input = input_worker();
    match exchange(&mut socket, &welcome.device_id, &stop, &input, None, None, None, None, None, None, None,
    #[cfg(any(feature="product-session",target_os="macos"))] None) {
        Ok(()) => {
            println!("Consent pilot stopped.");
            Ok(())
        }
        Err(Failure::Retry(error) | Failure::Fatal(error)) => {
            Err(format!("{error}; consent cleared. Restart explicitly.").into())
        }
    }
}

/// Explicit GUI transport for the existing restricted LAN consent pilot.
/// The GUI supplies local actions, but cannot bypass LocalState::allows or the
/// server's authenticated device allowlist. This never enables remote access.
pub fn run_ui(
    address: &str,
    input: Receiver<(String, Instant)>,
    events: mpsc::Sender<Value>,
    expected_id: &str,
    trusted: Option<&identity::tls_desktop::TrustedMaterial>,
    control: &ConsentControl,
    frames: Option<SyncSender<ProductScreenTile>>,
    input_events: Option<Arc<Mutex<Receiver<ProductInputEvent>>>>,
    file_events: Option<Arc<Mutex<Receiver<ProductFileWork>>>>,
    #[cfg(any(feature="product-session",target_os="macos"))]
    password_attempts: Option<Receiver<ProductPasswordAttempt>>,
) -> std::result::Result<(), Box<dyn std::error::Error>> {
    if !valid_id(expected_id) {
        return Err("invalid server-issued device ID".into());
    }
    let (mut url, host) = hello::endpoint(address)?;
    if !hello::probe(address)?.registration_enabled {
        return Err("restricted server pilot is unavailable".into());
    }
    let key = identity::registration_key()?;
    let config = tls_config().map_err(super::failure_text)?;
    url.set_scheme("wss").map_err(|_| "invalid WSS scheme")?;
    url.set_path("/v1/devices/connect");
    if control.stopped() { return Err("local owner stopped".into()); }
    let stop = control.stop_flag();
    let expected = Some(expected_id.to_owned());
    let (mut socket, welcome) = authenticate(&url, &host, config, &key, PROTOCOL, &expected)
        .map_err(super::failure_text)?;
    let now=Instant::now();
    if !control.refresh(now,now) {
        let _=socket.close(None);
        return Err("local owner stopped".into());
    }
    let _ = events.send(json!({"type":"connected","device_id":welcome.device_id}));
    let result=exchange(
        &mut socket,
        &welcome.device_id,
        stop,
        &input,
        Some(&events),
        trusted,
        Some(control),
        Some(address),
        frames.as_ref(),
        input_events.as_ref(),
        file_events.as_ref(),
        #[cfg(any(feature="product-session",target_os="macos"))]
        password_attempts.as_ref(),
    );
    control.stop();
    result.map_err(|failure| format!("{}; consent cleared", super::failure_text(failure)).into())
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOCAL: &str = "550591858";

    #[test]
    fn accepted_requires_exact_fresh_local_intent_and_is_one_use() {
        let now = Instant::now();
        let request = "ab".repeat(32);
        let viewer = "123456789";
        let host = "987654321";
        let accepted = Event {
            request_id: request.clone(), requester_id: viewer.into(),
            target_id: host.into(), state: State::Accepted, remaining_ms: 0,
        };
        let make = || IntentGate { pending: Some(LocalIntent {
            request: request.clone(), viewer: viewer.into(), host: host.into(),
            deadline: now + Duration::from_secs(1),
        }) };
        assert!(IntentGate::default().consume_accepted(&accepted, now).is_err());
        let mut gate = make();
        assert!(gate.consume_accepted(&accepted, now).is_ok());
        assert!(gate.consume_accepted(&accepted, now).is_err());
        assert!(make().consume_accepted(&accepted, now + Duration::from_secs(1)).is_err());
        let mut wrong = accepted.clone();
        wrong.target_id = "111111111".into();
        assert!(make().consume_accepted(&wrong, now).is_err());
        wrong = accepted.clone();
        wrong.request_id = "cd".repeat(32);
        assert!(make().consume_accepted(&wrong, now).is_err());
        let mut gate = make();
        gate.before_send(&Action::Cancel(request.clone()));
        assert!(gate.consume_accepted(&accepted, now).is_err());
        let mut gate = make();
        gate.before_send(&Action::End(request.clone()));
        assert!(gate.consume_accepted(&accepted, now).is_err());
    }

    #[cfg(feature = "stage7-native-candidate")]
    #[test]
    fn native_guard_requires_consumed_intent_and_shares_withdrawal() {
        let now = Instant::now();
        let request = "ab".repeat(32);
        let viewer = "123456789";
        let host = "987654321";
        let accepted = Event {
            request_id: request.clone(), requester_id: viewer.into(),
            target_id: host.into(), state: State::Accepted, remaining_ms: 0,
        };
        let control = ConsentControl::default();
        let parent=Arc::new(crate::stage7_native_owner::Cell::new());
        assert!(control.bind_stage7_control(Arc::clone(&parent)));
        assert!(control.refresh_stage7(&parent,now,now));
        assert!(IntentGate::default().consume_stage7(&accepted, viewer, now, &control).is_err());
        let make = || IntentGate { pending: Some(LocalIntent {
            request: request.clone(), viewer: viewer.into(), host: host.into(),
            deadline: now + Duration::from_secs(5),
        }) };
        let mut gate = make();
        let mut wrong = accepted.clone();
        wrong.target_id = "111111111".into();
        assert!(gate.consume_stage7(&wrong, viewer, now, &control).is_err());
        assert!(gate.consume_stage7(&accepted, viewer, now, &control).is_err());
        let mut gate = make();
        let consent = gate.consume_stage7(&accepted, viewer, now, &control).unwrap();
        assert!(gate.consume_stage7(&accepted, viewer, now, &control).is_err());
        assert!(make().consume_stage7(&accepted, viewer, now, &control).is_err());
        control.withdraw(&request);
        assert!(consent.cancellation().cancelled());
    }

    #[test]
    fn intent_created_only_from_matching_local_operation() {
        let now = Instant::now();
        let viewer = "123456789";
        let host = "987654321";
        let id = "ab".repeat(32);
        let event = Event {
            request_id: id.clone(), requester_id: viewer.into(),
            target_id: host.into(), state: State::Pending, remaining_ms: 60000,
        };
        let prompt = Prompt { event: event.clone(), shown: now, deadline: now + Duration::from_secs(60) };
        let mut ack = Ack {
            kind: "ack".into(), seq: 1, result: Outcome::Ok,
            request_id: id.clone(), pending: None, terminal: vec![], next_after: String::new(),
        };
        let mut gate = IntentGate::default();
        gate.record_ack(&Action::Poll(String::new()), &ack, None, viewer, now, now).unwrap();
        assert!(gate.pending.is_none());
        gate.record_ack(&Action::Create(host.into()), &ack, None, viewer, now, now).unwrap();
        assert_eq!(gate.pending.as_ref().unwrap().host, host);
        gate.before_send(&Action::Decide(id.clone(), true));
        assert!(gate.record_ack(&Action::Decide(id.clone(), true), &ack, None, host, now, now).is_err());
        assert!(gate.record_ack(&Action::Decide(id.clone(), true), &ack, Some(&prompt), viewer, now, now).is_err());
        gate.record_ack(&Action::Decide(id.clone(), true), &ack, Some(&prompt), host, now, now).unwrap();
        assert_eq!(gate.pending.as_ref().unwrap().viewer, viewer);
        gate.before_send(&Action::Decide(id.clone(), false));
        gate.record_ack(&Action::Decide(id.clone(), false), &ack, Some(&prompt), host, now, now).unwrap();
        assert!(gate.pending.is_none());
        ack.result = Outcome::Rejected;
        gate.record_ack(&Action::Create(host.into()), &ack, None, viewer, now, now).unwrap();
        assert!(gate.pending.is_none());
    }
    const PEER: &str = "241420740";

    fn id() -> String {
        "a".repeat(64)
    }

    fn pending(ms: u64) -> Event {
        Event {
            request_id: id(),
            requester_id: PEER.into(),
            target_id: LOCAL.into(),
            state: State::Pending,
            remaining_ms: ms,
        }
    }

    fn ack(pending: Option<Event>) -> Ack {
        Ack {
            kind: "ack".into(),
            seq: 1,
            result: Outcome::Ok,
            request_id: String::new(),
            pending,
            terminal: Vec::new(),
            next_after: String::new(),
        }
    }

    #[test]
    fn parses_only_explicit_commands() {
        assert_eq!(
            parse_action("request 241420740"),
            Some(Action::Create(PEER.into()))
        );
        assert_eq!(
            parse_action(&format!("accept {}", id())),
            Some(Action::Decide(id(), true))
        );
        assert_eq!(
            parse_action(&format!("decline {}", id())),
            Some(Action::Decide(id(), false))
        );
        assert_eq!(
            parse_action(&format!("cancel {}", id())),
            Some(Action::Cancel(id()))
        );
        assert_eq!(
            parse_action(&format!("end {}", id())),
            Some(Action::End(id()))
        );
        for bad in [
            "accept",
            "end",
            "yes",
            "request 041420740",
            "accept AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "request 241420740 extra",
        ] {
            assert!(parse_action(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn validates_ack_shape_and_actor() {
        let good = r#"{"type":"ack","seq":1,"result":"ok","request_id":"","pending":null,"terminal":[],"next_after":""}"#;
        let parsed: Ack = serde_json::from_str(good).unwrap();
        let poll = Action::Poll(String::new());
        assert!(validate_ack(&parsed, 1, &poll, LOCAL).is_ok());
        assert!(validate_ack(&parsed, 2, &poll, LOCAL).is_err());

        for bad in [
            good.replace("\"pending\":null,", ""),
            good.replace("\"seq\":1", "\"seq\":1,\"seq\":1"),
            good.replace("\"terminal\":[]", "\"terminal\":null"),
            good.replace("\"seq\":1", "\"Seq\":1"),
            good.replace("\"result\":\"ok\"", "\"result\":\"unexpected\""),
        ] {
            assert!(serde_json::from_str::<Ack>(&bad).is_err(), "{bad}");
        }

        let mut event = pending(1000);
        event.target_id = "999999999".into();
        assert!(validate_ack(&ack(Some(event)), 1, &poll, LOCAL).is_err());
        assert!(validate_ack(&ack(Some(pending(60001))), 1, &poll, LOCAL).is_err());
        assert!(validate_ack(&ack(Some(pending(0))), 1, &poll, LOCAL).is_err());
    }

    #[test]
    fn requires_fresh_explicit_local_action() {
        let base = Instant::now();
        let shown = base + Duration::from_millis(10);
        let mut state = LocalState::default();
        state
            .observe(ack(Some(pending(1000))), base, shown, LOCAL)
            .unwrap();
        let accept = Action::Decide(id(), true);
        assert!(!state.allows(&accept, base, shown, LOCAL));
        assert!(state.allows(&accept, shown, shown, LOCAL));
        assert!(!state.allows(&Action::Cancel(id()), shown, shown, LOCAL));
        assert!(!state.allows(&accept, shown, shown, PEER));
        assert!(!state.allows(&Action::Decide("b".repeat(64), true), shown, shown, LOCAL));

        state
            .observe(ack(Some(pending(60000))), shown, shown, LOCAL)
            .unwrap();
        let expired = base + Duration::from_secs(1);
        assert!(!state.allows(&accept, shown, expired, LOCAL));
        state.observe(ack(None), expired, expired, LOCAL).unwrap();
        assert!(!state.allows(&accept, expired, expired, LOCAL));
        assert!(state
            .observe(ack(Some(pending(1000))), expired, expired, LOCAL)
            .is_err());
    }

    #[test]
    fn terminal_outcome_is_immutable() {
        let now = Instant::now();
        let mut state = LocalState::default();
        let mut event = pending(0);
        event.state = State::Declined;
        let mut first = ack(None);
        first.terminal.push(event.clone());
        state.observe(first, now, now, LOCAL).unwrap();

        let mut repeated = ack(None);
        repeated.terminal.push(event.clone());
        state.observe(repeated, now, now, LOCAL).unwrap();
        assert_eq!(state.terminal.len(), 1);

        event.state = State::Accepted;
        let mut conflict = ack(None);
        conflict.terminal.push(event);
        assert!(state.observe(conflict, now, now, LOCAL).is_err());
    }

    #[test]
    fn new_connection_has_no_pending_decision() {
        let state = LocalState::default();
        let now = Instant::now();
        assert!(!state.allows(&Action::Decide(id(), true), now, now, LOCAL));
        assert!(!state.allows(&Action::Cancel(id()), now, now, LOCAL));
    }
}

#[cfg(test)]
mod session_tests {
    use super::*;

    const LOCAL: &str = "550591858";
    const REMOTE: &str = "241420740";

    fn event(state: State) -> Event {
        Event {
            request_id: "b".repeat(64),
            requester_id: LOCAL.to_string(),
            target_id: REMOTE.to_string(),
            state,
            remaining_ms: 0,
        }
    }

    fn reply(event: Event) -> Ack {
        Ack {
            kind: "ack".into(),
            seq: 1,
            result: Outcome::Ok,
            request_id: String::new(),
            pending: None,
            terminal: vec![event],
            next_after: String::new(),
        }
    }

    #[test]
    fn accepted_session_can_be_ended_by_either_side_and_not_replayed() {
        let now = Instant::now();
        for user in [LOCAL, REMOTE] {
            let mut state = LocalState::default();
            let accepted = event(State::Accepted);
            let first = state
                .observe_with_reporting(reply(accepted.clone()), now, now, user, false)
                .unwrap();
            assert_eq!(first, vec![accepted.clone()]);
            assert!(!state.active.is_empty());
            assert!(state.allows(&Action::End(accepted.request_id.clone()), now, now, user));
            assert!(!state.allows(&Action::End("a".repeat(64)), now, now, user));
            assert!(!state.allows(&Action::Create("123456789".into()), now, now, user));
            let repeat = state
                .observe_with_reporting(reply(accepted.clone()), now, now, user, false)
                .unwrap();
            assert!(repeat.is_empty());
            let ended = event(State::Ended);
            let ended_events = state
                .observe_with_reporting(reply(ended.clone()), now, now, user, false)
                .unwrap();
            assert_eq!(ended_events, vec![ended.clone()]);
            assert!(state.active.is_empty());
            assert!(!state.allows(&Action::End(accepted.request_id.clone()), now, now, user));
            assert!(state.allows(&Action::Create("123456789".into()), now, now, user));
            let again = state
                .observe_with_reporting(reply(ended), now, now, user, false)
                .unwrap();
            assert!(again.is_empty());
            assert!(state.observe(reply(accepted), now, now, user).is_err());
        }
    }

    #[test]
    fn end_ack_requires_exact_request_id_and_ended_outcome() {
        let id = "b".repeat(64);
        let action = Action::End(id.clone());
        let good = Ack {
            kind: "ack".into(),
            seq: 1,
            result: Outcome::Ok,
            request_id: id.clone(),
            pending: None,
            terminal: vec![event(State::Ended)],
            next_after: String::new(),
        };
        assert!(validate_ack(&good, 1, &action, LOCAL).is_ok());
        let mut mismatch = good.clone();
        mismatch.request_id = "a".repeat(64);
        assert!(validate_ack(&mismatch, 1, &action, LOCAL).is_err());
        let mut wrong_state = good;
        wrong_state.terminal[0].state = State::Accepted;
        assert!(validate_ack(&wrong_state, 1, &action, LOCAL).is_err());
    }
}
