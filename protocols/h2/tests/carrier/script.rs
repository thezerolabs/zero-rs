//! A handler that does what a test tells it and records what it is told.

use std::collections::HashSet;

use bytes::Bytes;
use zero_rs_h2::H2Carrier;
use zr_core::Nanos;
use zr_gateway::{Charge, Dispatch, Outbound};
use zr_http::{HttpHandler, HttpOut, HttpRequest, HttpResponse};

/// The name of the carrier under test.
pub type Carrier = H2Carrier<Script>;

/// A function that answers a request: it is given the stream and the
/// request, and returns what the handler says.
pub type Respond = Box<dyn FnMut(u64, &HttpRequest) -> Vec<HttpOut> + Send>;

/// What the handler does with a request.
pub enum Answer {
    /// Answers at once: 200 with the request's body, or a tunnel for an
    /// extended CONNECT.
    Echo,
    /// Says nothing. The test answers later.
    Hold,
    /// Answers at once with what this returns.
    With(Respond),
}

/// The scripted handler.
pub struct Script {
    pub answer: Answer,
    /// The body limit for every request whose path is not in `limits`.
    pub limit: usize,
    /// Body limits by path.
    pub limits: Vec<(&'static str, usize)>,
    /// Whether tunnel data is sent straight back.
    pub echo_tunnel: bool,
    /// Every request handed over.
    pub requests: Vec<(u64, HttpRequest)>,
    /// Every piece of tunnel data handed over.
    pub tunnel: Vec<(u64, Vec<u8>)>,
    /// Every stream reported closed.
    pub closed: Vec<u64>,
    /// Every time the handler was ticked.
    pub ticks: Vec<Nanos>,
    /// How many outbound messages were delivered.
    pub delivered: usize,
    /// What to ask for when the next outbound message is delivered.
    pub pending: Vec<HttpOut>,
    /// When the handler wants a tick.
    pub timer: Option<Nanos>,
    /// What to ask for at the next tick.
    pub at_tick: Vec<HttpOut>,
    /// The stream of every head looked at.
    pub heads: Vec<u64>,
    /// The stream of every request checked via `holding_body`.
    pub holding_bodies: Vec<u64>,
    /// For each request handed over with the charge that holds its body:
    /// what the charge held, and what the budget had charged, then.
    pub handed: Vec<(usize, usize)>,
    /// The exchanges the handler holds: handed over and not ended.
    held: HashSet<u64>,
}

/// Whether a request is turned down at its head: one for a path under
/// `/private` that carries no `authorization` field.
pub fn turned_down(head: &HttpRequest) -> bool {
    head.path_str().starts_with("/private") && head.headers.get("authorization").is_none()
}

/// The answer to a request turned down at its head.
pub fn who_are_you() -> HttpResponse {
    HttpResponse::text(401, "who are you?\n").header("www-authenticate", "Bearer")
}

impl Script {
    pub fn new(answer: Answer) -> Script {
        Script {
            answer,
            limit: 1 << 20,
            limits: Vec::new(),
            echo_tunnel: true,
            requests: Vec::new(),
            tunnel: Vec::new(),
            closed: Vec::new(),
            ticks: Vec::new(),
            delivered: 0,
            pending: Vec::new(),
            timer: None,
            at_tick: Vec::new(),
            heads: Vec::new(),
            holding_bodies: Vec::new(),
            handed: Vec::new(),
            held: HashSet::new(),
        }
    }

    /// A handler that answers each request with what `answer` returns.
    pub fn with(answer: impl FnMut(u64, &HttpRequest) -> Vec<HttpOut> + Send + 'static) -> Script {
        Script::new(Answer::With(Box::new(answer)))
    }

    /// The exchanges the handler still holds, in order.
    pub fn held(&self) -> Vec<u64> {
        let mut held: Vec<u64> = self.held.iter().copied().collect();
        held.sort_unstable();
        held
    }

    /// The request that was handed over on a stream.
    pub fn request(&self, stream: u64) -> &HttpRequest {
        self.requests
            .iter()
            .find(|(id, _)| *id == stream)
            .map(|(_, request)| request)
            .unwrap_or_else(|| panic!("no request was handed over on stream {stream}"))
    }

    /// All the tunnel data handed over for a stream.
    pub fn tunnel_bytes(&self, stream: u64) -> Vec<u8> {
        self.tunnel
            .iter()
            .filter(|(id, _)| *id == stream)
            .flat_map(|(_, data)| data.iter().copied())
            .collect()
    }

    /// Passes on what the handler asks for, noting which exchanges that
    /// ends as the handler sees it.
    fn emit(&mut self, outs: Vec<HttpOut>, out: &mut Vec<HttpOut>) {
        for item in outs {
            match &item {
                HttpOut::Response { stream, .. }
                | HttpOut::End { stream }
                | HttpOut::Reset { stream } => {
                    self.held.remove(stream);
                }
                HttpOut::Head { .. } | HttpOut::Tunnel { .. } | HttpOut::Data { .. } => {}
            }
            out.push(item);
        }
    }
}

impl HttpHandler for Script {
    fn head(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        _: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        self.heads.push(stream);
        turned_down(head).then(who_are_you)
    }

    fn holding_body(
        &mut self,
        stream: u64,
        head: &HttpRequest,
        _: &mut dyn Dispatch,
    ) -> Option<HttpResponse> {
        self.holding_bodies.push(stream);
        (head.path_str() == "/deny-body" && head.headers.get("authorization").is_none())
            .then(who_are_you)
    }

    fn body_limit(&self, _stream: u64, head: &HttpRequest) -> usize {
        assert!(head.body.is_empty(), "the head has a body");
        self.limits
            .iter()
            .find(|(path, _)| path.as_bytes() == &head.path[..])
            .map_or(self.limit, |(_, limit)| *limit)
    }

    fn request_held(
        &mut self,
        stream: u64,
        request: HttpRequest,
        charge: Charge,
        gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.handed.push((charge.bytes(), gateway.budget().used()));
        drop(charge);
        self.request(stream, request, gateway, out);
    }

    fn request(
        &mut self,
        stream: u64,
        request: HttpRequest,
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        assert!(
            self.held.insert(stream),
            "a second request on stream {stream}"
        );
        assert!(
            !self.requests.iter().any(|(id, _)| *id == stream),
            "stream {stream} was used twice"
        );
        let outs = match &mut self.answer {
            Answer::Echo if !request.protocol.is_empty() => vec![HttpOut::Tunnel {
                stream,
                response: HttpResponse::new(200),
            }],
            Answer::Echo => vec![HttpOut::Response {
                stream,
                response: HttpResponse::new(200)
                    .header("content-type", "application/octet-stream")
                    .body(request.body.clone()),
            }],
            Answer::Hold => Vec::new(),
            Answer::With(answer) => answer(stream, &request),
        };
        self.requests.push((stream, request));
        self.emit(outs, out);
    }

    fn tunnel_data(
        &mut self,
        stream: u64,
        data: &[u8],
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        assert!(
            self.held.contains(&stream),
            "tunnel data for stream {stream}, which the handler does not hold"
        );
        assert!(!data.is_empty(), "empty tunnel data");
        self.tunnel.push((stream, data.to_vec()));
        if self.echo_tunnel {
            let echo = vec![HttpOut::Data {
                stream,
                data: Bytes::copy_from_slice(data),
            }];
            self.emit(echo, out);
        }
    }

    fn stream_closed(&mut self, stream: u64, _gateway: &mut dyn Dispatch) {
        assert!(
            self.held.remove(&stream),
            "stream {stream} was reported closed, and the handler does not hold it"
        );
        self.closed.push(stream);
    }

    fn outbound(
        &mut self,
        _outbound: Outbound,
        _gateway: &mut dyn Dispatch,
        out: &mut Vec<HttpOut>,
    ) {
        self.delivered += 1;
        let outs = std::mem::take(&mut self.pending);
        self.emit(outs, out);
    }

    fn tick(&mut self, now: Nanos, _gateway: &mut dyn Dispatch, out: &mut Vec<HttpOut>) {
        assert!(
            self.timer.is_some_and(|at| at <= now),
            "ticked at {now} with the timer at {:?}",
            self.timer
        );
        self.timer = None;
        self.ticks.push(now);
        let outs = std::mem::take(&mut self.at_tick);
        self.emit(outs, out);
    }

    fn next_timeout(&self) -> Option<Nanos> {
        self.timer
    }
}
