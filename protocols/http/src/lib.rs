//! The HTTP request model, and the interfaces between HTTP framing, request
//! handling and bindings.
//!
//! This crate holds no framing. HTTP/1.1, HTTP/2 and HTTP/3 each live in a
//! crate of their own and meet here:
//!
//! * [`HttpRequest`] and [`HttpResponse`] are the one model every version
//!   produces and consumes.
//! * [`HttpHandler`] is what a framing layer calls with a request.
//! * [`HttpBinding`] gives a request its meaning as gateway messages.

#![forbid(unsafe_code)]

pub mod binding;
pub mod handler;
pub mod model;

pub use binding::{
    EventFilter, EventIds, EventStream, Filtered, HttpBinding, Lagging, MAX_EVENT_ID, Ping, State,
    Step, WsAction, WsSession, event_id, position_text,
};
pub use handler::{HttpHandler, HttpOut, body_limit_within, count_too_large, hand_over};
pub use model::{Headers, HttpRequest, HttpResponse, Version, percent_decode, reason};
