//! Tests of the HTTP/2 carrier, from the client's end of an in-memory
//! connection.

mod script;
mod session;
mod vectors;
mod wire;

mod basics;
mod compression;
mod conformance;
mod defences;
mod drain;
mod flow;
mod framing;
mod head;
mod pace;
mod robustness;
mod settings;
mod shutdown;
mod states;
mod streaming;
mod tunnel;
mod validation;
