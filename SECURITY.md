# Security policy

## Reporting a vulnerability

Report a vulnerability privately, through GitHub's private vulnerability reporting for this
repository: open <https://github.com/thezerolabs/zero-rs>, choose the Security tab, and then
Report a vulnerability. Please do not report it in a public issue, a pull request or a
discussion, and do not post a way to reproduce it where others can read it before a fix is out.

If the Security tab offers no way to report, open a public issue that says only that you have a
security report and asks for a private way to send it. Put no detail of the vulnerability in
that issue.

A report is most useful when it says:

- which crate and which version (or commit) it concerns, and the toolchain and operating system
  it was seen on;
- what an attacker has to be able to do first, such as reach a listener, send a frame, or write
  to the data directory;
- what happens, and what should have happened;
- the smallest input, program or sequence of calls that shows it.

## What is in scope

Every crate of this workspace that is published (not marked `publish = false`), as built and used
by a program:

- the engine and its log, state store, views, archive and blob store: `zero-rs-core`,
  `zero-rs-base`, `zero-rs-io`, `zero-rs-wal`, `zero-rs-state`, `zero-rs-store`,
  `zero-rs-archive`, `zero-rs-blob`, `zero-rs-cluster`, `zero-rs-engine`, `zero-rs-runtime` and
  the facade `zero-rs`;
- the gateway, the native protocol and the clients: `zero-rs-gateway`, `zero-rs-wire`,
  `zero-rs-client`;
- server mode and the protocol carriers: `zero-rs-server`, `zero-rs-transport`, `zero-rs-http`,
  `zero-rs-h1`, `zero-rs-h2`, `zero-rs-h3`, `zero-rs-hcodec`, `zero-rs-web`, `zero-rs-mqtt`,
  `zero-rs-smtp`, `zero-rs-jmap`;
- the extensions: `zero-rs-auth`, `zero-rs-tenancy`, `zero-rs-seal`, `zero-rs-sinks`.

Things that count as a vulnerability here include: memory unsafety, or any `unsafe` code that is
not sound; a peer or a file that makes a program use memory, time or connections without the
bound its documentation gives; a command acknowledged that is not durable, under the conditions
`docs/GUARANTEES.md` gives for that promise; a check of authentication, tenancy or sealing that
can be passed by something it should refuse; and a flaw in how the TLS and QUIC libraries are
used. A promise in `docs/GUARANTEES.md` that does not hold is a defect we want to know about even
when it is not a security problem.

## What is not in scope

- The fuzz workspace in `fuzz/` and the benchmarks in `bench/` (`zero-rs-fuzz` and
  `zero-rs-bench`, which are not published). A crash found by a fuzz target in one of the crates
  above is in scope, as a defect of that crate.
- `zero-rs-testkit` and `zero-rs-sim`, the support for tests and for the simulator, when what is
  reported is only that a test program misbehaves. A flaw that reaches a program through them is
  in scope.
- The sample applications in the tests and examples.
- The libraries zero-rs depends on, such as rustls and quinn-proto: report those to their own
  projects. How zero-rs uses them is in scope.
- A program that runs on a machine whose operating system, disk or memory the attacker already
  controls, and a build with options the documentation says are for tests only, such as a log in
  memory.

## Which versions get fixes

zero-rs has not reached 1.0, and its API and formats can still change. Until 1.0, a fix is made
for the latest release only: that is the version in the workspace's `Cargo.toml` at the latest
release tag, and the development branch after it. A report about an older release is welcome
when it still holds in the latest one. After 1.0 this section will say which of the releases are
supported.
