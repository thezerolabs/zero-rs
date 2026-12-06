# Changelog

## Unreleased

- A data directory that zero-rs 0.2.0 wrote is kept in the repository; every commit's tests open it, check that it answers what 0.2.0 answered, and write to it, and a nightly step has 0.2.0 read what this version writes.
- A partition's snapshot of a version this build does not read is refused with the version it has and the versions that are read.
- An open of a log closed in order that has nothing else to write leaves the close record in place; the first append removes it, before its batch. An open that appends nothing, or that a later check refuses, leaves the log as it was.
