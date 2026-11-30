//! FIX WP9c — read-only test tooling (FIX-PLAN F9.6).
//!
//! Every module here is additive: none of them changes the test runtime's
//! default path, the lock format, or the corpus. They only read locks /
//! sources and write nothing.
//!
//! - [`gas_report`] — `fitshc gas-report`: aggregate the compute/resource/
//!   storage buckets of one or more lock files (F9.6).
//!
//! (T9 D4/D6: the `fail_dump` writer behind the retired `--dump-on-fail`
//! flag (F9.7) and the `sync-upstream` report-only assistant (F9.8) are
//! gone; both retired with their association tests in the T9 batch, the
//! retired surfaces now answering the generic unknown flag/command errors.)

pub mod gas_report;
