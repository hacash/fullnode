//! The testrt integration test modules, moved verbatim from the pre-split
//! testrt.rs (same case list, same assertions — a relocation, not a
//! rewrite). Each module lives in its own file under `testrt/tests/`; this
//! parent keeps the module PATHS unchanged by the split, so the cargo test
//! names stay exactly `testrt::tests::<mod>::<case>`. The `use` block below
//! is the shared import face every submodule re-imports through
//! `use super::*`; shared fixtures live in `super::testharness`.

use std::path::{Path, PathBuf};
use std::sync::Arc;

use base::{StateLayer, StateRead};
use field::{Address, Amount};
use vm::{Value, calc_func_sign};

use crate::plan::DEFAULT_BASE_TIMESTAMP;
use crate::runner::ExecChain;
use crate::simexec::SimExec;
use crate::testrt_front;
use crate::testrt_front::PreparedSection;

use super::backend::{burn_prologue, entry_base_id, parse_selectors, run_root};
use super::dispatch::{pack_tuple, receipt_map_items};
use super::hooks::HookSigns;

use super::*;

#[cfg(test)]
mod advance_guard_tests;

#[cfg(test)]
mod backend_tests;

#[cfg(test)]
mod imp2_runtime_backfill_tests;

#[cfg(test)]
mod imp3_segconst_tests;

#[cfg(test)]
mod t7_tests;

#[cfg(test)]
mod wp3_tests;

#[cfg(test)]
mod wp8b_tests;
