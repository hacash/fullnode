use crate::interpreter::execute_code_in_frame;
use crate::machine::{VmHost, VmMachine};
use crate::rt::*;
use crate::space::*;
use crate::value::*;

// P1 exception: existing layering between frame/frame.rs and frame/mod.rs (pub use re-export);
// renaming/moving files is purely mechanical directory churn, kept as is.
mod call;
#[allow(clippy::module_inception)]
mod frame;

pub use frame::{CallFrame, IntentScopeState};
