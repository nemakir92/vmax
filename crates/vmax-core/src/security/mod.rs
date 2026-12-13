//! Defence in depth. Every tool call passes through, in order:
//!  1. hard guards (`commands`, `paths`) — cannot be overridden by any mode or rule
//!  2. user deny rules, plan-mode read-only enforcement, ask rules
//!  3. allow rules / mode defaults, then interactive approval
//!  4. lifecycle hooks (PreToolUse can block deterministically)
//!  5. OS sandbox for shell commands (`sandbox`), with a scrubbed environment
//!  6. secret redaction on every tool output before it reaches the model (`secrets`)

pub mod commands;
pub mod paths;
pub mod permissions;
pub mod sandbox;
#[cfg(windows)]
pub mod sandbox_windows;
pub mod secrets;
