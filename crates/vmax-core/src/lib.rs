//! V-max core library: the model-agnostic agent runtime used by the CLI, headless mode
//! and SDKs.

pub mod agent;
pub mod audit;
pub mod budget;
pub mod checkpoint;
pub mod checks;
pub mod compaction;
pub mod config;
pub mod credentials;
pub mod extensions;
pub mod hooks;
pub mod instructions;
pub mod lsp;
pub mod managed;
pub mod mcp;
pub mod mcp_oauth;
pub mod net;
pub mod pricing;
pub mod prompt;
pub mod providers;
pub mod reasoning;
pub mod router;
pub mod runtime;
pub mod security;
pub mod session;
pub mod team;
pub mod tools;
pub mod types;
pub mod worktree;

pub use agent::Agent;
pub use runtime::{build, Runtime, RuntimeOptions};
