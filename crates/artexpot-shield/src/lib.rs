//! Clean-room defensive web deception and active-defense engine (`artexpot-shield`).
//!
//! Architecture invariants formally verified in `specs/`:
//! - `specs/ShieldPolicy.tla`
//! - `specs/ShieldBudgetAndSession.tla`
//! - `specs/WafBlockSink.tla`

pub mod canary;
pub mod classifier;
pub mod config;
pub mod engine;
pub mod http;
pub mod maze;
pub mod sensor;
pub mod sink;
pub mod store;
