//! Consolidated server control-plane and API integration tests.

#![allow(clippy::unwrap_used, reason = "test fixtures and wire replies must satisfy the protocol")]

#[path = "integration/agent_routes.rs"]
mod agent_routes;
#[path = "integration/android_enrollment.rs"]
mod android_enrollment;
#[path = "integration/common.rs"]
mod common;
#[path = "integration/device_groups.rs"]
mod device_groups;
#[path = "integration/enrollment_recovery.rs"]
mod enrollment_recovery;
#[path = "integration/exit_nodes.rs"]
mod exit_nodes;
#[path = "integration/server_update.rs"]
mod server_update;
#[path = "integration/split_dns.rs"]
mod split_dns;
#[path = "integration/subnet_routes.rs"]
mod subnet_routes;
