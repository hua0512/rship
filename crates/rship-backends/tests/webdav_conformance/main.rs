//! Full conformance, Nextcloud Chunked Upload v2 crash-resume, server-side COPY,
//! quota `about()`, C6 non-idempotent reconciliation, and fault-injection tests
//! against an in-process Axum WebDAV server.

#[path = "../common/mod.rs"]
mod common;

mod accounts_and_requests;
mod audit_fixes;
mod body_stall;
mod conformance;
mod copy_reconcile;
mod faults_and_checksums;
mod listing_contracts;
mod mock_server;
#[cfg(feature = "local")]
mod parallel_chunks;
