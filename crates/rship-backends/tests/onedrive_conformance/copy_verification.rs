//! Verifying the result of a server-side copy: item IDs in another case, a monitor that
//! names no `resourceId`, and hashes that Graph reports late or never. A copy that cannot
//! be the source's must never let a move delete the source.

use crate::mock_server::{MockGraphState, MockItem, MockMonitorMode, start_mock_graph};
use rship_backends::onedrive::{OnedriveBackend, OnedriveConfig};
use rship_core::backend::{BackendPath, StorageBackend, UploadInit};
use rship_core::path::RelPath;
use rship_core::state::DstPrecondition;
use rship_core::types::Entry;
use rship_core::{ErrorKind, Result};
use rship_transport::oauth::StaticBearerAuth;
use rship_transport::{HttpTransport, TransportConfig};
use std::sync::{Arc, Mutex};
use std::time::Duration;

const SOURCE: &[u8] = b"bytes of the source";
const OTHER: &[u8] = b"bytes of the others";
const MTIME: &str = "2023-11-14T22:13:20Z";
const MTIME_NS: i64 = 1_700_000_000_000_000_000;
/// More reads than the backend makes while it waits for a hash.
const NEVER: usize = usize::MAX;

/// A drive holding `src.bin`, whose next copy ends in `mode`.
async fn drive(mode: MockMonitorMode) -> (Arc<OnedriveBackend>, Arc<Mutex<MockGraphState>>) {
    let (base_url, st) = start_mock_graph().await;
    {
        let mut g = st.lock().unwrap();
        g.next_monitor_mode = Some(mode);
        g.items_by_path.insert(
            "src.bin".into(),
            MockItem {
                id: "od-src".into(),
                path: "src.bin".into(),
                is_folder: false,
                data: SOURCE.to_vec(),
                last_modified: MTIME.into(),
            },
        );
    }
    let mut cfg = OnedriveConfig::new("od-copy");
    cfg.api_base_url = format!("{base_url}/v1.0");
    cfg.base_retry_delay = Duration::from_millis(5);
    let transport = HttpTransport::new(TransportConfig::default()).unwrap();
    let auth = Arc::new(StaticBearerAuth::new("alice@outlook.com", "tok-od"));
    (
        Arc::new(OnedriveBackend::new(cfg, auth, transport).unwrap()),
        st,
    )
}

async fn copy(od: &OnedriveBackend) -> Result<Option<Entry>> {
    let init = UploadInit {
        op_id: "op-copy".into(),
        dst_path: RelPath::parse("dst.bin").unwrap(),
        existing_node_id: None,
        pregenerated_id: None,
        total_size: SOURCE.len() as u64,
        src_mtime_ns: MTIME_NS,
        planned_chunk_size: 320 * 1024,
        checksums: vec![],
        precondition: DstPrecondition::Absent,
        src_etag: None,
    };
    let src = BackendPath::from_rel(RelPath::parse("src.bin").unwrap());
    od.server_side_copy(&od.endpoint_identity(), &src, &init)
        .await
}

fn see_other() -> MockMonitorMode {
    MockMonitorMode::InProgressThenSeeOther {
        remaining_in_progress: 0,
    }
}

#[tokio::test]
async fn a_resource_id_in_another_case_is_the_copied_item() {
    let (od, st) = drive(MockMonitorMode::Completed).await;
    st.lock().unwrap().uppercase_resource_ids = true;
    let entry = copy(&od).await.unwrap().unwrap();
    assert_eq!(entry.size, SOURCE.len() as u64);
}

/// The mock's own drive is `drive-1`.
#[tokio::test]
async fn a_drive_id_in_another_case_is_the_same_drive() {
    let (od, st) = drive(MockMonitorMode::Completed).await;
    st.lock().unwrap().reported_drive_id = Some("DRIVE-1".into());
    let entry = copy(&od).await.unwrap().unwrap();
    assert!(!entry.node_id.unwrap().as_str().contains("DRIVE-1"));
}

#[tokio::test]
async fn a_copy_without_resource_id_waits_for_a_late_hash() {
    for mode in [MockMonitorMode::CompletedWithoutId, see_other()] {
        let (od, st) = drive(mode).await;
        st.lock().unwrap().copies_hide_hashes_for_reads = 2;
        let entry = copy(&od).await.unwrap().unwrap();
        assert!(entry.checksum.is_some(), "the hash arrived");
    }
}

#[tokio::test]
async fn a_late_hash_that_differs_refuses_the_copy() {
    let (od, st) = drive(MockMonitorMode::CompletedWithoutId).await;
    {
        let mut g = st.lock().unwrap();
        g.copies_hide_hashes_for_reads = 2;
        g.next_copy_data = Some(OTHER.to_vec());
    }
    assert_eq!(copy(&od).await.unwrap_err().kind, ErrorKind::Conflict);
}

#[tokio::test]
async fn without_any_hash_only_a_new_item_of_the_same_size_is_accepted() {
    let (od, st) = drive(MockMonitorMode::CompletedWithoutId).await;
    st.lock().unwrap().copies_hide_hashes_for_reads = NEVER;
    let entry = copy(&od).await.unwrap().unwrap();
    assert_eq!(entry.size, SOURCE.len() as u64);
    assert_eq!(entry.checksum, None);

    let (od, st) = drive(MockMonitorMode::CompletedWithoutId).await;
    {
        let mut g = st.lock().unwrap();
        g.copies_hide_hashes_for_reads = NEVER;
        g.next_copy_data = Some(b"short".to_vec());
    }
    assert_eq!(copy(&od).await.unwrap_err().kind, ErrorKind::Conflict);
}

#[tokio::test]
async fn an_item_that_was_there_before_the_copy_is_not_its_result() {
    let (od, st) = drive(MockMonitorMode::CompletedWithoutCopying).await;
    {
        let mut g = st.lock().unwrap();
        let mut before = g.items_by_path["src.bin"].clone();
        before.id = "od-before".into();
        before.path = "dst.bin".into();
        g.items_by_path.insert(before.path.clone(), before);
    }
    assert_eq!(copy(&od).await.unwrap_err().kind, ErrorKind::Conflict);
}

/// Tests that run the transfer engine within one drive.
#[cfg(feature = "local")]
mod with_engine {
    use super::*;
    use rship_core::buffer::BufferPool;
    use rship_core::clock::SystemClock;
    use rship_core::engine::{CancelFlag, EngineConfig, RunReport, TransferEngine};
    use rship_core::state::JobMode;
    use rship_state::{SqliteSyncIndex, StateActor};

    /// Move `from/` to `to/` with server-side copies.
    async fn move_folder(od: Arc<OnedriveBackend>) -> RunReport {
        let engine = TransferEngine::new(
            od.clone(),
            od,
            Arc::new(StateActor::open_in_memory().unwrap()),
            BufferPool::new(1024 * 1024, 256 * 1024).unwrap(),
            SystemClock::shared(),
            CancelFlag::new(),
        );
        let cfg = EngineConfig::new("job-od-copy", JobMode::Move, "od", "od").with_prefixes(
            RelPath::parse("from").unwrap(),
            RelPath::parse("to").unwrap(),
        );
        engine
            .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn move_keeps_the_source_of_a_copy_that_holds_other_bytes() {
        for (stored, hidden_reads) in [(OTHER, 0), (OTHER, 2), (&b"short"[..], NEVER)] {
            let (od, st) = drive(MockMonitorMode::CompletedWithoutId).await;
            {
                let mut g = st.lock().unwrap();
                let mut src = g.items_by_path.remove("src.bin").unwrap();
                src.path = "from/src.bin".into();
                g.items_by_path.insert(src.path.clone(), src);
                g.items_by_path.insert(
                    "from".into(),
                    MockItem {
                        id: "od-from".into(),
                        path: "from".into(),
                        is_folder: true,
                        data: vec![],
                        last_modified: MTIME.into(),
                    },
                );
                g.copies_hide_hashes_for_reads = hidden_reads;
                g.next_copy_data = Some(stored.to_vec());
            }
            let rep = move_folder(od).await;
            assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
            let g = st.lock().unwrap();
            assert_eq!(g.copy_calls, 1, "the engine used a server-side copy");
            assert_eq!(g.items_by_path["from/src.bin"].data, SOURCE);
        }
    }
}
