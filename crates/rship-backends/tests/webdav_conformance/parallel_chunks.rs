//! Nextcloud chunks sent several at a time: how many, what a resumed upload sends again, and
//! what a corrupt or refused chunk costs.

use crate::common::InjectedFault;
use crate::mock_server::{MockDavState, start_mock_dav};
use axum::http::StatusCode;
use rship_backends::local::LocalBackend;
use rship_backends::webdav::{WebdavAuth, WebdavBackend, WebdavConfig, WebdavVendor};
use rship_core::backend::StorageBackend;
use rship_core::buffer::BufferPool;
use rship_core::clock::SystemClock;
use rship_core::engine::{CancelFlag, EngineConfig, RunReport, TransferEngine};
use rship_core::path::RelPath;
use rship_core::state::JobMode;
use rship_core::types::UploadTopology;
use rship_state::{SqliteSyncIndex, StateActor};
use rship_transport::{HttpTransport, TransportConfig};
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

const ROOT: &str = "/remote.php/dav/files/alice";
const CHUNK: usize = 64 * 1024;

struct Fixture {
    addr: SocketAddr,
    server: Arc<Mutex<MockDavState>>,
    source: tempfile::TempDir,
    data: Vec<u8>,
    journal: Arc<StateActor>,
}

impl Fixture {
    /// A local `big.bin` of `chunks` chunks, the last one short.
    async fn new(chunks: usize) -> Self {
        let (addr, server) = start_mock_dav().await;
        let source = tempfile::tempdir().unwrap();
        let data: Vec<u8> = (0..chunks * CHUNK - 1000)
            .map(|i| (i * 31 + i / CHUNK) as u8)
            .collect();
        std::fs::write(source.path().join("big.bin"), &data).unwrap();
        Self {
            addr: addr.to_string().parse().unwrap(),
            server,
            source,
            data,
            journal: Arc::new(StateActor::open_in_memory().unwrap()),
        }
    }

    fn backend(&self, vendor: WebdavVendor) -> Arc<WebdavBackend> {
        let mut cfg = WebdavConfig::new("nc", format!("http://{}{ROOT}", self.addr));
        cfg.vendor = vendor;
        cfg.auth = WebdavAuth::Basic {
            username: "alice".into(),
            password: "secret".into(),
        };
        cfg.single_shot_max_bytes = Some(CHUNK as u64);
        cfg.default_chunk_size = Some(CHUNK as u64);
        cfg.max_retries = 3;
        cfg.base_retry_delay = Duration::from_millis(5);
        cfg.max_retry_delay = Duration::from_millis(20);
        let transport = HttpTransport::new(TransportConfig::default()).unwrap();
        Arc::new(WebdavBackend::new(cfg, transport).unwrap())
    }

    async fn copy(&self, vendor: WebdavVendor, part_concurrency: Option<usize>) -> RunReport {
        self.copy_to("", vendor, part_concurrency).await
    }

    async fn copy_to(
        &self,
        dst_prefix: &str,
        vendor: WebdavVendor,
        part_concurrency: Option<usize>,
    ) -> RunReport {
        let engine = TransferEngine::new(
            Arc::new(LocalBackend::new("local", self.source.path()).unwrap()),
            self.backend(vendor),
            self.journal.clone(),
            BufferPool::new(4 * 1024 * 1024, 256 * 1024).unwrap(),
            SystemClock::shared(),
            CancelFlag::new(),
        );
        let mut cfg = EngineConfig::new("job-chunks", JobMode::Copy, "src", "dst");
        cfg.dst_prefix = RelPath::parse(dst_prefix).unwrap();
        cfg.base_retry_delay = Duration::from_millis(5);
        cfg.max_retry_delay = Duration::from_millis(20);
        if let Some(n) = part_concurrency {
            cfg.part_concurrency = n;
        }
        engine
            .run(&cfg, Arc::new(SqliteSyncIndex::open_in_memory().unwrap()))
            .await
            .unwrap()
    }

    fn assert_uploaded(&self, rep: &RunReport) {
        assert!(rep.errors.is_empty(), "{:?}", rep.errors);
        let g = self.server.lock().unwrap();
        assert!(g.files[&format!("{ROOT}/big.bin")] == self.data);
    }

    /// How often each chunk was sent since the last call.
    fn take_puts(&self) -> BTreeMap<u32, usize> {
        let mut puts = BTreeMap::new();
        for (method, path, _) in std::mem::take(&mut self.server.lock().unwrap().requests_seen) {
            if method == "PUT" {
                let name = path.rsplit('/').next().unwrap();
                *puts.entry(name.parse().unwrap()).or_default() += 1;
            }
        }
        puts
    }
}

fn once(chunks: impl IntoIterator<Item = u32>) -> BTreeMap<u32, usize> {
    chunks.into_iter().map(|n| (n, 1)).collect()
}

#[tokio::test]
async fn nextcloud_chunks_go_up_in_parallel_within_the_limit() {
    let fx = Fixture::new(12).await;
    fx.server.lock().unwrap().put_delay = Duration::from_millis(60);
    let default = fx
        .backend(WebdavVendor::Nextcloud)
        .default_part_concurrency()
        .unwrap();

    let rep = fx.copy(WebdavVendor::Nextcloud, None).await;
    fx.assert_uploaded(&rep);
    assert_eq!(fx.take_puts(), once(1..=12));
    assert_eq!(fx.server.lock().unwrap().most_puts_in_flight, default);
}

#[tokio::test]
async fn an_explicit_part_concurrency_replaces_the_nextcloud_default() {
    for n in [1, 7] {
        let fx = Fixture::new(12).await;
        fx.server.lock().unwrap().put_delay = Duration::from_millis(60);
        let rep = fx.copy(WebdavVendor::Nextcloud, Some(n)).await;
        fx.assert_uploaded(&rep);
        assert_eq!(fx.server.lock().unwrap().most_puts_in_flight, n);
    }
}

/// ownCloud's byte-range chunks stay one after another.
#[tokio::test]
async fn owncloud_chunks_stay_sequential() {
    let fx = Fixture::new(6).await;
    {
        let mut g = fx.server.lock().unwrap();
        g.x_hash_supported = false;
        g.put_delay = Duration::from_millis(20);
    }
    let caps = fx.backend(WebdavVendor::Owncloud).capabilities();
    assert_eq!(caps.upload_topology, UploadTopology::Sequential);

    let rep = fx.copy(WebdavVendor::Owncloud, Some(8)).await;
    fx.assert_uploaded(&rep);
    assert_eq!(fx.server.lock().unwrap().most_puts_in_flight, 1);
}

/// An upload that stops with chunk 2 missing but later ones stored must resume by sending
/// only what is missing.
#[tokio::test]
async fn a_resumed_upload_fills_the_gaps_and_sends_nothing_twice() {
    let fx = Fixture::new(8).await;
    {
        let mut g = fx.server.lock().unwrap();
        g.slow_puts.insert("2".into(), Duration::from_millis(400));
        g.refused_puts.insert("2".into(), StatusCode::FORBIDDEN);
    }
    let rep = fx.copy(WebdavVendor::Nextcloud, None).await;
    assert_eq!(rep.errors.len(), 1, "{:?}", rep.errors);
    let first = fx.take_puts();
    assert_eq!(first, once(1..=8), "the others finished while 2 was held");

    fx.server.lock().unwrap().refused_puts.clear();
    let rep = fx.copy(WebdavVendor::Nextcloud, None).await;
    fx.assert_uploaded(&rep);
    assert_eq!(fx.take_puts(), once([2]));
}

/// A chunk the server holds with another length, or one this machine never saw acknowledged,
/// is sent again.
#[tokio::test]
async fn a_resumed_upload_does_not_trust_a_chunk_it_cannot_vouch_for() {
    let fx = Fixture::new(8).await;
    {
        let mut g = fx.server.lock().unwrap();
        g.slow_puts.insert("2".into(), Duration::from_millis(400));
        g.refused_puts.insert("2".into(), StatusCode::FORBIDDEN);
    }
    fx.copy(WebdavVendor::Nextcloud, None).await;
    fx.take_puts();
    {
        let mut g = fx.server.lock().unwrap();
        g.refused_puts.clear();
        let third = g.files.keys().find(|p| p.ends_with("/3")).unwrap().clone();
        let staging = third.trim_end_matches('3').to_string();
        // Chunk 3 was cut short, chunk 5 is gone, and chunk 2 has the right length but was
        // refused, so its bytes are unknown.
        g.files.get_mut(&third).unwrap().truncate(100);
        g.files.remove(&format!("{staging}5"));
        g.files.insert(format!("{staging}2"), vec![0; CHUNK]);
    }
    let rep = fx.copy(WebdavVendor::Nextcloud, None).await;
    fx.assert_uploaded(&rep);
    assert_eq!(fx.take_puts(), once([2, 3, 5]));
}

#[tokio::test]
async fn a_corrupt_chunk_is_sent_again_alone() {
    let fx = Fixture::new(8).await;
    fx.server.lock().unwrap().corrupt_next_put = true;
    let rep = fx.copy(WebdavVendor::Nextcloud, None).await;
    fx.assert_uploaded(&rep);
    let puts = fx.take_puts();
    assert_eq!(puts.len(), 8);
    assert_eq!(puts.values().sum::<usize>(), 9, "{puts:?}");
}

#[tokio::test]
async fn throttled_and_unavailable_chunks_are_sent_again_alone() {
    let fx = Fixture::new(8).await;
    {
        let g = fx.server.lock().unwrap();
        g.faults
            .push("PUT", InjectedFault::too_many_requests(Some("0")));
        g.faults
            .push("PUT", InjectedFault::service_unavailable(None));
    }
    let rep = fx.copy(WebdavVendor::Nextcloud, None).await;
    fx.assert_uploaded(&rep);
    let puts = fx.take_puts();
    assert_eq!(puts.len(), 8);
    assert_eq!(puts.values().sum::<usize>(), 10, "{puts:?}");
}

/// Nextcloud answers a chunk with `404` while the folder of the final file does not exist, so
/// it has to be created before the first chunk.
#[tokio::test]
async fn a_chunked_upload_into_a_new_folder_creates_the_folder_first() {
    let fx = Fixture::new(3).await;
    let rep = fx.copy_to("new/deep", WebdavVendor::Nextcloud, None).await;
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    assert_eq!(fx.take_puts(), once(1..=3));
    let g = fx.server.lock().unwrap();
    assert!(g.files[&format!("{ROOT}/new/deep/big.bin")] == fx.data);
}

/// The folder can also vanish while the chunks are going up.
#[tokio::test]
async fn a_folder_removed_during_the_upload_is_created_again() {
    let fx = Fixture::new(6).await;
    fx.server.lock().unwrap().put_delay = Duration::from_millis(100);
    let server = fx.server.clone();
    let folder = format!("{ROOT}/new");
    let remover = tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            let mut g = server.lock().unwrap();
            if g.puts_in_flight > 0 {
                assert!(g.dirs.remove(&folder));
                return;
            }
        }
    });
    let rep = fx.copy_to("new", WebdavVendor::Nextcloud, None).await;
    remover.await.unwrap();
    assert!(rep.errors.is_empty(), "{:?}", rep.errors);
    let g = fx.server.lock().unwrap();
    assert!(g.files[&format!("{ROOT}/new/big.bin")] == fx.data);
}
