//! Test utilities and mock implementations for unit testing.
//!
//! This module provides mock implementations of the main traits
//! to enable unit testing without real infrastructure dependencies.

use crate::domain::access_policy::AccessPolicy;
use crate::domain::content_network::ContentNetwork;
use crate::domain::events::Event;
use crate::domain::state_node::NodeSnapshot;
use crate::port::content_repository::{CommitResult, ContentRepository, SerializedOperation};
use crate::port::event_publisher::EventPublisher;
use crate::port::peer_network::{PeerNetwork, RelayReadError, RelayReadErrorKind};
use crate::port::persistence::{PersistentContentRepository, PersistentNodeRegistry};
use anyhow::Result;
use async_trait::async_trait;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::Mutex;

// ============================================================================
// MockPeerNetwork
// ============================================================================

/// Type alias for published events storage.
pub type PublishedEvents = Arc<Mutex<Vec<(String, Vec<u8>)>>>;

/// Configurable result of a mocked relayed data read: `(data, version)`.
pub type MockRelayReadData = Arc<Mutex<Option<(Vec<u8>, String)>>>;

/// Mock implementation of PeerNetwork for testing.
#[derive(Default)]
pub struct MockPeerNetwork {
    pub published_events: PublishedEvents,
    pub closest_peers: Arc<Mutex<Vec<String>>>,
    pub capacities: Arc<Mutex<HashMap<String, u64>>>,
    pub public_keys: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    pub providers: Arc<Mutex<Vec<String>>>,
    pub fetched_operations: Arc<Mutex<Vec<SerializedOperation>>>,
    pub local_peer_id: String,
    pub relay_update_result: Arc<Mutex<Option<bool>>>,
    pub relay_delete_result: Arc<Mutex<Option<bool>>>,
    pub relay_invalidate_tokens_result: Arc<Mutex<Option<bool>>>,
    /// Number of times each relay method was invoked. Lets tests assert that a
    /// write actually took the relay path (vs committing locally).
    pub relay_update_calls: Arc<Mutex<usize>>,
    pub relay_delete_calls: Arc<Mutex<usize>>,
    pub relay_invalidate_tokens_calls: Arc<Mutex<usize>>,
    /// Target peer ids each relay method was invoked with, in order. Lets tests
    /// assert which members a write was relayed to (e.g. never to self).
    pub relay_update_peers: Arc<Mutex<Vec<String>>>,
    pub relay_delete_peers: Arc<Mutex<Vec<String>>>,
    pub relay_invalidate_tokens_peers: Arc<Mutex<Vec<String>>>,
    /// When `Some`, relayed data reads succeed with this payload; when `None`
    /// they fail with a typed NotFound verdict (the common test default).
    pub relay_read_data_result: MockRelayReadData,
    /// Same, for relayed history reads.
    pub relay_read_history_result: Arc<Mutex<Option<Vec<String>>>>,
    /// When `Some`, relayed data reads fail with exactly this typed error
    /// (takes precedence over `relay_read_data_result`).
    pub relay_read_data_error: Arc<Mutex<Option<RelayReadError>>>,
    /// `since_version` argument of each `fetch_operations` call, in order.
    /// Lets tests assert whether a sync requested the full history
    /// (`None`) or an incremental fetch (`Some(version)`).
    pub fetch_operations_since: Arc<Mutex<Vec<Option<String>>>>,
    /// Peers whose `push_operations` always fails. Lets tests stand in an
    /// unreachable member and assert how the caller accounts for it.
    pub push_failures: Arc<Mutex<Vec<String>>>,
    /// `(peer, genesis_cid)` of every `push_operations` call, in order —
    /// including the failed ones, so retries are visible.
    pub push_calls: Arc<Mutex<Vec<(String, String)>>>,
}

impl MockPeerNetwork {
    pub fn new() -> Self {
        Self {
            published_events: Arc::new(Mutex::new(Vec::new())),
            closest_peers: Arc::new(Mutex::new(Vec::new())),
            capacities: Arc::new(Mutex::new(HashMap::new())),
            public_keys: Arc::new(Mutex::new(HashMap::new())),
            providers: Arc::new(Mutex::new(Vec::new())),
            fetched_operations: Arc::new(Mutex::new(Vec::new())),
            local_peer_id: "mock-peer-id".to_string(),
            relay_update_result: Arc::new(Mutex::new(Some(true))),
            relay_delete_result: Arc::new(Mutex::new(Some(true))),
            relay_invalidate_tokens_result: Arc::new(Mutex::new(Some(true))),
            relay_update_calls: Arc::new(Mutex::new(0)),
            relay_delete_calls: Arc::new(Mutex::new(0)),
            relay_invalidate_tokens_calls: Arc::new(Mutex::new(0)),
            relay_update_peers: Arc::new(Mutex::new(Vec::new())),
            relay_delete_peers: Arc::new(Mutex::new(Vec::new())),
            relay_invalidate_tokens_peers: Arc::new(Mutex::new(Vec::new())),
            relay_read_data_result: Arc::new(Mutex::new(None)),
            relay_read_history_result: Arc::new(Mutex::new(None)),
            relay_read_data_error: Arc::new(Mutex::new(None)),
            fetch_operations_since: Arc::new(Mutex::new(Vec::new())),
            push_failures: Arc::new(Mutex::new(Vec::new())),
            push_calls: Arc::new(Mutex::new(Vec::new())),
        }
    }

    pub fn with_push_failures(self, peers: Vec<String>) -> Self {
        Self {
            push_failures: Arc::new(Mutex::new(peers)),
            ..self
        }
    }

    pub fn with_relay_read_error(self, error: RelayReadError) -> Self {
        Self {
            relay_read_data_error: Arc::new(Mutex::new(Some(error))),
            ..self
        }
    }

    pub fn with_relay_read_data(self, data: Vec<u8>, version: &str) -> Self {
        Self {
            relay_read_data_result: Arc::new(Mutex::new(Some((data, version.to_string())))),
            ..self
        }
    }

    pub fn with_relay_read_history(self, versions: Vec<String>) -> Self {
        Self {
            relay_read_history_result: Arc::new(Mutex::new(Some(versions))),
            ..self
        }
    }

    pub fn with_local_peer_id(mut self, id: &str) -> Self {
        self.local_peer_id = id.to_string();
        self
    }

    pub fn with_closest_peers(self, peers: Vec<String>) -> Self {
        Self {
            closest_peers: Arc::new(Mutex::new(peers)),
            ..self
        }
    }

    pub fn with_capacities(self, caps: HashMap<String, u64>) -> Self {
        Self {
            capacities: Arc::new(Mutex::new(caps)),
            ..self
        }
    }

    pub fn with_public_keys(self, keys: HashMap<String, Vec<u8>>) -> Self {
        Self {
            public_keys: Arc::new(Mutex::new(keys)),
            ..self
        }
    }

    pub fn with_providers(self, providers: Vec<String>) -> Self {
        Self {
            providers: Arc::new(Mutex::new(providers)),
            ..self
        }
    }

    pub fn with_fetched_operations(self, ops: Vec<SerializedOperation>) -> Self {
        Self {
            fetched_operations: Arc::new(Mutex::new(ops)),
            ..self
        }
    }
}

#[async_trait]
impl PeerNetwork for MockPeerNetwork {
    async fn find_closest_peers(&self, _key: Vec<u8>, _k: usize) -> Result<Vec<String>> {
        Ok(self.closest_peers.lock().await.clone())
    }

    async fn query_node_capacity_batch(
        &self,
        _peer_ids: &[String],
    ) -> Result<HashMap<String, u64>> {
        Ok(self.capacities.lock().await.clone())
    }

    async fn query_node_public_keys_batch(
        &self,
        peer_ids: &[String],
    ) -> Result<HashMap<String, Vec<u8>>> {
        let mut result = HashMap::new();
        let keys = self.public_keys.lock().await;

        for peer_id in peer_ids {
            if let Some(key) = keys.get(peer_id) {
                result.insert(peer_id.clone(), key.clone());
            } else {
                // Generate a valid P-256 public key for testing
                use p256::ecdsa::SigningKey;
                use rand::rngs::OsRng;
                let signing_key = SigningKey::random(&mut OsRng);
                let verifying_key = signing_key.verifying_key();
                let public_key = verifying_key.to_encoded_point(false).as_bytes().to_vec();
                result.insert(peer_id.clone(), public_key);
            }
        }
        Ok(result)
    }

    async fn publish_event(&self, topic: &str, event_data: &[u8]) -> Result<()> {
        self.published_events
            .lock()
            .await
            .push((topic.to_string(), event_data.to_vec()));
        Ok(())
    }

    async fn fetch_content(&self, _peer_id: &str, _content_id: &str) -> Result<Vec<u8>> {
        Ok(vec![])
    }

    async fn publish_provider(&self, _key: Vec<u8>) -> Result<()> {
        Ok(())
    }

    fn local_peer_id(&self) -> String {
        self.local_peer_id.clone()
    }

    async fn listen_addrs(&self) -> Vec<String> {
        vec![]
    }

    async fn fetch_operations(
        &self,
        _peer_id: &str,
        _genesis_cid: &str,
        since_version: Option<&str>,
    ) -> Result<Vec<SerializedOperation>> {
        self.fetch_operations_since
            .lock()
            .await
            .push(since_version.map(ToOwned::to_owned));
        Ok(self.fetched_operations.lock().await.clone())
    }

    async fn push_operations(
        &self,
        peer_id: &str,
        genesis_cid: &str,
        operations: &[SerializedOperation],
    ) -> Result<usize> {
        self.push_calls
            .lock()
            .await
            .push((peer_id.to_string(), genesis_cid.to_string()));
        if self.push_failures.lock().await.iter().any(|p| p == peer_id) {
            anyhow::bail!("push_operations timed out");
        }
        Ok(operations.len())
    }

    async fn push_operations_with_bootstrap(
        &self,
        _peer_id: &str,
        _genesis_cid: &str,
        operations: &[SerializedOperation],
        _bootstrap: crate::port::peer_network::PushBootstrap,
    ) -> Result<usize> {
        Ok(operations.len())
    }

    async fn broadcast_operation(
        &self,
        _genesis_cid: &str,
        _operation: &SerializedOperation,
    ) -> Result<()> {
        Ok(())
    }

    async fn find_content_providers(&self, _genesis_cid: &str) -> Result<Vec<String>> {
        Ok(self.providers.lock().await.clone())
    }

    async fn relay_update_content(
        &self,
        peer_id: &str,
        _content_id: &str,
        _data: &[u8],
        _auth_token: &str,
        _request_signature: &[u8],
        _timestamp: Option<u64>,
    ) -> Result<bool> {
        *self.relay_update_calls.lock().await += 1;
        self.relay_update_peers
            .lock()
            .await
            .push(peer_id.to_string());
        Ok(self.relay_update_result.lock().await.unwrap_or(true))
    }

    async fn relay_delete_content(
        &self,
        peer_id: &str,
        _content_id: &str,
        _auth_token: &str,
        _request_signature: &[u8],
        _timestamp: Option<u64>,
    ) -> Result<bool> {
        *self.relay_delete_calls.lock().await += 1;
        self.relay_delete_peers
            .lock()
            .await
            .push(peer_id.to_string());
        Ok(self.relay_delete_result.lock().await.unwrap_or(true))
    }

    async fn relay_invalidate_tokens(
        &self,
        peer_id: &str,
        _content_id: &str,
        _auth_token: &str,
        _request_signature: &[u8],
        _timestamp: Option<u64>,
    ) -> Result<bool> {
        *self.relay_invalidate_tokens_calls.lock().await += 1;
        self.relay_invalidate_tokens_peers
            .lock()
            .await
            .push(peer_id.to_string());
        Ok(self
            .relay_invalidate_tokens_result
            .lock()
            .await
            .unwrap_or(true))
    }

    async fn relay_read_content(
        &self,
        _peer_id: &str,
        content_id: &str,
        _version: Option<&str>,
        _auth_token: &str,
        _request_signature: &[u8],
        _timestamp: Option<u64>,
    ) -> std::result::Result<(Vec<u8>, String), RelayReadError> {
        if let Some(error) = self.relay_read_data_error.lock().await.clone() {
            return Err(error);
        }
        match self.relay_read_data_result.lock().await.clone() {
            Some(result) => Ok(result),
            None => Err(RelayReadError {
                kind: RelayReadErrorKind::NotFound,
                message: format!("Content not found: {}", content_id),
            }),
        }
    }

    async fn relay_read_history(
        &self,
        _peer_id: &str,
        content_id: &str,
        _auth_token: &str,
        _request_signature: &[u8],
        _timestamp: Option<u64>,
    ) -> std::result::Result<Vec<String>, RelayReadError> {
        match self.relay_read_history_result.lock().await.clone() {
            Some(versions) => Ok(versions),
            None => Err(RelayReadError {
                kind: RelayReadErrorKind::NotFound,
                message: format!("Content not found: {}", content_id),
            }),
        }
    }

    async fn connected_peer_count(&self) -> usize {
        0
    }
}

// ============================================================================
// MockEventPublisher
// ============================================================================

/// Mock implementation of EventPublisher for testing.
#[derive(Default)]
pub struct MockEventPublisher {
    pub published_events: Arc<Mutex<Vec<Event>>>,
    pub network_events: Arc<Mutex<Vec<Event>>>,
}

impl MockEventPublisher {
    pub fn new() -> Self {
        Self {
            published_events: Arc::new(Mutex::new(Vec::new())),
            network_events: Arc::new(Mutex::new(Vec::new())),
        }
    }
}

#[async_trait]
impl EventPublisher for MockEventPublisher {
    async fn publish(&self, event: &Event) -> Result<()> {
        self.published_events.lock().await.push(event.clone());
        Ok(())
    }

    async fn publish_to_network(&self, event: &Event) -> Result<()> {
        self.network_events.lock().await.push(event.clone());
        Ok(())
    }

    async fn subscribe<F>(&self, _event_type: &str, _handler: F) -> Result<()>
    where
        F: Fn(Event) -> futures::future::BoxFuture<'static, Result<()>> + Send + Sync + 'static,
    {
        Ok(())
    }
}

// ============================================================================
// MockContentRepository
// ============================================================================

/// Mock implementation of ContentRepository for testing.
#[derive(Default)]
pub struct MockContentRepository {
    pub contents: Arc<Mutex<HashMap<String, Vec<u8>>>>,
    pub history: Arc<Mutex<HashMap<String, Vec<String>>>>,
    pub operations: Arc<Mutex<Vec<SerializedOperation>>>,
    pub next_cid: Arc<Mutex<u64>>,
    pub access_policies: Arc<Mutex<HashMap<String, AccessPolicy>>>,
    /// When true, `get_access_policy` fails — used to test that read
    /// authorization fails closed on policy-store errors.
    pub access_policy_error: Arc<Mutex<bool>>,
    /// Contents whose history holds a delete operation.
    pub deleted: Arc<Mutex<std::collections::HashSet<String>>>,
}

impl MockContentRepository {
    pub fn new() -> Self {
        Self {
            contents: Arc::new(Mutex::new(HashMap::new())),
            history: Arc::new(Mutex::new(HashMap::new())),
            operations: Arc::new(Mutex::new(Vec::new())),
            next_cid: Arc::new(Mutex::new(1)),
            access_policies: Arc::new(Mutex::new(HashMap::new())),
            access_policy_error: Arc::new(Mutex::new(false)),
            deleted: Arc::new(Mutex::new(std::collections::HashSet::new())),
        }
    }
}

#[async_trait]
impl ContentRepository for MockContentRepository {
    async fn create_content(
        &self,
        data: &[u8],
        _author: &str,
        _access_policy: Option<AccessPolicy>,
    ) -> Result<CommitResult> {
        let mut next = self.next_cid.lock().await;
        let genesis_cid = format!("genesis-cid-{}", *next);
        let version_cid = format!("version-cid-{}", *next);
        *next += 1;

        self.contents
            .lock()
            .await
            .insert(genesis_cid.clone(), data.to_vec());
        self.history
            .lock()
            .await
            .insert(genesis_cid.clone(), vec![version_cid.clone()]);

        Ok(CommitResult {
            genesis_cid,
            version_cid,
            is_new: true,
        })
    }

    async fn update_content(
        &self,
        genesis_cid: &str,
        data: &[u8],
        _author: &str,
        _access_policy: Option<AccessPolicy>,
    ) -> Result<CommitResult> {
        let mut next = self.next_cid.lock().await;
        let version_cid = format!("version-cid-{}", *next);
        *next += 1;

        self.contents
            .lock()
            .await
            .insert(genesis_cid.to_string(), data.to_vec());

        if let Some(history) = self.history.lock().await.get_mut(genesis_cid) {
            history.push(version_cid.clone());
        }

        Ok(CommitResult {
            genesis_cid: genesis_cid.to_string(),
            version_cid,
            is_new: false,
        })
    }

    async fn get_latest(&self, genesis_cid: &str) -> Result<Option<Vec<u8>>> {
        Ok(self.contents.lock().await.get(genesis_cid).cloned())
    }

    async fn delete_content(&self, genesis_cid: &str, _author: &str) -> Result<CommitResult> {
        if !self.contents.lock().await.contains_key(genesis_cid) {
            return Err(anyhow::anyhow!("Content not found: {genesis_cid}"));
        }
        self.deleted.lock().await.insert(genesis_cid.to_string());
        let mut next = self.next_cid.lock().await;
        let version_cid = format!("version-cid-{}", *next);
        *next += 1;
        if let Some(history) = self.history.lock().await.get_mut(genesis_cid) {
            history.push(version_cid.clone());
        }
        Ok(CommitResult {
            genesis_cid: genesis_cid.to_string(),
            version_cid,
            is_new: false,
        })
    }

    async fn is_deleted(&self, genesis_cid: &str) -> Result<bool> {
        Ok(self.deleted.lock().await.contains(genesis_cid))
    }

    async fn get_latest_with_version(
        &self,
        genesis_cid: &str,
    ) -> Result<Option<(Vec<u8>, String)>> {
        let contents = self.contents.lock().await;
        let history = self.history.lock().await;

        if let Some(data) = contents.get(genesis_cid) {
            // Get the latest version CID from history
            let version_cid = history
                .get(genesis_cid)
                .and_then(|h| h.last().cloned())
                .unwrap_or_else(|| genesis_cid.to_string());
            Ok(Some((data.clone(), version_cid)))
        } else {
            Ok(None)
        }
    }

    async fn get_version(&self, genesis_cid: &str, version_cid: &str) -> Result<Option<Vec<u8>>> {
        // Scoped to the given series, mirroring the real implementation.
        let contents = self.contents.lock().await;
        if let Some(history) = self.history.lock().await.get(genesis_cid) {
            if history.contains(&version_cid.to_string()) {
                return Ok(contents.get(genesis_cid).cloned());
            }
        }
        Ok(None)
    }

    async fn get_latest_node_bytes_with_version(
        &self,
        genesis_cid: &str,
    ) -> Result<Option<(Vec<u8>, String)>> {
        // Mock returns the stored bytes as-is (tests that need real Node CBOR
        // build it explicitly). Mirrors get_latest_with_version.
        self.get_latest_with_version(genesis_cid).await
    }

    async fn get_version_node_bytes(
        &self,
        genesis_cid: &str,
        version_cid: &str,
    ) -> Result<Option<Vec<u8>>> {
        self.get_version(genesis_cid, version_cid).await
    }

    async fn get_history(&self, genesis_cid: &str) -> Result<Vec<String>> {
        Ok(self
            .history
            .lock()
            .await
            .get(genesis_cid)
            .cloned()
            .unwrap_or_default())
    }

    async fn get_operations(
        &self,
        _genesis_cid: &str,
        _since_version: Option<&str>,
    ) -> Result<Vec<SerializedOperation>> {
        Ok(self.operations.lock().await.clone())
    }

    async fn apply_operations(&self, operations: &[SerializedOperation]) -> Result<usize> {
        let mut ops = self.operations.lock().await;
        ops.extend(operations.iter().cloned());
        Ok(operations.len())
    }

    async fn exists(&self, genesis_cid: &str) -> Result<bool> {
        Ok(self.contents.lock().await.contains_key(genesis_cid))
    }

    async fn has_genesis(&self, genesis_cid: &str) -> Result<bool> {
        // The mock has no partial-DAG concept: a content is present with its
        // genesis or absent entirely, so this mirrors `exists`.
        Ok(self.contents.lock().await.contains_key(genesis_cid))
    }

    async fn get_access_policy(&self, genesis_cid: &str) -> Result<Option<AccessPolicy>> {
        if *self.access_policy_error.lock().await {
            return Err(anyhow::anyhow!("policy store unavailable"));
        }
        Ok(self.access_policies.lock().await.get(genesis_cid).cloned())
    }

    async fn update_access_policy(
        &self,
        genesis_cid: &str,
        access_policy: AccessPolicy,
        _author: &str,
    ) -> Result<CommitResult> {
        self.access_policies
            .lock()
            .await
            .insert(genesis_cid.to_string(), access_policy);
        let mut next = self.next_cid.lock().await;
        let version_cid = format!("version-cid-{}", *next);
        *next += 1;
        Ok(CommitResult {
            genesis_cid: genesis_cid.to_string(),
            version_cid,
            is_new: false,
        })
    }

    async fn prepare_create_operations(
        &self,
        data: &[u8],
        _author: &str,
        _owner_identity: Option<crate::domain::identity::Identity>,
    ) -> Result<crate::port::content_repository::PreparedCreate> {
        let mut next = self.next_cid.lock().await;
        let genesis_cid = format!("genesis-cid-{}", *next);
        *next += 1;
        Ok(crate::port::content_repository::PreparedCreate {
            genesis_cid,
            operations: vec![SerializedOperation {
                data: data.to_vec(),
                genesis_cid: "genesis-cid-mock".to_string(),
                author: "mock".to_string(),
                timestamp: 0,
                node_timestamp: 0,
            }],
        })
    }
}

// ============================================================================
// MockNodeRegistry
// ============================================================================

/// Mock implementation of PersistentNodeRegistry for testing.
#[derive(Default)]
pub struct MockNodeRegistry {
    pub nodes: Arc<Mutex<HashMap<String, NodeSnapshot>>>,
}

impl MockNodeRegistry {
    pub fn new() -> Self {
        Self {
            nodes: Arc::new(Mutex::new(HashMap::new())),
        }
    }
}

#[async_trait]
impl PersistentNodeRegistry for MockNodeRegistry {
    async fn upsert_node(&self, node: &NodeSnapshot) -> Result<()> {
        self.nodes
            .lock()
            .await
            .insert(node.node_id.clone(), node.clone());
        Ok(())
    }

    async fn get_available_capacity(&self, node_id: &str) -> Result<Option<u64>> {
        Ok(self
            .nodes
            .lock()
            .await
            .get(node_id)
            .map(|n| n.available_capacity))
    }

    async fn list_nodes(&self) -> Result<Vec<String>> {
        Ok(self.nodes.lock().await.keys().cloned().collect())
    }

    async fn get_node(&self, node_id: &str) -> Result<Option<NodeSnapshot>> {
        Ok(self.nodes.lock().await.get(node_id).cloned())
    }

    async fn delete_node(&self, node_id: &str) -> Result<()> {
        self.nodes.lock().await.remove(node_id);
        Ok(())
    }

    async fn flush(&self) -> Result<()> {
        Ok(())
    }
}

// ============================================================================
// MockContentNetworkRepository
// ============================================================================

/// Mock implementation of PersistentContentRepository for testing.
#[derive(Default)]
pub struct MockContentNetworkRepository {
    pub networks: Arc<Mutex<HashMap<String, ContentNetwork>>>,
}

impl MockContentNetworkRepository {
    pub fn new() -> Self {
        Self {
            networks: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn with_network(self, network: ContentNetwork) -> Self {
        let mut networks = HashMap::new();
        networks.insert(network.content_id().as_str().to_string(), network);
        Self {
            networks: Arc::new(Mutex::new(networks)),
        }
    }
}

#[async_trait]
impl PersistentContentRepository for MockContentNetworkRepository {
    async fn find_assignable_cids(&self, _capacity: u64) -> Result<Vec<String>> {
        Ok(self.networks.lock().await.keys().cloned().collect())
    }

    async fn get_content_network(&self, content_id: &str) -> Result<Option<ContentNetwork>> {
        Ok(self.networks.lock().await.get(content_id).cloned())
    }

    async fn save_content_network(&self, net: ContentNetwork) -> Result<()> {
        self.networks
            .lock()
            .await
            .insert(net.content_id().as_str().to_string(), net);
        Ok(())
    }

    async fn delete_content_network(&self, content_id: &str) -> Result<()> {
        self.networks.lock().await.remove(content_id);
        Ok(())
    }

    async fn list_content_networks(&self) -> Result<Vec<String>> {
        Ok(self.networks.lock().await.keys().cloned().collect())
    }

    async fn flush(&self) -> Result<()> {
        Ok(())
    }
}

// ============================================================================
// Helper functions
// ============================================================================

/// Create a test ContentNetwork with the given members.
pub fn create_test_network(content_id: &str, members: Vec<&str>) -> ContentNetwork {
    use crate::domain::value_objects::{ContentId, NodeId};

    if members.is_empty() {
        panic!("Cannot create test network with no members");
    }

    let content_id_vo = ContentId::new(content_id.to_string()).expect("Invalid content ID");
    let first_member = NodeId::from_string(members[0].to_string()).expect("Invalid node ID");

    let mut network =
        ContentNetwork::new(content_id_vo, first_member).expect("Failed to create test network");

    // Add remaining members
    for member in members.iter().skip(1) {
        let node_id = NodeId::from_string(member.to_string()).expect("Invalid node ID");
        network.add_member(node_id);
    }

    network
}

/// Create a test NodeSnapshot.
pub fn create_test_node(
    node_id: &str,
    total_capacity: u64,
    available_capacity: u64,
) -> NodeSnapshot {
    NodeSnapshot {
        node_id: node_id.to_string(),
        total_capacity,
        available_capacity,
    }
}

/// Create a test SerializedOperation.
pub fn create_test_operation(genesis_cid: &str, author: &str) -> SerializedOperation {
    SerializedOperation {
        data: vec![1, 2, 3, 4],
        genesis_cid: genesis_cid.to_string(),
        author: author.to_string(),
        timestamp: 12345,
        node_timestamp: 12345,
    }
}

/// A JSON value that nests `serde_json`'s private RawValue map key `layers` deep,
/// each layer wrapping 120 levels of arrays.
///
/// serde_json < 1.0.157 with the `raw_value` feature re-parsed the string under that
/// key with a fresh recursion budget, so this input slipped past the 128-level depth
/// limit and overflowed the stack while deserializing a `serde_json::Value`
/// (RUSTSEC-2026-0650). Taken from the advisory.
pub fn nested_raw_value_json(layers: usize) -> String {
    let mut nested = "1".to_string();
    for _ in 0..layers {
        let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120))
            .replace('\\', "\\u005c")
            .replace('"', "\\u0022");
        nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
    }
    nested
}

/// An unsigned ES256 JWT carrying `payload_json` verbatim as its payload.
pub fn unsigned_jwt(payload_json: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    let header = r#"{"alg":"ES256","typ":"JWT","ver":"1.0"}"#;
    format!(
        "{}.{}.{}",
        URL_SAFE_NO_PAD.encode(header),
        URL_SAFE_NO_PAD.encode(payload_json),
        URL_SAFE_NO_PAD.encode([0u8; 64])
    )
}
