//! Fencing authority for the Core, backed by a quorum-replicated etcd cluster (etcd v3 JSON gateway).
//!
//! Model (mirrors `python/aigov_py/fencing_authority.py`):
//! - Leadership is one key, `/aigov/<cluster>/leader`, created inside a lease. Acquisition is one transaction that succeeds only when the
//!   key does not exist, so concurrent promotion has exactly one winner.
//! - The fencing epoch is the key's `create_revision`. etcd revisions only increase, so every later leader has a larger epoch.
//! - Authority is checked by linearizable reads of the quorum. Any failure to answer is an error, never a pass (fail closed).
//! - The holder keeps its lease alive. Authority is also lost locally when no keepalive has succeeded within the TTL, even if the
//!   quorum is unreachable, so a partitioned Core stops issuing on its own clock, not on a reply that may never come.
//!
//! Configuration (all required together; when `AIGOV_FENCING_ETCD_ENDPOINTS` is unset, fencing is off and nothing changes):
//!   AIGOV_FENCING_ETCD_ENDPOINTS   comma-separated client URLs of the etcd members
//!   AIGOV_FENCING_CLUSTER          the cluster name used in the key path
//!   AIGOV_FENCING_NODE             this Core's identity in the leadership key
//!   AIGOV_FENCING_TTL_SECONDS      lease TTL (default 5)

use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use base64::Engine;
use serde_json::{json, Value};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::STANDARD;

/// A leadership this process holds.
#[derive(Debug, Clone)]
pub struct Held {
    pub node: String,
    pub epoch: u64,
    pub lease_id: String,
    pub ttl: Duration,
    /// Last successful keepalive. Authority expires locally when this is older than `ttl`.
    pub last_renewed: Arc<Mutex<Instant>>,
}

/// The configured authority client.
#[derive(Debug, Clone)]
pub struct Authority {
    pub endpoints: Vec<String>,
    pub key: String,
    pub node: String,
    pub ttl: Duration,
    client: reqwest::Client,
}

static HELD: OnceLock<Mutex<Option<(Authority, Held)>>> = OnceLock::new();

fn held_slot() -> &'static Mutex<Option<(Authority, Held)>> {
    HELD.get_or_init(|| Mutex::new(None))
}

/// Read the fencing configuration. `Ok(None)` when fencing is not configured.
pub fn config_from_env() -> Result<Option<Authority>, String> {
    let endpoints = match std::env::var("AIGOV_FENCING_ETCD_ENDPOINTS") {
        Err(_) => return Ok(None),
        Ok(v) if v.trim().is_empty() => return Ok(None),
        Ok(v) => v,
    };
    let endpoints: Vec<String> = endpoints
        .split(',')
        .map(|s| s.trim().trim_end_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if endpoints.is_empty() {
        return Err("AIGOV_FENCING_ETCD_ENDPOINTS names no endpoint".to_string());
    }
    let cluster = std::env::var("AIGOV_FENCING_CLUSTER")
        .map_err(|_| "AIGOV_FENCING_CLUSTER is required with fencing".to_string())?;
    let node = std::env::var("AIGOV_FENCING_NODE")
        .map_err(|_| "AIGOV_FENCING_NODE is required with fencing".to_string())?;
    if cluster.trim().is_empty()
        || node.trim().is_empty()
        || cluster.contains('/')
        || node.contains('"')
    {
        return Err("fencing cluster and node names must be non-empty; the cluster name must not contain '/'".to_string());
    }
    let ttl_secs: u64 = match std::env::var("AIGOV_FENCING_TTL_SECONDS") {
        Err(_) => 5,
        Ok(v) => v.trim().parse().map_err(|_| {
            "AIGOV_FENCING_TTL_SECONDS must be a whole number of seconds".to_string()
        })?,
    };
    if ttl_secs == 0 {
        return Err("AIGOV_FENCING_TTL_SECONDS must be positive".to_string());
    }
    // A request to a member that does not answer must give up well inside the TTL. Otherwise a few dead links make the keepalive arrive
    // after etcd has already expired the lease, and a partial partition costs the authority it could have kept.
    let request_timeout = Duration::from_millis((ttl_secs * 1000 / 4).max(200));
    let client = reqwest::Client::builder()
        .timeout(request_timeout)
        .build()
        .map_err(|e| format!("fencing client: {e}"))?;
    Ok(Some(Authority {
        endpoints,
        key: format!("/aigov/{cluster}/leader"),
        node,
        ttl: Duration::from_secs(ttl_secs),
        client,
    }))
}

impl Authority {
    /// POST to the first member that answers. A member that cannot reach the quorum does not answer linearizable requests, so a
    /// reply is only ever a quorum reply. No answer from any member is an error.
    async fn post(&self, path: &str, body: Value) -> Result<Value, String> {
        // Retry across the members within two thirds of the TTL. Measured on a three-member etcd cluster, the first read served by the
        // survivors after the leader is killed took 1.1 to 1.6 s, so a budget of half the TTL (1.5 s at TTL 3 s) refused issuance in
        // about half of the runs. Two thirds covers that window and still refuses before the lease can expire (an outage refuses at
        // 2 s of a 3 s TTL). The quorum reply is linearizable, so a longer budget cannot issue on a stale epoch.
        let budget = self.ttl * 2 / 3;
        let started = Instant::now();
        let mut last = String::from("no endpoint");
        loop {
            for endpoint in &self.endpoints {
                match self
                    .client
                    .post(format!("{endpoint}{path}"))
                    .json(&body)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        return resp
                            .json::<Value>()
                            .await
                            .map_err(|e| format!("fencing {path}: bad reply: {e}"));
                    }
                    Ok(resp) => last = format!("{endpoint}{path}: HTTP {}", resp.status()),
                    Err(e) => last = format!("{endpoint}{path}: {e}"),
                }
            }
            if started.elapsed() >= budget {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(format!(
            "no quorum answer for {path} within {budget:?}: {last}"
        ))
    }

    fn key_b64(&self) -> String {
        B64.encode(self.key.as_bytes())
    }

    /// The fence record key (R-10). Persistent, without a lease. Its state is `fenced`, `held` or `fencing`, with the holder's lease.
    fn gen_key_b64(&self) -> String {
        B64.encode(self.key.replace("/leader", "/gen").as_bytes())
    }

    /// Create the fence record in the fenced state, once per cluster. Returns false when it already exists. Without a record no
    /// authority can be acquired (`fence_required`).
    pub async fn initialize(&self) -> Result<bool, String> {
        let state = B64.encode(
            json!({ "state": "fenced", "lease": Value::Null })
                .to_string()
                .as_bytes(),
        );
        let txn = self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [{ "key": self.gen_key_b64(), "target": "CREATE", "result": "EQUAL", "create_revision": "0" }],
                    "success": [{ "request_put": { "key": self.gen_key_b64(), "value": state } }],
                    "failure": [],
                }),
            )
            .await?;
        Ok(txn["succeeded"].as_bool() == Some(true))
    }

    /// The fence record's value and mod revision, or `None` when it was never initialized.
    async fn gen_record(&self) -> Result<Option<(Value, u64)>, String> {
        let reply = self
            .post("/v3/kv/range", json!({ "key": self.gen_key_b64() }))
            .await?;
        let Some(kv) = reply["kvs"].as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        let mod_revision: u64 = kv["mod_revision"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or("fencing: fence record has no mod_revision")?;
        let raw = B64
            .decode(kv["value"].as_str().unwrap_or(""))
            .map_err(|e| format!("fencing: bad fence record: {e}"))?;
        let record: Value =
            serde_json::from_slice(&raw).map_err(|e| format!("fencing: bad fence record: {e}"))?;
        Ok(Some((record, mod_revision)))
    }

    /// (state, lease id, mod revision) of the fence record, or `None` when it was never initialized.
    pub async fn fence_record(&self) -> Result<Option<(String, Option<String>, u64)>, String> {
        let Some((record, mod_revision)) = self.gen_record().await? else {
            return Ok(None);
        };
        let state = record["state"]
            .as_str()
            .ok_or("fencing: fence record names no state")?
            .to_string();
        let lease = record["lease"].as_str().map(str::to_string);
        Ok(Some((state, lease, mod_revision)))
    }

    fn node_key_b64(&self, node: &str) -> String {
        B64.encode(
            format!(
                "{}/node/{}/fenced",
                self.key.trim_end_matches("/leader"),
                node
            )
            .as_bytes(),
        )
    }

    /// Record that `node` is physically fenced (R-10, RecordFence). The caller must have stopped the node and confirmed the stop.
    pub async fn record_node_fenced(&self, node: &str) -> Result<(), String> {
        let value = B64.encode(json!({ "fenced": true }).to_string().as_bytes());
        self.post(
            "/v3/kv/put",
            json!({ "key": self.node_key_b64(node), "value": value }),
        )
        .await?;
        Ok(())
    }

    /// Whether the node's fence record exists (R-10).
    pub async fn node_fenced(&self, node: &str) -> Result<bool, String> {
        let reply = self
            .post("/v3/kv/range", json!({ "key": self.node_key_b64(node) }))
            .await?;
        let Some(kv) = reply["kvs"].as_array().and_then(|a| a.first()) else {
            return Ok(false);
        };
        let raw = B64
            .decode(kv["value"].as_str().unwrap_or(""))
            .map_err(|e| format!("fencing: bad node record: {e}"))?;
        let record: Value =
            serde_json::from_slice(&raw).map_err(|e| format!("fencing: bad node record: {e}"))?;
        Ok(record["fenced"].as_bool() == Some(true))
    }

    /// Compare-and-set of the fence record. Refused when the record changed since it was read.
    async fn put_record(
        &self,
        expected_mod: u64,
        state: &str,
        lease: Option<&str>,
        node: Option<&str>,
        what: &str,
    ) -> Result<(), String> {
        let value = B64.encode(
            json!({ "state": state, "lease": lease, "node": node })
                .to_string()
                .as_bytes(),
        );
        let txn = self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [{ "key": self.gen_key_b64(), "target": "MOD", "result": "EQUAL", "mod_revision": expected_mod.to_string() }],
                    "success": [{ "request_put": { "key": self.gen_key_b64(), "value": value } }],
                    "failure": [],
                }),
            )
            .await?;
        if txn["succeeded"].as_bool() != Some(true) {
            return Err(format!(
                "fencing: the fence record changed during {what}; retry from the current state"
            ));
        }
        Ok(())
    }

    async fn lease_alive(&self, lease_id: &str) -> Result<bool, String> {
        let reply = self
            .post("/v3/lease/timetolive", json!({ "ID": lease_id }))
            .await?;
        let ttl = reply["TTL"]
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .or_else(|| reply["TTL"].as_i64())
            .unwrap_or(-1);
        Ok(ttl > 0)
    }

    /// Acquire leadership. The fence record must be `fenced` (R-10): the previous holder's lease was revoked AND its fence was recorded.
    /// The record changes in the same transaction as the leadership (compare-and-set on its revision). Fails with `fence_required` when
    /// the record does not allow a takeover, and with another error when another node holds the authority or the quorum cannot answer.
    pub async fn acquire(&self) -> Result<Held, String> {
        let Some((state, _, mod_revision)) = self.fence_record().await? else {
            return Err("fence_required: the authority is not initialized (run initialize once per cluster)".to_string());
        };
        if state != "fenced" {
            return Err(format!("fence_required: the fence record is {state:?}: the previous holder has not been fenced"));
        }
        let grant = self
            .post(
                "/v3/lease/grant",
                json!({ "TTL": self.ttl.as_secs().to_string() }),
            )
            .await?;
        let lease_id = grant["ID"]
            .as_str()
            .ok_or("fencing: lease grant returned no ID")?
            .to_string();
        let value = B64.encode(json!({ "node": self.node }).to_string().as_bytes());
        let held_record = B64.encode(
            json!({ "state": "held", "lease": lease_id, "node": self.node })
                .to_string()
                .as_bytes(),
        );
        let txn = self
            .post(
                "/v3/kv/txn",
                json!({
                    "compare": [
                        { "key": self.key_b64(), "target": "CREATE", "result": "EQUAL", "create_revision": "0" },
                        { "key": self.gen_key_b64(), "target": "MOD", "result": "EQUAL", "mod_revision": mod_revision.to_string() }
                    ],
                    "success": [
                        { "request_put": { "key": self.key_b64(), "value": value, "lease": lease_id } },
                        { "request_put": { "key": self.gen_key_b64(), "value": held_record } }
                    ],
                    "failure": [{ "request_range": { "key": self.key_b64() } }],
                }),
            )
            .await?;
        if txn["succeeded"].as_bool() != Some(true) {
            let _ = self
                .post("/v3/lease/revoke", json!({ "ID": lease_id }))
                .await;
            return Err(format!(
                "fencing: another node holds the authority for {}, or the fence record changed",
                self.key
            ));
        }
        let epoch: u64 = txn["header"]["revision"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or("fencing: transaction returned no revision")?;
        Ok(Held {
            node: self.node.clone(),
            epoch,
            lease_id,
            ttl: self.ttl,
            last_renewed: Arc::new(Mutex::new(Instant::now())),
        })
    }

    /// Revoke a lease without recording a fence. The leader key goes, but the record stays in its state, which still refuses a takeover
    /// until `fence_current` records the fence. Idempotent for a lease that is already gone.
    pub async fn revoke_lease(&self, lease_id: &str) -> Result<(), String> {
        if self.lease_alive(lease_id).await? {
            match self
                .post("/v3/lease/revoke", json!({ "ID": lease_id }))
                .await
            {
                Ok(_) => {}
                // The lease expired between the liveness check and the revocation: it is gone, which is what a revocation means.
                Err(e) if e.contains("requested lease not found") => {}
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    /// Record the fence of the current holder: `fencing`, revoke its lease, then `fenced`. The record becomes `fenced` only when the
    /// holder's node is recorded as fenced (`record_node_fenced`), so a lease revocation alone never completes a fence (R-10). Idempotent
    /// and resumable: an interrupted fence stays `fencing`, which refuses every takeover until a later call completes it. Returns false
    /// when already fenced.
    pub async fn fence_current(&self) -> Result<bool, String> {
        let Some((record, mod_revision)) = self.gen_record().await? else {
            return Err("fence_required: the authority is not initialized (run initialize once per cluster)".to_string());
        };
        let state = record["state"]
            .as_str()
            .ok_or("fencing: fence record names no state")?
            .to_string();
        if state == "fenced" {
            return Ok(false);
        }
        let (mut lease_id, mut node, mut mod_revision) = (
            record["lease"].as_str().map(str::to_string),
            record["node"].as_str().map(str::to_string),
            mod_revision,
        );
        if state == "held" {
            self.put_record(
                mod_revision,
                "fencing",
                lease_id.as_deref(),
                node.as_deref(),
                "fencing",
            )
            .await?;
            let Some((record2, mod2)) = self.gen_record().await? else {
                return Err("fencing: fence record disappeared".to_string());
            };
            lease_id = record2["lease"].as_str().map(str::to_string);
            node = record2["node"].as_str().map(str::to_string);
            mod_revision = mod2;
        }
        if let Some(id) = lease_id.as_deref() {
            if self.lease_alive(id).await? {
                self.post("/v3/lease/revoke", json!({ "ID": id })).await?;
            }
            if self.lease_alive(id).await? {
                return Err(
                    "fencing: the holder's lease is still alive after revocation".to_string(),
                );
            }
        }
        let Some(holder) = node.as_deref() else {
            return Err("fence_required: the record names no holder node".to_string());
        };
        if !self.node_fenced(holder).await? {
            return Err(format!(
                "fence_required: the holder {holder:?} is not recorded as fenced"
            ));
        }
        self.put_record(mod_revision, "fenced", None, None, "completing the fence")
            .await?;
        Ok(true)
    }

    /// The current authority: (epoch, holder node), or `None` when no leader exists. Errors when the quorum cannot answer.
    pub async fn current(&self) -> Result<Option<(u64, String)>, String> {
        let reply = self
            .post("/v3/kv/range", json!({ "key": self.key_b64() }))
            .await?;
        let Some(kv) = reply["kvs"].as_array().and_then(|a| a.first()) else {
            return Ok(None);
        };
        let epoch: u64 = kv["create_revision"]
            .as_str()
            .and_then(|s| s.parse().ok())
            .ok_or("fencing: authority key has no create_revision")?;
        let raw = B64
            .decode(kv["value"].as_str().unwrap_or(""))
            .map_err(|e| format!("fencing: bad authority value: {e}"))?;
        let holder: Value = serde_json::from_slice(&raw)
            .map_err(|e| format!("fencing: bad authority value: {e}"))?;
        let node = holder["node"]
            .as_str()
            .ok_or("fencing: authority value names no node")?
            .to_string();
        Ok(Some((epoch, node)))
    }

    /// Renew the lease once. Errors when the lease is gone or the quorum cannot answer.
    pub async fn renew(&self, held: &Held) -> Result<(), String> {
        let reply = self
            .post("/v3/lease/keepalive", json!({ "ID": held.lease_id }))
            .await?;
        let ttl = reply["result"]["TTL"]
            .as_str()
            .or_else(|| reply["TTL"].as_str())
            .and_then(|s| s.parse::<i64>().ok())
            .unwrap_or(0);
        if ttl <= 0 {
            return Err(format!("fencing: lease {} expired", held.lease_id));
        }
        Ok(())
    }
}

/// Acquire authority at startup and keep it alive. When fencing is not configured this does nothing. A failure refuses startup, so a
/// node that cannot establish authority never serves consequential requests.
pub async fn init_from_env() -> Result<(), String> {
    let Some(authority) = config_from_env()? else {
        return Ok(());
    };
    let held = authority.acquire().await?;
    let epoch = held.epoch;
    let renew_every = (authority.ttl / 3).max(Duration::from_millis(200));
    let keeper_auth = authority.clone();
    let keeper_held = held.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(renew_every).await;
            match keeper_auth.renew(&keeper_held).await {
                Ok(()) => *keeper_held.last_renewed.lock().unwrap() = Instant::now(),
                Err(e) => {
                    eprintln!("fencing: keepalive failed ({e}); authority will expire locally")
                }
            }
        }
    });
    *held_slot().lock().unwrap() = Some((authority, held));
    eprintln!("fencing: holding authority at epoch {epoch}");
    Ok(())
}

/// The fencing epoch to stamp into a new authorization, or `None` when fencing is not configured.
///
/// Fails closed: the local lease must not have lapsed by TTL, and the quorum must confirm that this node still holds the current
/// epoch. A node that lost its lease, or that cannot reach the quorum, issues nothing.
pub async fn epoch_for_issuance() -> Result<Option<u64>, String> {
    let snapshot = held_slot().lock().unwrap().clone();
    let Some((authority, held)) = snapshot else {
        return Ok(None);
    };
    let age = held.last_renewed.lock().unwrap().elapsed();
    if age > held.ttl {
        return Err(format!(
            "fencing: no successful keepalive for {:?} (TTL {:?}); authority is expired locally",
            age, held.ttl
        ));
    }
    match authority.current().await? {
        Some((epoch, node)) if epoch == held.epoch && node == held.node => Ok(Some(epoch)),
        Some((epoch, node)) => Err(format!(
            "fencing: authority is epoch {epoch} held by {node}; this node holds epoch {} and must not issue",
            held.epoch
        )),
        None => Err("fencing: no authority is held; refusing to issue".to_string()),
    }
}

/// The executor's rule, as the Core exposes it for tests and for co-located executors: an authorization is accepted for execution only
/// when its epoch is the current epoch. Fails closed when the quorum cannot answer.
pub async fn executor_accepts_epoch(
    authority: &Authority,
    authorization_epoch: u64,
) -> Result<bool, String> {
    Ok(matches!(authority.current().await?, Some((epoch, _)) if epoch == authorization_epoch))
}

/// Whether `epoch` is the current authority epoch, as read from the quorum. `Err` when fencing is not configured on this node (a stored
/// fenced authorization cannot be confirmed here) or when the quorum cannot answer. Fails closed.
pub async fn epoch_is_current(epoch: u64) -> Result<bool, String> {
    let snapshot = held_slot().lock().unwrap().clone();
    let Some((authority, _)) = snapshot else {
        return Err("fencing is not configured on this node; the stored authorization's epoch cannot be confirmed".to_string());
    };
    Ok(matches!(authority.current().await?, Some((current, _)) if current == epoch))
}

/// The fencing epoch a commit must match, read from the quorum: `None` when fencing is not configured on this node (nothing to check),
/// the current epoch otherwise. Fails closed: a configured node whose quorum cannot answer, or that finds no authority, refuses.
pub async fn current_epoch_for_commit() -> Result<Option<u64>, String> {
    let snapshot = held_slot().lock().unwrap().clone();
    let Some((authority, _)) = snapshot else {
        return Ok(None);
    };
    match authority.current().await? {
        Some((epoch, _)) => Ok(Some(epoch)),
        None => Err("fencing: no authority is held; refusing to commit".to_string()),
    }
}
