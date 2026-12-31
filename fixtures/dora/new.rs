// dora-rs/dora, libraries/coordinator-store/src/lib.rs at 3d33cf1e (adds `terminal`) (Apache-2.0),
// with dora_message::common::DaemonId inlined. NodeId/comments removed.
pub struct DataflowRecord {
    pub uuid: Uuid,
    pub name: Option<String>,
    pub descriptor_json: String,
    pub status: DataflowStatus,
    pub daemon_ids: Vec<DaemonId>,
    #[serde(default)]
    pub node_to_daemon: BTreeMap<String, String>,
    #[serde(default)]
    pub uv: bool,
    pub generation: u64,
    pub created_at: u64,
    pub updated_at: u64,
}
pub struct DaemonId {
    machine_id: Option<String>,
    uuid: Uuid,
}
pub enum DataflowStatus {
    Pending,
    Running,
    Recovering,
    Stopping,
    Succeeded,
    Failed {
        error: String,
        #[serde(default)]
        terminal: bool,
    },
}
