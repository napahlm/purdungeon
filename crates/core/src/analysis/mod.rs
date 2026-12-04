//! Post-ingest analysis: identity resolution, protocol classification, role
//! inference, Purdue level placement, findings, and the questions the files
//! leave open. Runs once per import, writes results back into the session
//! database so the UI only ever queries.

mod findings;
mod identity;
pub(crate) mod networks;
pub(crate) mod ports;
pub(crate) mod questions;
mod roles;

use rusqlite::Connection;

use crate::types::ImportStage;
use crate::CoreError;

/// What an analysis run did that its caller may have to act on.
#[derive(Debug, Default, Clone, Copy)]
pub struct Report {
    /// Device rows folded into others because they turned out to be the
    /// same interface. Anything holding host ids from before the run (a
    /// live capture's writer) must reread them when this is not zero.
    pub joined: usize,
    /// Device rows the run made itself, for routers that only their MAC is
    /// known of. The same holds: whoever keeps a picture of the hosts must
    /// reread it.
    pub made: usize,
}

/// Work the findings out again and nothing else: for a change that only
/// they depend on (a file was hidden or shown).
pub(crate) fn refresh_findings(conn: &Connection) -> Result<(), CoreError> {
    findings::generate(conn)
}

pub fn run(
    conn: &Connection,
    on_stage: &(dyn Fn(ImportStage) + Send + Sync),
) -> Result<Report, CoreError> {
    on_stage(ImportStage::IdentifyingDevices);
    // One interface is one device, whatever addresses it goes by. First,
    // so everything below sees each device once.
    let joined = identity::join_interfaces(conn)?;
    // What the user already decided holds for whatever arrived since.
    questions::apply_decisions(conn)?;
    identity::resolve(conn)?;
    ports::classify_connections(conn)?;
    roles::collect_host_protocols(conn)?;
    roles::collect_host_services(conn)?;

    on_stage(ImportStage::MappingConversations);
    let profiles = roles::build_profiles(conn)?;

    on_stage(ImportStage::InferringRoles);
    roles::infer_and_store(conn, &profiles)?;
    networks::assign(conn)?;
    let made = networks::gateways(conn)?;
    roles::name_forwarders(conn)?;

    on_stage(ImportStage::SurfacingFindings);
    findings::generate(conn)?;
    questions::generate(conn)?;

    Ok(Report { joined, made })
}
