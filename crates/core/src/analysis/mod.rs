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

pub fn run(
    conn: &Connection,
    on_stage: &(dyn Fn(ImportStage) + Send + Sync),
) -> Result<(), CoreError> {
    on_stage(ImportStage::IdentifyingDevices);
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
    networks::gateways(conn)?;

    on_stage(ImportStage::SurfacingFindings);
    findings::generate(conn)?;
    questions::generate(conn)?;

    Ok(())
}
