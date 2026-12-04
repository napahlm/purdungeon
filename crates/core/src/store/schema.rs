use std::path::PathBuf;

use rusqlite::Connection;

use crate::CoreError;

/// Every table of a session. Indexes on the packet-sized tables are made
/// and dropped around imports (see [`create_packet_indexes`]).
const TABLES: &str = "CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY,
    mac_address TEXT NOT NULL,
    -- NULL for a device known only by its MAC (LLDP/CDP/DHCP, no IP traffic)
    ip_address TEXT UNIQUE,
    hostname TEXT,
    vendor TEXT,
    role TEXT NOT NULL DEFAULT 'unknown',
    role_confidence REAL NOT NULL DEFAULT 0,
    role_evidence TEXT,
    purdue_level INTEGER,
    role_override TEXT,
    level_override INTEGER,
    protocols TEXT NOT NULL DEFAULT '',
    link_protocols TEXT NOT NULL DEFAULT '',
    -- Comma-joined named services a scan found listening (see `services`)
    services TEXT NOT NULL DEFAULT '',
    is_external INTEGER NOT NULL DEFAULT 0,
    -- The network the device sits in, as a CIDR (see analysis/networks.rs).
    -- NULL for an external host and for a device with no address.
    network TEXT,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_hosts_mac_only
    ON hosts(mac_address) WHERE ip_address IS NULL;

CREATE TABLE IF NOT EXISTS connections (
    id INTEGER PRIMARY KEY,
    src_host_id INTEGER NOT NULL,
    dst_host_id INTEGER NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol TEXT NOT NULL,
    app_protocol TEXT,
    vlan_id INTEGER,
    packet_count INTEGER NOT NULL DEFAULT 1,
    byte_count INTEGER NOT NULL DEFAULT 0,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS packets (
    id INTEGER PRIMARY KEY,
    -- NULL for link-layer-only frames (ARP, LLDP, CDP)
    connection_id INTEGER,
    timestamp REAL NOT NULL,
    length INTEGER NOT NULL,
    -- The capture file or live run the frame came from, so a capture can
    -- be taken out of the project again with exactly what it added
    source_id INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS modbus_events (
    id INTEGER PRIMARY KEY,
    connection_id INTEGER NOT NULL,
    src_host_id INTEGER NOT NULL,
    dst_host_id INTEGER NOT NULL,
    timestamp REAL NOT NULL,
    is_request INTEGER NOT NULL,
    transaction_id INTEGER NOT NULL,
    unit_id INTEGER NOT NULL,
    function_code INTEGER NOT NULL,
    is_exception INTEGER NOT NULL DEFAULT 0,
    exception_code INTEGER,
    start_address INTEGER,
    quantity INTEGER,
    is_write INTEGER NOT NULL DEFAULT 0,
    source_id INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL,
    severity TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    host_ids TEXT NOT NULL DEFAULT '',
    connection_ids TEXT NOT NULL DEFAULT ''
);

-- One row per (device, kind, value, protocol or tool, file) fact; see
-- ingest/evidence.rs. `source_id` names the file or capture that said
-- so, which is what makes a fact traceable and a file removable.
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL,
    kind TEXT NOT NULL,
    value TEXT NOT NULL,
    source_protocol TEXT NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    confidence REAL NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    source_id INTEGER NOT NULL,
    UNIQUE(host_id, kind, value, source_protocol, source_id)
);
CREATE INDEX IF NOT EXISTS idx_evidence_host ON evidence(host_id);

-- Everything stitched into the session: capture files, live runs,
-- scan results, neighbour tables, inventories. See store/sources.rs.
CREATE TABLE IF NOT EXISTS sources (
    id INTEGER PRIMARY KEY,
    -- 'capture' | 'live' | 'scan' | 'table' | 'inventory'
    kind TEXT NOT NULL,
    -- formats::Format::id(): 'pcap', 'nmap-xml', 'nessus', ...
    format TEXT NOT NULL,
    tool TEXT NOT NULL,
    tool_version TEXT,
    -- File name, or the interface of a live run
    label TEXT NOT NULL,
    -- The user's own name for it; NULL while it goes by its label
    name TEXT,
    -- How it is drawn: 'shown' | 'dimmed' | 'hidden'. A picture choice:
    -- the file stays in the project and its facts stay in the panels.
    display TEXT NOT NULL DEFAULT 'shown',
    path TEXT,
    args TEXT,
    -- Identifies one run of a tool across its output files, so the
    -- three files of `nmap -oA` count once
    run_key TEXT,
    -- A second key for the same purpose, where the exports of one run do
    -- not all carry what the first is made of (a Nessus report and its CSV)
    run_alias TEXT,
    -- How much the build that read the file kept of it (sources::READER).
    -- The same file dropped on a build that keeps more is read again into
    -- this row instead of being turned away as already there.
    reader INTEGER NOT NULL DEFAULT 0,
    started REAL,
    finished REAL,
    -- Whether those times come from the file's content. A table or an
    -- inventory says nothing about when, and is dated by its file.
    time_known INTEGER NOT NULL DEFAULT 1,
    -- Where the file says it was taken from, and the device that is
    -- (inferred from the file, or picked by the user)
    vantage_address TEXT,
    vantage_host_id INTEGER,
    devices INTEGER NOT NULL DEFAULT 0,
    services INTEGER NOT NULL DEFAULT 0,
    -- Where the file sits in the project's list. The order is the user's.
    position INTEGER NOT NULL DEFAULT 0,
    -- When it was added to the project, and how large the file was
    added REAL NOT NULL DEFAULT 0,
    size INTEGER,
    -- A capture's frame accounting (types::FrameCounts as JSON): what was
    -- read, what was decoded and what was skipped, by reason
    frames TEXT
);

-- Which source saw which device, and when. A device no capture or
-- live run has sighted is known from scans alone.
CREATE TABLE IF NOT EXISTS host_sources (
    host_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    -- The link-layer protocols this source saw the device in, as the bit
    -- flags of ingest/ingester.rs (ARP 1, LLDP 2, CDP 4)
    links INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (host_id, source_id)
) WITHOUT ROWID;

-- Further addresses of a device beyond `hosts.ip_address`: the same
-- interface seen at another address by a source that names its MAC.
CREATE TABLE IF NOT EXISTS host_addresses (
    address TEXT PRIMARY KEY,
    host_id INTEGER NOT NULL,
    -- The network this address sits in (see analysis/networks.rs); a
    -- device with addresses in two networks sits between them
    network TEXT
) WITHOUT ROWID;

-- Networks reached through a device that it has no address in: it was
-- seen forwarding for them, or it is a hop on a traced route into them.
-- 'external' stands for everything outside the site. Derived: rebuilt by
-- every analysis run.
CREATE TABLE IF NOT EXISTS host_gateways (
    host_id INTEGER NOT NULL,
    network TEXT NOT NULL,
    PRIMARY KEY (host_id, network)
) WITHOUT ROWID;

-- Address ranges that are one link: a dual-stack network's IPv4 subnet and
-- IPv6 prefix are one broadcast domain, and one bubble. `link` is the
-- range the link is known by. Derived: rebuilt by every analysis run.
CREATE TABLE IF NOT EXISTS network_links (
    prefix TEXT PRIMARY KEY,
    link TEXT NOT NULL
) WITHOUT ROWID;

-- The device an address was reached through, when it was only ever seen
-- from beyond a router (see analysis/networks.rs). Derived.
CREATE TABLE IF NOT EXISTS host_vias (
    host_id INTEGER PRIMARY KEY,
    via_host_id INTEGER NOT NULL
) WITHOUT ROWID;

-- The addresses of the machine a live capture ran on, as its operating
-- system listed them for the interface. They are one device whatever the
-- traffic says, and it is where the capture was taken from. `network` is
-- the range the interface's netmask puts the address in, when it gave one:
-- the size of the captured link by the system's own word.
CREATE TABLE IF NOT EXISTS source_addresses (
    source_id INTEGER NOT NULL,
    address TEXT NOT NULL,
    network TEXT,
    PRIMARY KEY (source_id, address)
) WITHOUT ROWID;

-- Which captures a conversation was seen in, so a file can be greyed out
-- or hidden with the traffic only it saw.
CREATE TABLE IF NOT EXISTS connection_sources (
    connection_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    PRIMARY KEY (connection_id, source_id)
) WITHOUT ROWID;

-- What the user set on a device itself: 'dimmed' (greyed out) or
-- 'hidden'. No row means shown.
CREATE TABLE IF NOT EXISTS host_marks (
    host_id INTEGER PRIMARY KEY,
    display TEXT NOT NULL
) WITHOUT ROWID;

-- Saved highlights: named sets of devices and connections picked out for
-- a purpose. A connection is a pair of devices, lower id first.
CREATE TABLE IF NOT EXISTS highlights (
    id INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    note TEXT NOT NULL DEFAULT '',
    position INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS highlight_hosts (
    highlight_id INTEGER NOT NULL,
    host_id INTEGER NOT NULL,
    PRIMARY KEY (highlight_id, host_id)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS highlight_links (
    highlight_id INTEGER NOT NULL,
    a_host_id INTEGER NOT NULL,
    b_host_id INTEGER NOT NULL,
    PRIMARY KEY (highlight_id, a_host_id, b_host_id)
) WITHOUT ROWID;

-- Where the user put each bubble of the network view, by its key
-- ('net:10.0.1.0/24', 'external', 'no-address').
CREATE TABLE IF NOT EXISTS bubble_positions (
    key TEXT PRIMARY KEY,
    x REAL NOT NULL,
    y REAL NOT NULL
) WITHOUT ROWID;

-- Ports a scan found open. Never a conversation: a scan proves a
-- port answers, not that anyone talks to it.
CREATE TABLE IF NOT EXISTS services (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    port INTEGER NOT NULL,
    -- 'tcp' | 'udp' | 'sctp'
    transport TEXT NOT NULL,
    -- The scanner's own name for the service
    name TEXT,
    -- purdungeon's name for it, the vocabulary conversations use
    app_protocol TEXT,
    product TEXT,
    version TEXT,
    extra TEXT,
    confidence REAL NOT NULL,
    first_seen REAL NOT NULL,
    last_seen REAL NOT NULL,
    UNIQUE(host_id, source_id, port, transport)
);
CREATE INDEX IF NOT EXISTS idx_services_host ON services(host_id);

-- What a scanner's script printed about an open port, or about the
-- device as a whole (port 0, no transport): nmap's NSE scripts. `output`
-- is cut at formats::model::OUTPUT_CAP; `output_bytes` is its full length.
CREATE TABLE IF NOT EXISTS scan_scripts (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    port INTEGER NOT NULL DEFAULT 0,
    transport TEXT NOT NULL DEFAULT '',
    script TEXT NOT NULL,
    output TEXT NOT NULL,
    output_bytes INTEGER NOT NULL,
    UNIQUE(host_id, source_id, port, transport, script)
);
CREATE INDEX IF NOT EXISTS idx_scan_scripts_host ON scan_scripts(host_id);

-- What a vulnerability scanner's check is and says wherever it fires:
-- its name, texts, scores and references. A report repeats all of it for
-- every host, so it is stored once per file, and each firing is a row of
-- scan_findings that points here.
CREATE TABLE IF NOT EXISTS scan_plugins (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL,
    -- The scanner's own number for the check (a Nessus plugin id)
    plugin_id INTEGER NOT NULL,
    -- 'vulnerability' | 'compliance'
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    family TEXT,
    -- What a list of findings shows and what the analysis counts by: the
    -- CVSS base score (version 3 before 2), whether an exploit is known,
    -- whether the software is out of support, and the CVEs, comma-joined
    cvss REAL,
    exploit INTEGER NOT NULL DEFAULT 0,
    unsupported INTEGER NOT NULL DEFAULT 0,
    cves TEXT NOT NULL DEFAULT '',
    -- Everything it says (formats::findings::Plugin as JSON), read when
    -- one finding is opened
    detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scan_plugins_source ON scan_plugins(source_id);

-- One time a check fired on one device. While a file is being read,
-- before its devices are placed, `host_id` is minus the number of the
-- file's host record plus one (see ingest/survey.rs); no such row
-- outlives the import.
CREATE TABLE IF NOT EXISTS scan_findings (
    id INTEGER PRIMARY KEY,
    host_id INTEGER NOT NULL,
    source_id INTEGER NOT NULL,
    -- scan_plugins.id: what the check is, as this file describes it
    plugin_ref INTEGER NOT NULL,
    -- The scanner's number for it, so the same check reported by two
    -- files is one finding
    plugin_id INTEGER NOT NULL,
    compliance INTEGER NOT NULL DEFAULT 0,
    port INTEGER NOT NULL DEFAULT 0,
    -- 'tcp' | 'udp' | 'icmp' | '' as the scanner wrote it
    protocol TEXT NOT NULL DEFAULT '',
    service TEXT,
    -- 0 informational, 1 low, 2 medium, 3 high, 4 critical
    severity INTEGER NOT NULL,
    -- A compliance check's outcome: PASSED | FAILED | WARNING | ERROR
    result TEXT,
    -- What the check printed for this device, cut at
    -- formats::model::OUTPUT_CAP; `output_bytes` is its full length
    output TEXT,
    output_bytes INTEGER NOT NULL DEFAULT 0,
    -- What else is particular to this device (JSON): the value a
    -- compliance check found, when the finding was first and last seen
    extra TEXT
);
CREATE INDEX IF NOT EXISTS idx_scan_findings_host ON scan_findings(host_id);
CREATE INDEX IF NOT EXISTS idx_scan_findings_source ON scan_findings(source_id);
-- The few findings a device is marked for on the canvas, and that the
-- analysis summarises: read for every device at once, once a second
-- during a live capture.
CREATE INDEX IF NOT EXISTS idx_scan_findings_severe
    ON scan_findings(host_id) WHERE severity >= 3 AND compliance = 0;

-- One hop on the route a scan traced to a target. `hop_host_id` is
-- NULL for a hop that did not answer.
CREATE TABLE IF NOT EXISTS route_hops (
    id INTEGER PRIMARY KEY,
    source_id INTEGER NOT NULL,
    target_host_id INTEGER NOT NULL,
    ttl INTEGER NOT NULL,
    hop_host_id INTEGER,
    rtt_ms REAL,
    UNIQUE(source_id, target_host_id, ttl)
);

-- Questions are derived like findings and rebuilt by every analysis
-- run; what the user answered lives in `decisions` and survives.
CREATE TABLE IF NOT EXISTS questions (
    id INTEGER PRIMARY KEY,
    key TEXT NOT NULL UNIQUE,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    detail TEXT NOT NULL,
    -- JSON array of {id, label, description}
    options TEXT NOT NULL,
    -- The option in force until the user picks another
    default_option TEXT NOT NULL,
    host_ids TEXT NOT NULL DEFAULT '',
    source_id INTEGER
);
CREATE TABLE IF NOT EXISTS decisions (
    key TEXT PRIMARY KEY,
    answer TEXT NOT NULL
) WITHOUT ROWID;

-- Where the user put a device on the canvas, per view: a spot arranged in
-- the network view means nothing in the Purdue view. In the network view
-- it is the device's offset from the centre of its bubble.
CREATE TABLE IF NOT EXISTS node_positions (
    host_id INTEGER NOT NULL,
    layout TEXT NOT NULL,
    x REAL NOT NULL,
    y REAL NOT NULL,
    PRIMARY KEY (host_id, layout)
) WITHOUT ROWID;

-- What belongs to the project rather than to its files: its name and
-- notes, the view it opens in, the networks the user has named. One JSON
-- value per key (see store/settings.rs).
CREATE TABLE IF NOT EXISTS settings (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
) WITHOUT ROWID;";

/// Marks a database file as a purdungeon project (`PRAGMA application_id`),
/// so a project is recognised by its content like every other file: the
/// ASCII bytes `PDNG`.
pub const APPLICATION_ID: i32 = 0x5044_4E47;

/// The layout of the tables above (`PRAGMA user_version`). Raised when a
/// change would make an older purdungeon misread a project; a project from
/// a newer version is refused with a message rather than opened wrongly.
pub const SCHEMA_VERSION: i32 = 4;

/// Bring a project written by an older purdungeon up to the layout above.
/// Each step takes one version to the next, so a project several versions
/// old walks through all of them. Returns whether anything changed, in
/// which case the caller re-runs the analysis: a newer layout usually
/// comes with something newly derived.
///
/// Runs on the working copy only. The project file itself is rewritten in
/// the new layout by the next save, and is untouched until then.
pub fn migrate(conn: &Connection) -> Result<bool, CoreError> {
    let found: i32 = conn.pragma_query_value(None, "user_version", |row| row.get(0))?;
    if found >= SCHEMA_VERSION {
        return Ok(false);
    }
    if found < 2 {
        // Version 2: files can be renamed, greyed out and hidden; devices
        // can be marked; highlights; the network view became bubbles.
        conn.execute_batch(
            "ALTER TABLE sources ADD COLUMN name TEXT;
             ALTER TABLE sources ADD COLUMN display TEXT NOT NULL DEFAULT 'shown';
             ALTER TABLE host_addresses ADD COLUMN network TEXT;",
        )?;
        conn.execute_batch(TABLES)?;
        conn.execute_batch(
            "INSERT OR IGNORE INTO connection_sources (connection_id, source_id)
             SELECT DISTINCT connection_id, source_id FROM packets
             WHERE connection_id IS NOT NULL;
             -- Positions in the network view were places in rows of bands.
             DELETE FROM node_positions WHERE layout = 'network';",
        )?;
    }
    // Version 3 changed no table that holds what the user gave: it reads a
    // dual-stack device as one device and a link as one network, which the
    // analysis the caller runs next works out afresh. The tables it fills
    // are created with the rest.
    if found < 4 {
        // Version 4: scans keep what they found on a device (what scripts
        // printed about its ports, a vulnerability scan's findings), in
        // tables of their own that are created with the rest. A project
        // from before has none of it: its files said more than was kept.
        // So every source it has is marked as read by a build that kept
        // less (`reader` 0), and dropping one of its files again reads it
        // into the row it has, where a current file would be turned away
        // as already there. A source can go by a second run key.
        conn.execute_batch(
            "ALTER TABLE sources ADD COLUMN run_alias TEXT;
             ALTER TABLE sources ADD COLUMN reader INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok(true)
}

/// Where a session's working database goes: the system's temp folder, under
/// a name of its own.
fn working_path() -> PathBuf {
    std::env::temp_dir().join(format!("purdungeon-{}.db", uuid::Uuid::new_v4()))
}

/// Settings for the working database. It is a disposable copy: what lasts
/// is the project file, written whole by [`crate::project::save`]. So
/// durability does not matter here - but ROLLBACK must still work for
/// failed imports, which rules out `journal_mode=OFF`. MEMORY keeps the
/// journal in RAM.
fn configure(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch("PRAGMA journal_mode=MEMORY;")?;
    conn.execute_batch("PRAGMA synchronous=OFF;")?;
    conn.execute_batch("PRAGMA foreign_keys=OFF;")?;
    conn.execute_batch("PRAGMA cache_size=-64000;")?; // 64MB cache
    conn.execute_batch("PRAGMA temp_store=MEMORY;")?;
    conn.execute_batch("PRAGMA mmap_size=268435456;")?; // 256MB mmap
    Ok(())
}

/// A fresh, empty working database.
pub fn init_db() -> Result<(Connection, PathBuf), CoreError> {
    let db_path = working_path();
    let conn = Connection::open(&db_path)?;
    configure(&conn)?;
    conn.execute_batch(TABLES)?;
    conn.pragma_update(None, "application_id", APPLICATION_ID)?;
    conn.pragma_update(None, "user_version", SCHEMA_VERSION)?;
    Ok((conn, db_path))
}

/// A working database that starts as a copy of the project file at
/// `project`, brought up to the current layout. The project file itself is
/// never opened for writing. The flag says whether the copy was migrated.
pub fn open_copy(project: &std::path::Path) -> Result<(Connection, PathBuf, bool), CoreError> {
    let db_path = working_path();
    std::fs::copy(project, &db_path)?;
    let opened = (|| {
        make_writable(&db_path)?;
        let conn = Connection::open(&db_path)?;
        configure(&conn)?;
        let migrated = migrate(&conn)?;
        conn.execute_batch(TABLES)?;
        Ok((conn, migrated))
    })();
    match opened {
        Ok((conn, migrated)) => Ok((conn, db_path, migrated)),
        Err(e) => {
            cleanup_db(&db_path);
            Err(e)
        }
    }
}

/// A copy keeps its original's permissions, and a project opened from a
/// read-only share must still be workable: only saving back there fails.
fn make_writable(path: &std::path::Path) -> Result<(), CoreError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    {
        // On Windows this clears the read-only attribute and nothing else.
        let mut permissions = std::fs::metadata(path)?.permissions();
        #[allow(clippy::permissions_set_readonly_false)]
        permissions.set_readonly(false);
        std::fs::set_permissions(path, permissions)?;
    }
    Ok(())
}

pub fn cleanup_db(path: &std::path::Path) {
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_file(path.with_extension("db-wal"));
    let _ = std::fs::remove_file(path.with_extension("db-shm"));
}

pub fn clear_data(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "DELETE FROM packets;
         DELETE FROM connections;
         DELETE FROM hosts;
         DELETE FROM modbus_events;
         DELETE FROM findings;
         DELETE FROM evidence;
         DELETE FROM node_positions;
         DELETE FROM sources;
         DELETE FROM host_sources;
         DELETE FROM host_addresses;
         DELETE FROM services;
         DELETE FROM scan_scripts;
         DELETE FROM scan_plugins;
         DELETE FROM scan_findings;
         DELETE FROM route_hops;
         DELETE FROM questions;
         DELETE FROM decisions;
         DELETE FROM host_gateways;
         DELETE FROM host_vias;
         DELETE FROM network_links;
         DELETE FROM source_addresses;
         DELETE FROM connection_sources;
         DELETE FROM host_marks;
         DELETE FROM highlights;
         DELETE FROM highlight_hosts;
         DELETE FROM highlight_links;
         DELETE FROM bubble_positions;",
    )?;
    Ok(())
}

pub fn drop_packet_indexes(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "DROP INDEX IF EXISTS idx_packets_timestamp;
         DROP INDEX IF EXISTS idx_packets_connection;
         DROP INDEX IF EXISTS idx_modbus_connection;
         DROP INDEX IF EXISTS idx_modbus_src_host;
         DROP INDEX IF EXISTS idx_modbus_dst_host;
         DROP INDEX IF EXISTS idx_connections_hosts;
         DROP INDEX IF EXISTS idx_connections_dst_host;",
    )?;
    Ok(())
}

pub fn create_packet_indexes(conn: &Connection) -> Result<(), CoreError> {
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_packets_timestamp ON packets(timestamp);
         CREATE INDEX IF NOT EXISTS idx_packets_connection ON packets(connection_id);
         CREATE INDEX IF NOT EXISTS idx_modbus_connection ON modbus_events(connection_id);
         CREATE INDEX IF NOT EXISTS idx_modbus_src_host ON modbus_events(src_host_id);
         CREATE INDEX IF NOT EXISTS idx_modbus_dst_host ON modbus_events(dst_host_id);
         CREATE INDEX IF NOT EXISTS idx_connections_hosts ON connections(src_host_id, dst_host_id);
         CREATE INDEX IF NOT EXISTS idx_connections_dst_host ON connections(dst_host_id);",
    )?;
    Ok(())
}
