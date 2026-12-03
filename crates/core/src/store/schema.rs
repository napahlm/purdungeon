use std::path::PathBuf;

use rusqlite::Connection;

use crate::CoreError;

pub fn init_db() -> Result<(Connection, PathBuf), CoreError> {
    let db_path = std::env::temp_dir().join(format!("purdungeon-{}.db", uuid::Uuid::new_v4()));
    let conn = Connection::open(&db_path)?;

    // The database is a disposable per-session temp file, so durability
    // doesn't matter - but ROLLBACK must still work for failed imports, which
    // rules out journal_mode=OFF. MEMORY keeps the journal in RAM.
    conn.execute_batch("PRAGMA journal_mode=MEMORY;")?;
    conn.execute_batch("PRAGMA synchronous=OFF;")?;
    conn.execute_batch("PRAGMA foreign_keys=OFF;")?;
    conn.execute_batch("PRAGMA cache_size=-64000;")?; // 64MB cache
    conn.execute_batch("PRAGMA temp_store=MEMORY;")?;
    conn.execute_batch("PRAGMA mmap_size=268435456;")?; // 256MB mmap

    conn.execute_batch(
        "CREATE TABLE IF NOT EXISTS hosts (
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
            length INTEGER NOT NULL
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
            is_write INTEGER NOT NULL DEFAULT 0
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
            path TEXT,
            args TEXT,
            -- Identifies one run of a tool across its output files, so the
            -- three files of `nmap -oA` count once
            run_key TEXT,
            started REAL,
            finished REAL,
            -- Where the file says it was taken from, and the device that is
            -- (inferred from the file, or picked by the user)
            vantage_address TEXT,
            vantage_host_id INTEGER,
            devices INTEGER NOT NULL DEFAULT 0,
            services INTEGER NOT NULL DEFAULT 0
        );

        -- Which source saw which device, and when. A device no capture or
        -- live run has sighted is known from scans alone.
        CREATE TABLE IF NOT EXISTS host_sources (
            host_id INTEGER NOT NULL,
            source_id INTEGER NOT NULL,
            first_seen REAL NOT NULL,
            last_seen REAL NOT NULL,
            PRIMARY KEY (host_id, source_id)
        ) WITHOUT ROWID;

        -- Further addresses of a device beyond `hosts.ip_address`: the same
        -- interface seen at another address by a source that names its MAC.
        CREATE TABLE IF NOT EXISTS host_addresses (
            address TEXT PRIMARY KEY,
            host_id INTEGER NOT NULL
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

        CREATE TABLE IF NOT EXISTS node_positions (
            host_id INTEGER PRIMARY KEY REFERENCES hosts(id),
            x REAL NOT NULL,
            y REAL NOT NULL
        );",
    )?;

    Ok((conn, db_path))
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
         DELETE FROM route_hops;
         DELETE FROM questions;
         DELETE FROM decisions;",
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
