//! Nessus's CSV export: one row per finding, the same findings a `.nessus`
//! report holds as `<ReportItem>` elements, without the host properties.
//!
//! The header names the columns, and whoever exported the scan chose which
//! to include and in what order. Left as Nessus offers them, the header is
//! this, on one line:
//!
//! ```text
//! Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,
//! Synopsis,Description,Solution,See Also,Plugin Output
//! ```
//!
//! Fields are quoted and `Plugin Output` runs over several lines. Columns
//! are found by name, whatever their case and order; `Plugin ID`, `Host`
//! and `Port` make the file a Nessus export, and every other column is read
//! when it is there.
//!
//! As with the report, two things are read. A row is the device it is about
//! and the open port the plugin found something on, and the output of the
//! few plugins that describe the device or the scan is read by the report
//! reader's [`nessus::apply_plugin`]. And a row is a finding: its plugin's
//! name, risk, scores, CVE and texts, and what the plugin printed for that
//! host, handed to a [`FindingSink`] as the report reader hands its own. A
//! plugin with several CVEs is written as one row per CVE, the same in
//! everything else; those rows are one finding with all of them.
//!
//! The export carries no times, so devices are left without a `seen` (the
//! caller stamps the file's time) and the run without a key of its own. The
//! scan's name, its start and the scanner's address come from plugin 19506,
//! when the export includes its row; with them the export is recognised as
//! the same scan as its `.nessus` report.

use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};

use csv::{ReaderBuilder, StringRecord};

use super::findings::{severity, Finding, FindingSink, Plugin};
use super::model::{clip, Claim, Device, Service, Survey, Transport, TEXT_CAP};
use super::nessus::{self, Target};
use super::Format;
use crate::ingest::evidence::kind;
use crate::CoreError;

/// Where the columns that are read sit in a row.
struct Columns {
    plugin_id: usize,
    host: usize,
    port: usize,
    protocol: Option<usize>,
    output: Option<usize>,
    name: Option<usize>,
    risk: Option<usize>,
    cve: Option<usize>,
    bid: Option<usize>,
    xref: Option<usize>,
    cvss2: Option<usize>,
    cvss2_temporal: Option<usize>,
    cvss3: Option<usize>,
    cvss3_temporal: Option<usize>,
    vpr: Option<usize>,
    synopsis: Option<usize>,
    description: Option<usize>,
    solution: Option<usize>,
    see_also: Option<usize>,
    published: Option<usize>,
    modified: Option<usize>,
    /// Exploit frameworks, each a column of `true` or `false`.
    frameworks: Vec<(&'static str, usize)>,
}

impl Columns {
    /// `None` unless the header has the three columns every row is read by.
    fn locate(header: &StringRecord) -> Option<Self> {
        let find = |name: &str| {
            header.iter().position(|column| {
                // A byte-order mark the decoder did not strip clings to the
                // first column's name.
                let column = column.trim().trim_start_matches('\u{feff}');
                column.eq_ignore_ascii_case(name)
            })
        };
        let frameworks = [
            ("Metasploit", "Metasploit"),
            ("Core Impact", "Core Impact"),
            ("CANVAS", "CANVAS"),
        ]
        .into_iter()
        .filter_map(|(column, name)| Some((name, find(column)?)))
        .collect();
        Some(Self {
            plugin_id: find("Plugin ID")?,
            host: find("Host")?,
            port: find("Port")?,
            protocol: find("Protocol"),
            output: find("Plugin Output"),
            name: find("Name"),
            risk: find("Risk"),
            cve: find("CVE"),
            bid: find("BID"),
            xref: find("XREF"),
            // Older exports call the version 2 score just `CVSS`.
            cvss2: find("CVSS v2.0 Base Score").or_else(|| find("CVSS")),
            cvss2_temporal: find("CVSS v2.0 Temporal Score"),
            cvss3: find("CVSS v3.0 Base Score"),
            cvss3_temporal: find("CVSS v3.0 Temporal Score"),
            vpr: find("VPR Score"),
            synopsis: find("Synopsis"),
            description: find("Description"),
            solution: find("Solution"),
            see_also: find("See Also"),
            published: find("Plugin Publication Date"),
            modified: find("Plugin Modification Date"),
            frameworks,
        })
    }
}

/// Whether `text`, the start of a file, is a Nessus CSV export: its first
/// line is a header with `Plugin ID`, `Host` and `Port` columns. Only that
/// line is read, so it does not matter where the text was cut off.
pub fn looks_like(text: &str) -> bool {
    let Some(first) = text.lines().next() else {
        return false;
    };
    let mut reader = ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(first.as_bytes());
    let mut header = StringRecord::new();
    matches!(reader.read_record(&mut header), Ok(true)) && Columns::locate(&header).is_some()
}

/// The two numbers every finding has: its plugin id and its port (0 when it
/// is about the host as a whole). `None` for a row that is not a finding:
/// checking both keeps the debris of a row broken by bad quoting from
/// becoming a device.
fn numbers(columns: &Columns, record: &StringRecord) -> Option<(u32, u16)> {
    let field = |column: usize| record.get(column).map_or("", str::trim);
    Some((
        field(columns.plugin_id).parse().ok()?,
        field(columns.port).parse().ok()?,
    ))
}

/// A cell that says something: not empty, and not the `n/a` Nessus writes
/// where a plugin has nothing to say.
fn cell(record: &StringRecord, column: Option<usize>) -> Option<String> {
    let text = record.get(column?)?.trim();
    (!text.is_empty() && !text.eq_ignore_ascii_case("n/a"))
        .then(|| clip(text, TEXT_CAP).to_string())
}

/// The entries of a cell that lists several, a line or a comma apart.
fn listed(record: &StringRecord, column: Option<usize>) -> impl Iterator<Item = &str> {
    column
        .and_then(|column| record.get(column))
        .unwrap_or_default()
        .split(['\n', ','])
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
}

/// What a row says of its plugin that is the same on every row for that
/// plugin. Its CVEs and other references are not: the export writes a row
/// per CVE, and they are gathered across rows (see [`Plugins`]).
fn row_plugin(columns: &Columns, record: &StringRecord, plugin_id: u32) -> Plugin {
    let risk = cell(record, columns.risk);
    let frameworks = columns
        .frameworks
        .iter()
        .filter(|(_, column)| {
            record
                .get(*column)
                .is_some_and(|value| value.trim().eq_ignore_ascii_case("true"))
        })
        .map(|(name, _)| (*name).to_string())
        .collect();
    Plugin {
        plugin_id,
        name: cell(record, columns.name).unwrap_or_else(|| format!("Plugin {plugin_id}")),
        risk_factor: risk,
        synopsis: cell(record, columns.synopsis),
        description: cell(record, columns.description),
        solution: cell(record, columns.solution),
        see_also: listed(record, columns.see_also)
            .map(str::to_string)
            .collect(),
        cvss_base_score: cell(record, columns.cvss2),
        cvss_temporal_score: cell(record, columns.cvss2_temporal),
        cvss3_base_score: cell(record, columns.cvss3),
        cvss3_temporal_score: cell(record, columns.cvss3_temporal),
        vpr_score: cell(record, columns.vpr),
        exploit_frameworks: frameworks,
        plugin_publication_date: cell(record, columns.published),
        plugin_modification_date: cell(record, columns.modified),
        ..Plugin::default()
    }
}

/// The plugins of an export, each once, with the references its rows list
/// between them.
#[derive(Default)]
struct Plugins {
    list: Vec<Plugin>,
    /// Plugin id and a hash of what [`row_plugin`] reads, to the plugin's
    /// place in `list`.
    known: HashMap<(u32, u64), usize>,
}

impl Plugins {
    fn key(plugin: &Plugin) -> (u32, u64) {
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        plugin.hash(&mut hasher);
        (plugin.plugin_id, hasher.finish())
    }

    /// Note a row: its plugin if it is new, and the references it adds.
    fn note(&mut self, columns: &Columns, record: &StringRecord, plugin_id: u32) {
        let plugin = row_plugin(columns, record, plugin_id);
        let key = Self::key(&plugin);
        let at = *self.known.entry(key).or_insert_with(|| {
            self.list.push(plugin);
            self.list.len() - 1
        });
        let plugin = &mut self.list[at];
        for (list, column) in [
            (&mut plugin.cves, columns.cve),
            (&mut plugin.bids, columns.bid),
            (&mut plugin.xrefs, columns.xref),
        ] {
            for entry in listed(record, column) {
                if !list.iter().any(|known| known == entry) {
                    list.push(entry.to_string());
                }
            }
        }
    }

    /// The number the plugin of a row was handed to the sink under.
    fn number(&self, columns: &Columns, record: &StringRecord, plugin_id: u32) -> Option<usize> {
        let key = Self::key(&row_plugin(columns, record, plugin_id));
        self.known.get(&key).copied()
    }
}

/// What a distinct `Host` value stands for.
#[derive(Clone, Copy)]
enum Slot {
    /// The device at this index of the survey.
    Device(usize),
    /// The scanner's own loopback: its rows describe nothing on the network.
    Local,
}

/// The slot for a `Host` value met for the first time, or `None` when it is
/// neither an address nor a name. A name is all that is known of a host the
/// scanner resolved itself: the export has no column for the address.
fn admit(survey: &mut Survey, host: &str) -> Option<Slot> {
    let device = match nessus::target(host) {
        Target::Address(address) => Device::at(address),
        Target::Name(name) => {
            let mut device = Device::default();
            device.claim(Claim::new(
                kind::HOSTNAME,
                name,
                nessus::TARGET_NAME_CONFIDENCE,
            ));
            device
        }
        Target::Local => {
            survey.skipped.empty += 1;
            return Some(Slot::Local);
        }
        Target::Unreadable => return None,
    };
    survey.devices.push(device);
    Some(Slot::Device(survey.devices.len() - 1))
}

/// What the second pass keeps while it goes through the rows.
struct Rows<'a> {
    columns: &'a Columns,
    plugins: &'a Plugins,
    hosts: HashMap<String, Slot>,
    /// The findings handed on so far: device, plugin, port and protocol.
    /// The rows a plugin gets for its further CVEs are the same finding.
    found: HashSet<(usize, usize, u16, String)>,
}

impl Rows<'_> {
    /// Read one finding. `Ok(false)` for a row that cannot be one: every
    /// finding has a numeric plugin id and port and a host.
    fn read(
        &mut self,
        survey: &mut Survey,
        record: &StringRecord,
        sink: &mut dyn FindingSink,
    ) -> Result<bool, CoreError> {
        let columns = self.columns;
        let field = |column: usize| record.get(column).map_or("", str::trim);
        let Some((plugin_id, port)) = numbers(columns, record) else {
            return Ok(false);
        };
        let host = field(columns.host);
        let slot = if let Some(slot) = self.hosts.get(host) {
            *slot
        } else {
            let Some(slot) = admit(survey, host) else {
                return Ok(false);
            };
            self.hosts.insert(host.to_string(), slot);
            slot
        };
        let Slot::Device(index) = slot else {
            return Ok(true);
        };
        let device = &mut survey.devices[index];
        // A plugin that reports on a port found it open, whatever it went
        // on to say about it. `icmp` rows and port 0 are about the host as
        // a whole.
        let protocol = columns
            .protocol
            .map(|column| field(column).to_ascii_lowercase())
            .filter(|protocol| !protocol.is_empty());
        let transport = protocol.as_deref().and_then(Transport::parse);
        if let (Some(transport), true) = (transport, port != 0) {
            device.add_service(Service::open(port, transport));
        }
        let output = columns.output.and_then(|column| record.get(column));
        if let Some(output) = output {
            nessus::apply_plugin(device, &mut survey.run, plugin_id, port, transport, output);
        }
        let Some(plugin) = self.plugins.number(columns, record, plugin_id) else {
            return Ok(true);
        };
        let key = (index, plugin, port, protocol.clone().unwrap_or_default());
        if !self.found.insert(key) {
            return Ok(true);
        }
        let (output, output_bytes) =
            output.map_or((None, 0), |text| nessus::printed(text, text.len()));
        let risk = columns.risk.map(field).and_then(severity::from_risk);
        sink.finding(
            index,
            &Finding {
                plugin,
                port,
                protocol,
                severity: risk.unwrap_or(severity::INFO),
                output,
                output_bytes,
                ..Finding::default()
            },
        )?;
        Ok(true)
    }
}

/// A reader over the rows of an export, its header already taken.
fn rows(text: &str) -> Result<(csv::Reader<&[u8]>, Columns), CoreError> {
    let mut reader = ReaderBuilder::new()
        .flexible(true)
        .from_reader(text.as_bytes());
    let columns = reader
        .headers()
        .ok()
        .and_then(Columns::locate)
        .ok_or_else(|| {
            CoreError::Parse(
                "not readable as a Nessus CSV export: no Plugin ID, Host and Port columns".into(),
            )
        })?;
    Ok((reader, columns))
}

/// Read a Nessus CSV export: one device per distinct `Host` value in the
/// survey, and every finding to `sink`.
///
/// The rows are gone through twice. A plugin's CVEs are spread over rows
/// that may be anywhere in the file, and a plugin has to be whole before
/// the first finding that names it is handed on; so the first pass gathers
/// the plugins, and the second reads the devices and the findings.
pub fn read(text: &str, sink: &mut dyn FindingSink) -> Result<Survey, CoreError> {
    let text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
    let (mut reader, columns) = rows(text)?;
    let mut plugins = Plugins::default();
    for record in reader.records().flatten() {
        if let Some((plugin_id, _)) = numbers(&columns, &record) {
            plugins.note(&columns, &record, plugin_id);
        }
    }
    for plugin in &plugins.list {
        sink.plugin(plugin)?;
    }

    let (mut reader, columns) = rows(text)?;
    let mut survey = Survey::new(Format::NessusCsv);
    if columns.protocol.is_none() {
        survey.notes.push(
            "This export has no Protocol column, so its open ports cannot be told apart as TCP \
             or UDP and are left out."
                .to_string(),
        );
    }
    if columns.output.is_none() {
        survey.notes.push(
            "This export has no Plugin Output column, so what the scan learned about each \
             device (names, operating system, MAC addresses) is left out."
                .to_string(),
        );
    }
    let mut state = Rows {
        columns: &columns,
        plugins: &plugins,
        hosts: HashMap::new(),
        found: HashSet::new(),
    };
    for record in reader.records() {
        let read = match record {
            Ok(record) => state.read(&mut survey, &record, sink)?,
            Err(_) => false,
        };
        if !read {
            survey.skipped.unreadable += 1;
        }
    }
    // A finding's record is its device: the export has one row per finding
    // and a host's rows are wherever its plugins put them.
    survey.records = (0..survey.devices.len()).map(Some).collect();
    survey.run.alias = nessus::alias(&survey.run);
    nessus::mark_vantage(&mut survey);
    Ok(survey)
}
#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::formats::findings::NoFindings;
    use crate::formats::model::LOOKUP_CONFIDENCE;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Read for the devices alone.
    fn read_plain(text: &str) -> Result<Survey, CoreError> {
        read(text, &mut NoFindings)
    }

    /// The values claimed for one kind, in the order they were read.
    fn claimed<'a>(device: &'a Device, what: &str) -> Vec<&'a str> {
        device
            .claims
            .iter()
            .filter(|c| c.kind == what)
            .map(|c| c.value.as_str())
            .collect()
    }

    const HEADER: &str = "Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,\
        Synopsis,Description,Solution,See Also,Plugin Output";

    /// An export with every field quoted, as Nessus writes it, and plugin
    /// outputs that run over several lines, one of them with quotes inside.
    const EXPORT: &str = r#"Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output
"11219","","","None","192.168.10.1","tcp","102","Nessus SYN scanner","It is possible to determine which TCP ports are open.","This plugin is a SYN port scanner.","Protect your target with an IP filter.","","Port 102/tcp was found to be open"
"99001","CVE-0000-0001","7.5","High","192.168.10.1","tcp","80","Example httpd Default Credentials","The web server accepts a default password.","Anyone can log in.
sysName : not-this-device","Change it.","","
sysName : not-this-device
Remote operating system : Not This System
"
"10107","","","None","192.168.10.1","tcp","80","HTTP Server Type and Version","A web server is running on the remote host.","This plugin attempts to determine the type and the version of the remote web server.","n/a","","The remote web server type is :

ExampleHTTPd/1.2"
"10800","","","None","192.168.10.1","udp","161","SNMP Query System Information Disclosure","The System Information of the remote host can be obtained via SNMP.","It is possible to obtain the system information.","Disable the SNMP service if you do not use it.","","System information :
 sysDescr     : Example Controls, ""PLC-300"", FW V3.2
 sysObjectID  : 1.3.6.1.4.1.99999.1.2
 sysContact   : ops@plant.example
 sysName      : plc-line1
 sysLocation  : Hall 3, north
"
"19506","","","None","192.168.10.1","tcp","0","Nessus Scan Information","This plugin displays information about the Nessus scan.","This plugin displays, for each tested host, information about the scan itself.","n/a","","Information about this scan :

Nessus version : 10.6.1
Scan name : Plant floor
Scanner IP : 192.168.10.200
Scan Start Date : 2026/11/2 10:00 CET
"
"35716","","","None","192.168.10.1","tcp","0","Ethernet Card Manufacturer Detection","The manufacturer can be identified from the Ethernet OUI.","Each ethernet MAC address starts with a 24-bit Organizationally Unique Identifier.","n/a","","
The following card manufacturers were identified :

00:1B:1B:44:55:66 : Siemens AG
"
"11936","","","None","192.168.10.1","tcp","0","OS Identification","It is possible to guess the remote operating system.","Using a combination of remote probes.","n/a","","
Remote operating system : Siemens SIMATIC S7-300
Confidence level : 70
Method : SNMP
"
"10114","","","None","192.168.10.1","icmp","0","ICMP Timestamp Request Remote Date Disclosure","It is possible to determine the exact time set on the remote host.","The remote host answers to an ICMP timestamp request.","Filter out the ICMP timestamp requests.","","The difference between the local and remote clocks is 1 second."
"10150","","","None","eng-ws01.plant.example","udp","137","Windows NetBIOS / SMB Remote Host Information Disclosure","It was possible to obtain the network name of the remote host.","The remote host is listening on UDP port 137.","n/a","","The following 2 NetBIOS names have been gathered :

 ENG-WS01         = Computer name
 PLANT            = Workgroup / Domain name

The remote host has the following MAC address on its adapter :

   00:0c:29:aa:bb:cc
"
"10287","","","None","eng-ws01.plant.example","udp","0","Traceroute Information","It was possible to obtain traceroute information.","Makes a traceroute to the remote host.","n/a","","For your information, here is the traceroute from 192.168.10.200 to 192.168.10.20 :
192.168.10.200
192.168.10.254
?
192.168.10.20

Hop Count: 3
"
"99002","","5.0","Medium","192.168.10.200","tcp","8834","Example Certificate Cannot Be Trusted","The certificate for this service cannot be trusted.","The certificate is self-signed.","Buy one.","",""
"#;

    #[test]
    fn recognised_by_its_header() {
        assert!(looks_like(HEADER));
        assert!(looks_like(EXPORT));
        // Cut in the middle of a quoted field, as the first 64 KiB may be.
        assert!(looks_like(&EXPORT[..EXPORT.find("Anyone can").unwrap()]));
        assert!(looks_like(
            "\"Host\",\"Port\",\"Protocol\",\"plugin id\"\r\n"
        ));
        // An inventory may well have Host and Port columns.
        assert!(!looks_like("Host,Port,MAC,Vendor\n192.168.10.1,502,,\n"));
        assert!(!looks_like("Plugin ID;Host;Port\n"));
        assert!(!looks_like(""));
    }

    #[test]
    fn reads_devices_ports_and_quoted_multi_line_output() {
        let survey = read_plain(EXPORT).unwrap();
        assert_eq!(survey.format, Format::NessusCsv);
        assert_eq!(survey.devices.len(), 3);
        assert_eq!(survey.skipped.total(), 0);
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);

        let plc = &survey.devices[0];
        assert_eq!(plc.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(plc.seen, None);
        let ports: Vec<(u16, &str, Option<&str>)> = plc
            .services
            .iter()
            .map(|s| (s.port, s.transport.name(), s.product.as_deref()))
            .collect();
        assert_eq!(
            ports,
            vec![
                (102, "tcp", None),
                (80, "tcp", Some("ExampleHTTPd/1.2")),
                (161, "udp", None),
            ]
        );
        // The export has no service names to go with the ports.
        assert!(plc
            .services
            .iter()
            .all(|s| s.name.is_none() && (s.confidence - LOOKUP_CONFIDENCE).abs() < 1e-9));
        assert_eq!(
            claimed(plc, kind::DESCRIPTION),
            vec!["Example Controls, \"PLC-300\", FW V3.2"]
        );
        assert_eq!(claimed(plc, kind::HOSTNAME), vec!["plc-line1"]);
        assert_eq!(claimed(plc, kind::LOCATION), vec!["Hall 3, north"]);
        assert_eq!(claimed(plc, kind::VENDOR), vec!["Siemens AG"]);
        assert_eq!(claimed(plc, kind::OS), vec!["Siemens SIMATIC S7-300"]);
        assert_eq!(plc.macs, vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]);
        assert!(plc
            .claims
            .iter()
            .all(|c| c.via.as_deref().is_some_and(|via| via != "99001")));
    }

    #[test]
    fn a_host_given_by_name_has_no_address() {
        let survey = read_plain(EXPORT).unwrap();
        let workstation = &survey.devices[1];
        assert_eq!(workstation.addresses, Vec::<IpAddr>::new());
        assert_eq!(
            claimed(workstation, kind::HOSTNAME),
            vec!["eng-ws01.plant.example", "ENG-WS01"]
        );
        assert_eq!(claimed(workstation, kind::DOMAIN), vec!["PLANT"]);
        assert_eq!(workstation.macs, vec![[0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xcc]]);
        let ports: Vec<(u16, &str)> = workstation
            .services
            .iter()
            .map(|s| (s.port, s.transport.name()))
            .collect();
        assert_eq!(ports, vec![(137, "udp")]);
        let hops: Vec<(u8, IpAddr)> = workstation
            .route
            .iter()
            .map(|h| (h.ttl, h.address.unwrap()))
            .collect();
        assert_eq!(
            hops,
            vec![(1, ip("192.168.10.254")), (3, ip("192.168.10.20"))]
        );
    }

    #[test]
    fn the_run_has_a_vantage_and_no_key() {
        let survey = read_plain(EXPORT).unwrap();
        let run = &survey.run;
        assert_eq!(run.tool_version.as_deref(), Some("10.6.1"));
        assert_eq!(run.name.as_deref(), Some("Plant floor"));
        assert_eq!(run.vantage, vec![ip("192.168.10.200")]);
        assert_eq!(
            (run.key.as_deref(), run.started, run.finished),
            (None, None, None)
        );
        // The scanner was among its own targets.
        let scanner = &survey.devices[2];
        assert!(scanner.is_vantage);
        assert_eq!(scanner.services.len(), 1);
        assert!(scanner.claims.is_empty(), "{:?}", scanner.claims);
        assert!(!survey.devices[0].is_vantage);
    }

    #[test]
    fn columns_are_found_by_name_in_any_order() {
        let reordered = "\u{feff}host,PORT,protocol,plugin output,Risk,plugin id\r\n\
            192.168.10.1,502,tcp,Port 502/tcp was found to be open,None,11219\r\n\
            192.168.10.1,0,tcp,\"Remote device type : embedded\n\
            Confidence level : 70\",None,54615\r\n\
            192.168.10.2,44818,TCP,,None,11219\r\n\
            192.168.10.2,2222,udp,,Critical,99003\r\n";
        let survey = read_plain(reordered).unwrap();
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(survey.devices[0].services.len(), 1);
        assert_eq!(survey.devices[0].services[0].port, 502);
        assert_eq!(
            claimed(&survey.devices[0], kind::DEVICE_TYPE),
            vec!["embedded"]
        );
        let ports: Vec<(u16, &str)> = survey.devices[1]
            .services
            .iter()
            .map(|s| (s.port, s.transport.name()))
            .collect();
        assert_eq!(ports, vec![(44818, "tcp"), (2222, "udp")]);
    }

    #[test]
    fn rows_that_cannot_be_read_are_counted() {
        let text = format!(
            "\n\n{HEADER}\n\
             11219,,,None,192.168.10.1,tcp,102,Nessus SYN scanner,,,,,Port 102/tcp is open\n\
             debris of a broken row\n\
             11219,,,None,,tcp,102,Nessus SYN scanner,,,,,\n\
             11219,,,None,not a host,tcp,102,Nessus SYN scanner,,,,,\n\
             11219,,,None,192.168.10.1,tcp,many,Nessus SYN scanner,,,,,\n\
             eleven,,,None,192.168.10.1,tcp,502,Nessus SYN scanner,,,,,\n\
             11219,,,None,127.0.0.1,tcp,8834,Nessus SYN scanner,,,,,\n\
             11219,,,None,127.0.0.1,tcp,22,Nessus SYN scanner,,,,,\n\
             11219,,,None,192.168.10.1,tcp,502\n"
        );
        let survey = read_plain(&text).unwrap();
        assert_eq!(survey.devices.len(), 1);
        let ports: Vec<u16> = survey.devices[0].services.iter().map(|s| s.port).collect();
        assert_eq!(ports, vec![102, 502]);
        assert_eq!(survey.skipped.unreadable, 5);
        // The scanner's own loopback, once for both of its rows.
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn missing_columns_are_said() {
        let survey = read_plain("Plugin ID,Host,Port\n11219,192.168.10.1,102\n").unwrap();
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.devices[0].services, Vec::<Service>::new());
        assert_eq!(survey.notes.len(), 2, "{:?}", survey.notes);
        assert!(survey.notes[0].contains("Protocol"));
        assert!(survey.notes[1].contains("Plugin Output"));
        let error = read_plain("Host,Port,MAC\n192.168.10.1,502,\n").unwrap_err();
        assert!(matches!(error, CoreError::Parse(_)), "{error}");
    }
}

/// What an export says its scan found: every row as a finding.
#[cfg(test)]
mod finding_tests {
    use super::*;
    use crate::formats::findings::Collected;

    fn read_findings(text: &str) -> (Survey, Collected) {
        let mut found = Collected::default();
        let survey = read(text, &mut found).unwrap();
        (survey, found)
    }

    fn strings(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| (*s).to_string()).collect()
    }

    /// Two hosts with the same weakness, which has two CVEs and so two rows
    /// per host, the rows of the two hosts interleaved as an export sorted
    /// by plugin has them.
    const EXPORT: &str = r#"Plugin ID,CVE,CVSS v2.0 Base Score,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,See Also,Plugin Output
"990001","CVE-2000-10001","10.0","Critical","192.168.10.1","tcp","102","Example Controller Firmware RCE","The controller can be taken over.","The firmware is earlier than 4.5.
It mishandles requests.","Update the firmware.","https://advisories.example/EX-1
https://vendor.example/ssa-1","
  Installed version : 4.2.3
"
"990001","CVE-2000-10001","10.0","Critical","192.168.10.2","tcp","102","Example Controller Firmware RCE","The controller can be taken over.","The firmware is earlier than 4.5.
It mishandles requests.","Update the firmware.","https://advisories.example/EX-1
https://vendor.example/ssa-1","
  Installed version : 4.4.0
"
"990001","CVE-2000-10002","10.0","Critical","192.168.10.1","tcp","102","Example Controller Firmware RCE","The controller can be taken over.","The firmware is earlier than 4.5.
It mishandles requests.","Update the firmware.","https://advisories.example/EX-1
https://vendor.example/ssa-1","
  Installed version : 4.2.3
"
"990001","CVE-2000-10002","10.0","Critical","192.168.10.2","tcp","102","Example Controller Firmware RCE","The controller can be taken over.","The firmware is earlier than 4.5.
It mishandles requests.","Update the firmware.","https://advisories.example/EX-1
https://vendor.example/ssa-1","
  Installed version : 4.4.0
"
"11219","","","None","192.168.10.1","tcp","102","Nessus SYN scanner","Ports can be found open.","This plugin is a port scanner.","n/a","","Port 102/tcp was found to be open"
"10114","","","Low","192.168.10.2","icmp","0","ICMP Timestamp Request","The clock can be read.","The host answers a timestamp request.","Filter them.","",""
"#;

    #[test]
    fn rows_are_findings_and_a_plugins_cves_are_gathered_across_its_rows() {
        let (survey, found) = read_findings(EXPORT);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.records, [Some(0), Some(1)]);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(
            found.plugins,
            [
                Plugin {
                    plugin_id: 990_001,
                    name: "Example Controller Firmware RCE".into(),
                    risk_factor: Some("Critical".into()),
                    synopsis: Some("The controller can be taken over.".into()),
                    description: Some(
                        "The firmware is earlier than 4.5.\nIt mishandles requests.".into()
                    ),
                    solution: Some("Update the firmware.".into()),
                    see_also: strings(&[
                        "https://advisories.example/EX-1",
                        "https://vendor.example/ssa-1",
                    ]),
                    // One row each, in whichever host's rows they were met.
                    cves: strings(&["CVE-2000-10001", "CVE-2000-10002"]),
                    cvss_base_score: Some("10.0".into()),
                    ..Plugin::default()
                },
                Plugin {
                    plugin_id: 11_219,
                    name: "Nessus SYN scanner".into(),
                    risk_factor: Some("None".into()),
                    synopsis: Some("Ports can be found open.".into()),
                    description: Some("This plugin is a port scanner.".into()),
                    ..Plugin::default()
                },
                Plugin {
                    plugin_id: 10_114,
                    name: "ICMP Timestamp Request".into(),
                    risk_factor: Some("Low".into()),
                    synopsis: Some("The clock can be read.".into()),
                    description: Some("The host answers a timestamp request.".into()),
                    solution: Some("Filter them.".into()),
                    ..Plugin::default()
                },
            ]
        );
        // Four rows of the weakness are two findings, one per host, each
        // with what the plugin printed there.
        let fired: Vec<(usize, usize, u16, u8, Option<&str>)> = found
            .findings
            .iter()
            .map(|(record, finding)| {
                (
                    *record,
                    finding.plugin,
                    finding.port,
                    finding.severity,
                    finding.output.as_deref(),
                )
            })
            .collect();
        assert_eq!(
            fired,
            [
                (0, 0, 102, 4, Some("  Installed version : 4.2.3")),
                (1, 0, 102, 4, Some("  Installed version : 4.4.0")),
                (0, 1, 102, 0, Some("Port 102/tcp was found to be open")),
                (1, 2, 0, 1, None),
            ]
        );
        assert_eq!(found.findings[3].1.protocol.as_deref(), Some("icmp"));
        // The devices are what they were before findings were read.
        let ports = |device: &Device| -> Vec<u16> {
            device.services.iter().map(|service| service.port).collect()
        };
        assert_eq!(ports(&survey.devices[0]), [102]);
        assert_eq!(ports(&survey.devices[1]), [102]);
    }

    #[test]
    fn the_columns_an_export_may_have_are_read_by_name() {
        let wide = "plugin id,cvss,CVSS v3.0 Base Score,CVSS v3.0 Temporal Score,VPR Score,risk,host,port,protocol,name,BID,XREF,Metasploit,Core Impact,CANVAS,Plugin Publication Date,Plugin Modification Date\n\
            990011,9.3,8.1,7.4,9.6,High,192.168.10.50,445,TCP,Example SMB RCE,\"100001\n100002\",\"MSFT:MS00-000,CWE:119\",true,false,TRUE,2017/03/20,2026/02/02\n\
            990012,,,,,weird,192.168.10.50,3389,tcp,,,,,,,,\n";
        let (_, found) = read_findings(wide);
        assert_eq!(
            found.plugins,
            [
                Plugin {
                    plugin_id: 990_011,
                    name: "Example SMB RCE".into(),
                    risk_factor: Some("High".into()),
                    bids: strings(&["100001", "100002"]),
                    xrefs: strings(&["MSFT:MS00-000", "CWE:119"]),
                    cvss3_base_score: Some("8.1".into()),
                    cvss3_temporal_score: Some("7.4".into()),
                    cvss_base_score: Some("9.3".into()),
                    vpr_score: Some("9.6".into()),
                    exploit_frameworks: strings(&["Metasploit", "CANVAS"]),
                    plugin_publication_date: Some("2017/03/20".into()),
                    plugin_modification_date: Some("2026/02/02".into()),
                    ..Plugin::default()
                },
                // A row with nothing but its numbers is still a finding; a
                // risk that is no risk rates it informational.
                Plugin {
                    plugin_id: 990_012,
                    name: "Plugin 990012".into(),
                    risk_factor: Some("weird".into()),
                    ..Plugin::default()
                },
            ]
        );
        assert!(found.plugins[0].exploitable());
        assert_eq!(found.plugins[0].cvss(), Some(8.1));
        let severities: Vec<(u8, Option<&str>)> = found
            .findings
            .iter()
            .map(|(_, finding)| (finding.severity, finding.protocol.as_deref()))
            .collect();
        assert_eq!(severities, [(3, Some("tcp")), (0, Some("tcp"))]);
    }

    #[test]
    fn an_export_is_matched_to_its_report_by_what_the_scan_printed_of_itself() {
        let info = |host: &str, start: &str| {
            format!(
                "19506,,,None,{host},tcp,0,Nessus Scan Information,,,,,\"Information about \
                 this scan :\n\nScan name : Plant floor\nScanner IP : 192.168.10.200\n\
                 Scan Start Date : {start}\n\"\n"
            )
        };
        let export = format!(
            "Plugin ID,CVE,CVSS,Risk,Host,Protocol,Port,Name,Synopsis,Description,Solution,\
             See Also,Plugin Output\n{}{}",
            info("192.168.10.1", "2026/11/2 10:05 CET"),
            info("192.168.10.2", "2026/11/2 10:00 CET"),
        );
        let (survey, _) = read_findings(&export);
        // The same key the report reader makes of the same scan.
        assert_eq!(
            survey.run.alias.as_deref(),
            Some("nessus-scan|Plant floor|1793613600|2")
        );
        assert_eq!(survey.run.key, None);
        // Without the plugin that says when the scan began there is none.
        let (survey, _) = read_findings("Plugin ID,Host,Port\n11219,192.168.10.1,102\n");
        assert_eq!(survey.run.alias, None);
    }

    #[test]
    fn rows_of_the_scanners_own_loopback_are_no_findings() {
        let text = "Plugin ID,Risk,Host,Protocol,Port,Name\n\
            11219,None,127.0.0.1,tcp,8834,Nessus SYN scanner\n\
            11219,None,192.168.10.1,tcp,102,Nessus SYN scanner\n\
            debris\n";
        let (survey, found) = read_findings(text);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.skipped.unreadable, 1);
        assert_eq!(found.findings.len(), 1);
        assert_eq!(found.findings[0].0, 0);
        assert_eq!(found.plugins.len(), 1);
    }
}
