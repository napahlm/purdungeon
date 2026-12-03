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
//! and `Port` make the file a Nessus export, `Protocol` and `Plugin Output`
//! are read when they are there.
//!
//! As with the report, what is read is how the network is set up and not
//! how it is vulnerable: a row is the device it is about and the open port
//! the plugin found something on, and the output of the few plugins that
//! describe the device or the scan is read by the report reader's
//! [`nessus::apply_plugin`]. Risk, CVE, score, synopsis, description and
//! solution are never looked at.
//!
//! The export carries no times, so devices are left without a `seen` (the
//! caller stamps the file's time) and the run without a key. The scan's
//! name and the scanner's address come from plugin 19506, when the export
//! includes its row.

use std::collections::HashMap;

use csv::{ReaderBuilder, StringRecord};

use super::model::{Claim, Device, Service, Survey, Transport};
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
        Some(Self {
            plugin_id: find("Plugin ID")?,
            host: find("Host")?,
            port: find("Port")?,
            protocol: find("Protocol"),
            output: find("Plugin Output"),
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

/// Read one finding. Returns false for a row that cannot be one: every
/// finding has a numeric plugin id and port (0 when it is about the host as
/// a whole) and a host. Checking all three keeps the debris of a row broken
/// by bad quoting from becoming a device.
fn read_row(
    survey: &mut Survey,
    hosts: &mut HashMap<String, Slot>,
    columns: &Columns,
    record: &StringRecord,
) -> bool {
    let field = |column: usize| record.get(column).map_or("", str::trim);
    let (Ok(plugin_id), Ok(port)) = (
        field(columns.plugin_id).parse::<u32>(),
        field(columns.port).parse::<u16>(),
    ) else {
        return false;
    };
    let host = field(columns.host);
    let slot = if let Some(slot) = hosts.get(host) {
        *slot
    } else {
        let Some(slot) = admit(survey, host) else {
            return false;
        };
        hosts.insert(host.to_string(), slot);
        slot
    };
    let Slot::Device(index) = slot else {
        return true;
    };
    let device = &mut survey.devices[index];
    // A plugin that reports on a port found it open, whatever it went on to
    // say about it. `icmp` rows and port 0 are about the host as a whole.
    let transport = columns
        .protocol
        .and_then(|column| Transport::parse(field(column)));
    if let (Some(transport), true) = (transport, port != 0) {
        device.add_service(Service::open(port, transport));
    }
    if let Some(output) = columns.output.and_then(|column| record.get(column)) {
        nessus::apply_plugin(device, &mut survey.run, plugin_id, port, transport, output);
    }
    true
}

/// Read a Nessus CSV export: one device per distinct `Host` value.
pub fn read(text: &str) -> Result<Survey, CoreError> {
    let text = text.trim_start_matches(|c: char| c.is_whitespace() || c == '\u{feff}');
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
    let mut hosts = HashMap::new();
    for record in reader.records() {
        let read = record.is_ok_and(|record| read_row(&mut survey, &mut hosts, &columns, &record));
        if !read {
            survey.skipped.unreadable += 1;
        }
    }
    nessus::mark_vantage(&mut survey);
    Ok(survey)
}

#[cfg(test)]
mod tests {
    use std::net::IpAddr;

    use super::*;
    use crate::formats::model::LOOKUP_CONFIDENCE;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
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
        let survey = read(EXPORT).unwrap();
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
        let survey = read(EXPORT).unwrap();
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
        let survey = read(EXPORT).unwrap();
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
        let survey = read(reordered).unwrap();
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
        let survey = read(&text).unwrap();
        assert_eq!(survey.devices.len(), 1);
        let ports: Vec<u16> = survey.devices[0].services.iter().map(|s| s.port).collect();
        assert_eq!(ports, vec![102, 502]);
        assert_eq!(survey.skipped.unreadable, 5);
        // The scanner's own loopback, once for both of its rows.
        assert_eq!(survey.skipped.empty, 1);
    }

    #[test]
    fn missing_columns_are_said() {
        let survey = read("Plugin ID,Host,Port\n11219,192.168.10.1,102\n").unwrap();
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.devices[0].services, Vec::<Service>::new());
        assert_eq!(survey.notes.len(), 2, "{:?}", survey.notes);
        assert!(survey.notes[0].contains("Protocol"));
        assert!(survey.notes[1].contains("Plugin Output"));
        let error = read("Host,Port,MAC\n192.168.10.1,502,\n").unwrap_err();
        assert!(matches!(error, CoreError::Parse(_)), "{error}");
    }
}
