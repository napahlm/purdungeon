//! masscan's own outputs: JSON (`-oJ`) and the list format (`-oL`). Its
//! XML is read by `nmap_xml` and its grepable output by `nmap_text`.
//!
//! masscan sends its probes in random order and writes an answer the moment
//! it arrives, so every output is a stream of single observations - "this
//! port on this address answered at this second" - and one device is
//! spread over as many records as it has open ports. Both readers gather
//! the records by address. With `--banners` a port gets further records
//! carrying what the service said.
//!
//! Neither format names the scan: there is no version, no command line and
//! so no run key. The records are timed, though, in real epoch seconds, and
//! the first and the last of them bound the run.

use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use serde_json::Value;

use super::model::{Device, Service, Survey, Transport, PROBED_CONFIDENCE};
use super::text::{is_device_address, non_empty, parse_ip};
use super::Format;

/// How many records the detector reads before it believes a list that has
/// lost its `#masscan` line.
const SNIFF_RECORDS: usize = 3;

/// Whether a JSON document is masscan's: `text` is the start of a file that
/// opens with `[` or `{`, and every masscan record has an `ip` and a list
/// of `ports`.
pub fn looks_like_json(text: &str) -> bool {
    text.starts_with(['[', '{']) && text.contains("\"ip\"") && text.contains("\"ports\"")
}

/// `Some(Format::MasscanList)` when `text` is masscan's list output: it
/// opens with `#masscan`, or, for a list that was filtered or stitched
/// together and lost that line, its first records read as list records.
pub fn sniff_text(text: &str) -> Option<Format> {
    let mut lines = text
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .peekable();
    if lines.peek() == Some(&"#masscan") {
        return Some(Format::MasscanList);
    }
    // Only the first few: the detector is handed the head of the file, and
    // its last line may be cut short.
    let mut records = lines
        .filter(|line| !line.starts_with('#'))
        .take(SNIFF_RECORDS)
        .peekable();
    let is_list = records.peek().is_some() && records.all(|line| list_record(line).is_some());
    is_list.then_some(Format::MasscanList)
}

/// Widen the time a device was seen over to take in `at` (epoch seconds).
pub(super) fn seen_at(device: &mut Device, at: f64) {
    device.seen = Some(match device.seen {
        Some((first, last)) => (first.min(at), last.max(at)),
        None => (at, at),
    });
}

/// The first and the last moment any of `devices` was seen: the bounds of a
/// run whose tool times every answer.
pub(super) fn span(devices: &[Device]) -> Option<(f64, f64)> {
    let seen = || devices.iter().filter_map(|device| device.seen);
    let first = seen().map(|(first, _)| first).reduce(f64::min)?;
    let last = seen().map(|(_, last)| last).reduce(f64::max)?;
    Some((first, last))
}

/// Record on `service` what a banner says the port speaks.
///
/// masscan labels each banner with the kind of thing it grabbed. Most
/// labels are protocol names (`http`, `ssh`, `ssl`), and the banner is then
/// the service's own first words. Some are parts of an answer, written as
/// records of their own, and a few are findings about the port; those are
/// mapped to the protocol they imply or left out, so that a page title or a
/// certificate does not end up as the name of the service.
pub(super) fn describe(service: &mut Service, label: &str, banner: &str) {
    let (name, product) = match label.trim() {
        // The `Server:` header of an HTTP answer.
        "http.server" => (Some("http"), Some(banner)),
        // The page that came back: proof of HTTP, not a product.
        "title" | "html" => (Some("http"), None),
        // A certificate in base64: proof of TLS, not a product.
        "X509" | "X509CA" => (Some("ssl"), None),
        // Findings about the port, which name no protocol.
        "vuln" | "heartbleed" | "ticketbleed" | "safe" | "error" => return,
        // Something answered and masscan could not tell what it was.
        "" | "unknown" => (None, Some(banner)),
        protocol => (Some(protocol), Some(banner)),
    };
    let product = product.and_then(non_empty);
    if name.is_none() && product.is_none() {
        return;
    }
    service.name = name.map(str::to_string);
    service.product = product;
    service.confidence = PROBED_CONFIDENCE;
}

/// One line of the list output: `open tcp 502 192.168.10.1 1793613610`, or
/// with `--banners` `banner tcp 80 192.168.10.1 1793613610 http Server: nginx`.
struct ListRecord<'a> {
    /// `open`, `closed` or `banner`.
    status: &'a str,
    protocol: &'a str,
    port: u16,
    address: IpAddr,
    timestamp: f64,
    /// The label and the text of a `banner` record.
    banner: Option<(&'a str, &'a str)>,
}

/// Read a list record; `None` for anything else. masscan separates the
/// fields with single spaces, and the banner, which comes last, is the only
/// one that may hold spaces of its own.
fn list_record(line: &str) -> Option<ListRecord<'_>> {
    let mut fields = line.splitn(7, ' ');
    let status = fields.next()?;
    if !matches!(status, "open" | "closed" | "banner") {
        return None;
    }
    let protocol = fields.next()?;
    let port = fields.next()?.parse::<u16>().ok()?;
    let address = parse_ip(fields.next()?)?;
    let timestamp = fields.next()?.parse::<u64>().ok()? as f64;
    let banner = if status == "banner" {
        Some((fields.next()?, fields.next().unwrap_or_default()))
    } else if fields.next().is_some() {
        return None;
    } else {
        None
    };
    Some(ListRecord {
        status,
        protocol,
        port,
        address,
        timestamp,
        banner,
    })
}

/// A number masscan may have written bare or in quotes: its `timestamp` is
/// a string in some versions and a number in others.
fn json_number(value: &Value) -> Option<f64> {
    match value {
        Value::Number(number) => number.as_f64(),
        Value::String(text) => text.trim().parse::<f64>().ok(),
        _ => None,
    }
    .filter(|number| number.is_finite())
}

/// One entry of a record's `ports`, if it describes an open port:
/// `{"port": 502, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 30}`.
/// A banner is an entry with a `service` object, `{"name": "http", "banner": "..."}`,
/// and usually no `status`; a port that said something is open.
fn json_service(entry: &Value) -> Option<Service> {
    let port = json_number(entry.get("port")?)?;
    if port.fract() != 0.0 || !(1.0..=f64::from(u16::MAX)).contains(&port) {
        return None;
    }
    // masscan also reports hosts that answered a ping, as port 0 of `icmp`
    // or `arp`: proof of a device, which its record already is, not a port.
    let transport = Transport::parse(entry.get("proto")?.as_str()?)?;
    let banner = entry.get("service").filter(|service| service.is_object());
    let open = match entry.get("status").and_then(Value::as_str) {
        Some(status) => status == "open",
        None => banner.is_some(),
    };
    if !open {
        return None;
    }
    let mut service = Service::open(port as u16, transport);
    if let Some(banner) = banner {
        let text = |key: &str| banner.get(key).and_then(Value::as_str).unwrap_or_default();
        describe(&mut service, text("name"), text("banner"));
    }
    Some(service)
}

/// The closing record older versions write, which is not JSON:
/// `{finished: 1}`.
fn is_end_marker(line: &str) -> bool {
    line.chars()
        .filter(|c| !c.is_whitespace() && *c != '"')
        .eq("{finished:1}".chars())
}

/// The devices read so far.
struct Records {
    survey: Survey,
    /// Address to index in `survey.devices`: a scan of a plant network is
    /// tens of thousands of records for a few hundred devices.
    index: HashMap<IpAddr, usize>,
    /// Addresses in the file that no device can have (multicast, loopback),
    /// each counted once.
    dropped: HashSet<IpAddr>,
}

impl Records {
    fn new(format: Format) -> Self {
        Self {
            survey: Survey::new(format),
            index: HashMap::new(),
            dropped: HashSet::new(),
        }
    }

    /// The device a record is about, seen at the record's time. `None` for
    /// an address no device can have. Any record makes a device, a closed
    /// port included: something at that address answered.
    fn device(&mut self, address: IpAddr, timestamp: Option<f64>) -> Option<&mut Device> {
        if !is_device_address(address) {
            self.dropped.insert(address);
            return None;
        }
        let at = *self.index.entry(address).or_insert_with(|| {
            self.survey.devices.push(Device::at(address));
            self.survey.devices.len() - 1
        });
        let device = &mut self.survey.devices[at];
        if let Some(timestamp) = timestamp.filter(|t| *t > 0.0) {
            seen_at(device, timestamp);
        }
        Some(device)
    }

    /// One JSON record: `{"ip": "192.168.10.1", "timestamp": "1793613610",
    /// "ports": [...]}`. `false` when `record` is not one.
    fn json_record(&mut self, record: &Value) -> bool {
        let address = record.get("ip").and_then(Value::as_str).and_then(parse_ip);
        let Some(address) = address else {
            return false;
        };
        let timestamp = record.get("timestamp").and_then(json_number);
        let Some(device) = self.device(address, timestamp) else {
            return true;
        };
        let ports = record.get("ports").and_then(Value::as_array);
        for service in ports.into_iter().flatten().filter_map(json_service) {
            device.add_service(service);
        }
        true
    }

    /// A parsed piece of the document: one record, or a whole array of them.
    fn json_value(&mut self, value: &Value) {
        let records = match value {
            Value::Array(records) => records.as_slice(),
            record => std::slice::from_ref(record),
        };
        for record in records {
            if !self.json_record(record) {
                self.survey.skipped.unreadable += 1;
            }
        }
    }

    fn list_record(&mut self, record: &ListRecord<'_>) {
        let Some(device) = self.device(record.address, Some(record.timestamp)) else {
            return;
        };
        // A ping answer (`open icmp 0 ...`) has no port to record.
        let Some(transport) = Transport::parse(record.protocol).filter(|_| record.port != 0) else {
            return;
        };
        let mut service = Service::open(record.port, transport);
        match record.banner {
            Some((label, banner)) => describe(&mut service, label, banner),
            None if record.status == "open" => {}
            None => return,
        }
        device.add_service(service);
    }

    fn finish(mut self) -> Survey {
        self.survey.skipped.down = self.dropped.len();
        if let Some((first, last)) = span(&self.survey.devices) {
            self.survey.run.started = Some(first);
            self.survey.run.finished = Some(last);
        }
        self.survey
    }
}

/// Read masscan's JSON output.
///
/// masscan writes an array with one record to a line. What separates the
/// records has changed between versions - a comma ending each line, or a
/// comma on a line of its own - and older versions close the array with
/// `{finished: 1}`, so the file as a whole is often not valid JSON, and a
/// scan that was interrupted never is. It is therefore read a line at a
/// time. Only when no line reads as a record (the file was reformatted by
/// another tool) is it parsed as one document.
pub fn read_json(text: &str) -> Survey {
    let mut records = Records::new(Format::MasscanJson);
    let mut by_line = false;
    for line in text.lines() {
        let line = line.trim().trim_matches(',').trim();
        // The array's brackets and the closing marker are not records.
        if line.is_empty() || line == "[" || line == "]" || is_end_marker(line) {
            continue;
        }
        match serde_json::from_str::<Value>(line) {
            Ok(value) if value.is_object() || value.is_array() => {
                by_line = true;
                records.json_value(&value);
            }
            _ => records.survey.skipped.unreadable += 1,
        }
    }
    if !by_line {
        if let Ok(document) = serde_json::from_str::<Value>(text) {
            // The lines that failed were pieces of this document.
            records.survey.skipped.unreadable = 0;
            records.json_value(&document);
        }
    }
    records.finish()
}

/// Read masscan's list output: `#masscan`, a record to a line, `# end`.
pub fn read_list(text: &str) -> Survey {
    let mut records = Records::new(Format::MasscanList);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        match list_record(line) {
            Some(record) => records.list_record(&record),
            None => records.survey.skipped.unreadable += 1,
        }
    }
    records.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::model::LOOKUP_CONFIDENCE;

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// Port, transport, name, product and whether the name was probed.
    type Port<'d> = (u16, &'d str, Option<&'d str>, Option<&'d str>, bool);

    fn services(device: &Device) -> Vec<Port<'_>> {
        device
            .services
            .iter()
            .map(|s| {
                (
                    s.port,
                    s.transport.name(),
                    s.name.as_deref(),
                    s.product.as_deref(),
                    s.confidence > LOOKUP_CONFIDENCE,
                )
            })
            .collect()
    }

    /// What masscan 1.3 writes: a comma on a line of its own between records.
    const JSON: &str = r#"[
{   "ip": "192.168.10.1",   "timestamp": "1793613610", "ports": [ {"port": 502, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 30} ] }
,
{   "ip": "192.168.10.2",   "timestamp": "1793613615", "ports": [ {"port": 44818, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 64} ] }
,
{   "ip": "192.168.10.1",   "timestamp": "1793613620", "ports": [ {"port": 80, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 30} ] }
,
{   "ip": "192.168.10.1",   "timestamp": "1793613625", "ports": [ {"port": 80, "proto": "tcp", "service": {"name": "http", "banner": "Server: nginx"} } ] }
]
"#;

    #[test]
    fn json_is_told_from_other_json() {
        assert!(looks_like_json(JSON));
        assert!(looks_like_json(
            r#"{"ip": "192.168.10.1", "ports": [{"port": 502}]}"#
        ));
        assert!(!looks_like_json(r#"{"name": "plant", "version": 2}"#));
        assert!(!looks_like_json(r#"[{"ip": "192.168.10.1"}]"#));
        assert!(!looks_like_json("\"ip\" and \"ports\" in prose"));
    }

    #[test]
    fn the_detector_sends_these_files_here() {
        // Through the module's own detector, as a dropped file would go.
        let detect = |text: &str, extension| crate::formats::sniff(text.as_bytes(), extension);
        assert_eq!(detect(JSON, Some("json")), Ok(Format::MasscanJson));
        assert_eq!(detect(LIST, Some("txt")), Ok(Format::MasscanList));
        let headless = "open tcp 502 192.168.10.1 1793613610\n";
        assert_eq!(detect(headless, None), Ok(Format::MasscanList));
        let other = detect(r#"{"name": "plant", "version": 2}"#, Some("json")).unwrap_err();
        assert!(other.contains("not masscan output"), "{other}");
    }

    #[test]
    fn json_records_for_one_address_become_one_device() {
        let survey = read_json(JSON);
        assert_eq!(survey.format, Format::MasscanJson);
        assert_eq!(survey.skipped, crate::formats::SkippedRecords::default());
        assert_eq!(survey.devices.len(), 2);

        let first = &survey.devices[0];
        assert_eq!(first.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(
            services(first),
            vec![
                (502, "tcp", None, None, false),
                (80, "tcp", Some("http"), Some("Server: nginx"), true),
            ]
        );
        assert_eq!(first.seen, Some((1_793_613_610.0, 1_793_613_625.0)));
        let second = &survey.devices[1];
        assert_eq!(second.addresses, vec![ip("192.168.10.2")]);
        assert_eq!(second.seen, Some((1_793_613_615.0, 1_793_613_615.0)));

        // The run is bounded by its records and has nothing to be keyed by.
        assert_eq!(survey.run.started, Some(1_793_613_610.0));
        assert_eq!(survey.run.finished, Some(1_793_613_625.0));
        assert_eq!(survey.run.key, None);
        assert_eq!(survey.run.tool_version, None);
    }

    #[test]
    fn json_with_trailing_commas_and_a_closing_marker() {
        // What older versions write. The first record carries its banner
        // beside the status, which a record may also do.
        let old = r#"[
{   "ip": "192.168.10.1",   "timestamp": "1793613610", "ports": [ {"port": 502, "proto": "tcp", "status": "open", "reason": "syn-ack", "ttl": 30, "service": {"name": "http", "banner": "Server: lighttpd"}} ] },
{   "ip": "192.168.10.1",   "timestamp": 1793613612, "ports": [ {"port": 161, "proto": "udp", "status": "open", "reason": "none", "ttl": 30} ] },
{   "ip": "192.168.10.3",   "timestamp": "1793613614", "ports": [ {"port": 443, "proto": "tcp", "status": "closed", "reason": "rst-ack", "ttl": 64} ] },
{finished: 1}
]
"#;
        let survey = read_json(old);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (502, "tcp", Some("http"), Some("Server: lighttpd"), true),
                (161, "udp", None, None, false),
            ]
        );
        // A timestamp may be a number as well as a string.
        assert_eq!(
            survey.devices[0].seen,
            Some((1_793_613_610.0, 1_793_613_612.0))
        );
        // A closed port is not a service, but something answered there.
        assert_eq!(survey.devices[1].addresses, vec![ip("192.168.10.3")]);
        assert_eq!(survey.devices[1].services, vec![]);
    }

    #[test]
    fn json_lines_that_are_not_records_are_counted() {
        let ragged = r#"[
{   "ip": "192.168.10.1",   "timestamp": "1793613610", "ports": [ {"port": 502, "proto": "tcp", "status": "open"} ] },
{   "ip": "192.168.10.2",   "timestamp": "1793613611", "ports": [ {"port": 502, "pro
{   "ip": "not an address", "timestamp": "1793613612", "ports": [] },
{   "host": "192.168.10.4" },
{   "ip": "224.0.0.251",    "timestamp": "1793613613", "ports": [ {"port": 5353, "proto": "udp", "status": "open"} ] },
{   "ip": "224.0.0.251",    "timestamp": "1793613614", "ports": [ {"port": 5353, "proto": "udp", "status": "open"} ] },
{   "ip": "192.168.10.5",   "timestamp": "1793613615", "ports": [ {"port": 0, "proto": "icmp", "status": "open"}, {"port": 70000, "proto": "tcp", "status": "open"}, {"port": "102", "proto": "tcp", "status": "open"} ] }
"#;
        let survey = read_json(ragged);
        // The cut line, the bad address and the object with no `ip`.
        assert_eq!(survey.skipped.unreadable, 3);
        // A multicast address is no device, however often it is listed.
        assert_eq!(survey.skipped.down, 1);
        assert_eq!(survey.devices.len(), 2);
        // The ping answer made the device; only the real port is a service.
        assert_eq!(
            services(&survey.devices[1]),
            vec![(102, "tcp", None, None, false)]
        );
    }

    #[test]
    fn json_reformatted_by_another_tool_is_read_as_a_document() {
        let pretty = r#"[
  {
    "ip": "192.168.10.1",
    "timestamp": "1793613610",
    "ports": [
      {
        "port": 502,
        "proto": "tcp",
        "status": "open"
      }
    ]
  },
  {
    "ip": "192.168.10.1",
    "timestamp": "1793613620",
    "ports": [
      {
        "port": 102,
        "proto": "tcp",
        "status": "open"
      }
    ]
  },
  "stray"
]"#;
        let survey = read_json(pretty);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (502, "tcp", None, None, false),
                (102, "tcp", None, None, false)
            ]
        );
        assert_eq!(survey.skipped.unreadable, 1, "only the stray element");

        let one_line = r#"[{"ip":"192.168.10.1","timestamp":"1793613610","ports":[{"port":502,"proto":"tcp","status":"open"}]},{"ip":"192.168.10.2","timestamp":"1793613611","ports":[{"port":502,"proto":"tcp","status":"open"}]}]"#;
        let survey = read_json(one_line);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.total(), 0);

        // Nothing readable at all is an empty survey, not an error.
        let survey = read_json("[\n{ \"ip\": \"192.168.10.1\", \"ports\": [ {\"po");
        assert_eq!(survey.devices, vec![]);
        assert_eq!(survey.skipped.unreadable, 1);
        assert_eq!(survey.run.started, None);
    }

    #[test]
    fn banners_name_the_protocol_not_the_page() {
        let lines = r#"[
{ "ip": "192.168.10.1", "timestamp": "1793613610", "ports": [ {"port": 443, "proto": "tcp", "service": {"name": "X509", "banner": "MIIC0zCCAbugAwIBAgIUZmFrZQ=="} } ] },
{ "ip": "192.168.10.1", "timestamp": "1793613611", "ports": [ {"port": 443, "proto": "tcp", "service": {"name": "ssl", "banner": "TLS/1.2 cipher:0xc02f, plc-line1.plant.example"} } ] },
{ "ip": "192.168.10.1", "timestamp": "1793613612", "ports": [ {"port": 80, "proto": "tcp", "service": {"name": "title", "banner": "Line 1 overview"} } ] },
{ "ip": "192.168.10.1", "timestamp": "1793613613", "ports": [ {"port": 80, "proto": "tcp", "service": {"name": "http.server", "banner": "nginx"} } ] },
{ "ip": "192.168.10.1", "timestamp": "1793613614", "ports": [ {"port": 8080, "proto": "tcp", "service": {"name": "vuln", "banner": "SSL[heartbeat] "} } ] },
{ "ip": "192.168.10.1", "timestamp": "1793613615", "ports": [ {"port": 9000, "proto": "tcp", "service": {"name": "unknown", "banner": "READY"} } ] }
]"#;
        let survey = read_json(lines);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (
                    443,
                    "tcp",
                    Some("ssl"),
                    Some("TLS/1.2 cipher:0xc02f, plc-line1.plant.example"),
                    true
                ),
                (80, "tcp", Some("http"), Some("nginx"), true),
                (8080, "tcp", None, None, false),
                (9000, "tcp", None, Some("READY"), true),
            ]
        );
    }

    const LIST: &str = "#masscan\n\
        open tcp 502 192.168.10.1 1793613610\n\
        open tcp 80 192.168.10.1 1793613612\n\
        banner tcp 80 192.168.10.1 1793613618 http Server: nginx\n\
        open udp 161 192.168.10.2 1793613615\n\
        # end\n";

    #[test]
    fn lists_are_recognised_with_or_without_their_first_line() {
        assert_eq!(sniff_text(LIST), Some(Format::MasscanList));
        assert_eq!(sniff_text("#masscan\n# end\n"), Some(Format::MasscanList));
        let bare = "open tcp 80 192.168.10.1 1793613610\nopen tcp 502 192.168.10.2 1793613611\n";
        assert_eq!(sniff_text(bare), Some(Format::MasscanList));
        // The head of a large file may end in the middle of a record.
        let cut = "open tcp 80 192.168.10.1 1793613610\n\
                   open tcp 81 192.168.10.1 1793613611\n\
                   open tcp 82 192.168.10.1 1793613612\n\
                   open tcp 83 192.16";
        assert_eq!(sniff_text(cut), Some(Format::MasscanList));

        assert_eq!(sniff_text("# masscan notes\nrerun on Monday\n"), None);
        assert_eq!(sniff_text("open the valve on 192.168.10.1 slowly\n"), None);
        assert_eq!(sniff_text("open tcp 80 192.168.10.1 soon\n"), None);
        assert_eq!(
            sniff_text("open tcp 80 192.168.10.1 1793613610 and more\n"),
            None
        );
        assert_eq!(sniff_text("ip,mac,name\n192.168.10.1,,plc\n"), None);
        assert_eq!(sniff_text("# only a comment\n"), None);
    }

    #[test]
    fn list_records_for_one_address_become_one_device() {
        let survey = read_list(LIST);
        assert_eq!(survey.format, Format::MasscanList);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.total(), 0);
        let first = &survey.devices[0];
        assert_eq!(first.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(
            services(first),
            vec![
                (502, "tcp", None, None, false),
                (80, "tcp", Some("http"), Some("Server: nginx"), true),
            ]
        );
        assert_eq!(first.seen, Some((1_793_613_610.0, 1_793_613_618.0)));
        assert_eq!(
            services(&survey.devices[1]),
            vec![(161, "udp", None, None, false)]
        );
        assert_eq!(survey.run.started, Some(1_793_613_610.0));
        assert_eq!(survey.run.finished, Some(1_793_613_618.0));
        assert_eq!(survey.run.key, None);
    }

    #[test]
    fn list_lines_that_are_not_records_are_counted() {
        let ragged = "#masscan\r\n\
            open tcp 502 192.168.10.1 1793613610\r\n\
            closed tcp 443 192.168.10.3 1793613611\r\n\
            open icmp 0 192.168.10.4 1793613612\r\n\
            open tcp 80 127.0.0.1 1793613613\r\n\
            open tcp 99999 192.168.10.5 1793613614\r\n\
            Discovered open port 502/tcp on 192.168.10.1\r\n\
            banner tcp 22 192.168.10.1 1793613615 ssh SSH-2.0-dropbear  2022.83\r\n\
            open tcp 502 192.168.10\r\n";
        let survey = read_list(ragged);
        // The port out of range, the terminal line and the cut record.
        assert_eq!(survey.skipped.unreadable, 3);
        assert_eq!(survey.skipped.down, 1, "loopback is not a device");
        let addresses: Vec<IpAddr> = survey.devices.iter().map(|d| d.addresses[0]).collect();
        assert_eq!(
            addresses,
            vec![ip("192.168.10.1"), ip("192.168.10.3"), ip("192.168.10.4")]
        );
        // A banner alone proves the port open, and keeps its own spacing.
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (502, "tcp", None, None, false),
                (
                    22,
                    "tcp",
                    Some("ssh"),
                    Some("SSH-2.0-dropbear  2022.83"),
                    true
                ),
            ]
        );
        assert_eq!(survey.devices[1].services, vec![]);
        assert_eq!(survey.devices[2].services, vec![]);
    }

    #[test]
    fn an_empty_list_is_an_empty_survey() {
        let survey = read_list("#masscan\n# end\n");
        assert_eq!(survey.devices, vec![]);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(survey.run.started, None);
        assert_eq!(survey.run.finished, None);
        assert_eq!(read_json("[\n]\n").devices.len(), 0);
    }

    #[test]
    fn a_file_cut_anywhere_or_mangled_still_reads() {
        // Nothing is asserted about what comes out, only that something
        // does: a reader skips what it cannot read, it never gives up.
        for text in [JSON, LIST] {
            for (cut, _) in text.char_indices() {
                let head = &text[..cut];
                let _ = looks_like_json(head);
                let _ = sniff_text(head);
                let _ = read_json(head);
                let _ = read_list(head);
            }
        }
        let mangled = r#"[
{}
[]
[[{"ip": "192.168.10.1", "ports": [[]]}]]
{"ip": 5, "ports": 7}
{"ip": "192.168.10.1", "timestamp": {}, "ports": "none"}
{"ip": "192.168.10.1", "timestamp": "-5", "ports": [5, null, {}, {"port": -1}, {"port": 1e99, "proto": "tcp"}]}
{"ip": "192.168.10.1", "ports": [{"port": 80.5, "proto": "tcp", "status": "open"}, {"port": 80, "proto": 6, "status": "open"}]}
{"ip": "192.168.10.1", "ports": [{"port": 80, "proto": "tcp", "status": 1, "service": []}, {"port": 81, "proto": "tcp", "service": {"name": 3, "banner": null}}]}
,,,
{finished: 1}
"#;
        let survey = read_json(mangled);
        assert_eq!(survey.devices.len(), 1);
        // A banner record is an answer, even one whose banner is unusable.
        assert_eq!(
            services(&survey.devices[0]),
            vec![(81, "tcp", None, None, false)]
        );
        assert_eq!(survey.devices[0].seen, None);
        let survey = read_list("open\nopen tcp\nbanner tcp 80 192.168.10.1 1 \nbanner tcp 80\n \n");
        assert_eq!(survey.devices, vec![]);
    }
}
