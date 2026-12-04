//! nmap's XML output (`-oX`, and the `.xml` of `-oA`), as `nmap.dtd`
//! describes it, and masscan's `-oX`, which borrows the same vocabulary.
//!
//! The file is streamed: a large scan with script output runs to hundreds
//! of megabytes, and only the facts are kept. What is read per `<host>`:
//! status, addresses (with the MAC and its vendor when the target was on
//! the scanner's segment), hostnames, open ports with their service
//! detection and what scripts printed about them, every operating-system
//! match with its accuracy, uptime and distance, the traced route, and the
//! scripts that describe the device (see `nmap_scripts`).

use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};

use quick_xml::events::{BytesStart, Event};

use super::model::{
    Claim, Device, Hop, Script, Service, Survey, Transport, LOOKUP_CONFIDENCE, PROBED_CONFIDENCE,
};
use super::text::{is_device_address, non_empty, parse_ip, parse_mac, squeeze};
use super::xml::{self, attr, attr_number, attr_text};
use super::{nmap_scripts, Format};
use crate::ingest::evidence::kind;
use crate::CoreError;

/// The run key the three output files of one `nmap -oA` share: the tool,
/// the start time as nmap prints it, and the command line. The XML carries
/// the same `startstr` and `args` the text headers quote.
pub(super) fn run_key(tool: &str, start_text: &str, args: &str) -> String {
    format!("{tool}|{}|{}", squeeze(start_text), squeeze(args))
}

/// The port being read, between `<port>` and `</port>`.
struct PortDraft {
    port: u16,
    transport: Option<Transport>,
    open: bool,
    service: Service,
}

/// The host being read, between `<host>` and `</host>`.
struct HostDraft {
    device: Device,
    /// From `<status>`. masscan writes none: a host it lists answered.
    up: bool,
    /// The best `<osmatch>` so far: accuracy, name.
    os: Option<(u8, String)>,
    /// Whether the `<osclass>` elements being read belong to that best match.
    in_best_os: bool,
    port: Option<PortDraft>,
}

struct State {
    survey: Survey,
    /// Address to index in `survey.devices`: masscan writes one `<host>`
    /// per open port, and they must come out as one device.
    index: HashMap<IpAddr, usize>,
    host: Option<HostDraft>,
    hosts_seen: usize,
    start_text: Option<String>,
}

/// How far a reverse-DNS or user-supplied name can be trusted: it is what
/// someone else calls the address, and DNS records go stale.
const NAME_CONFIDENCE: f64 = 0.6;

fn on_host_child(draft: &mut HostDraft, name: &str, start: &BytesStart<'_>) {
    match name {
        "status" => {
            draft.up = attr(start, "state").as_deref() == Some("up");
            // nmap answers for its own address without sending a packet.
            if attr(start, "reason").as_deref() == Some("localhost-response") {
                draft.device.is_vantage = true;
            }
        }
        "address" => on_address(&mut draft.device, start),
        "hostname" => {
            if let Some(name) = attr_text(start, "name") {
                draft
                    .device
                    .claim(Claim::new(kind::HOSTNAME, name, NAME_CONFIDENCE));
            }
        }
        "port" => {
            let transport = attr(start, "protocol").and_then(|p| Transport::parse(&p));
            let port = attr_number::<u16>(start, "portid").unwrap_or(0);
            draft.port = Some(PortDraft {
                port,
                transport,
                open: false,
                service: Service::open(port, transport.unwrap_or(Transport::Tcp)),
            });
        }
        "state" => {
            if let Some(port) = draft.port.as_mut() {
                port.open = attr(start, "state").as_deref() == Some("open");
            }
        }
        "service" => on_service(draft, start),
        "script" => {
            if let (Some(id), Some(output)) = (attr(start, "id"), attr(start, "output")) {
                nmap_scripts::apply(&mut draft.device, &id, &output);
                // Under a port the script was run against that port; under
                // `<hostscript>` against the host.
                if let Some(script) = Script::new(&id, &output) {
                    match draft.port.as_mut() {
                        Some(port) => port.service.add_script(script),
                        None => draft.device.add_script(script),
                    }
                }
            }
        }
        "uptime" => on_uptime(&mut draft.device, start),
        "distance" => {
            if let Some(hops) = attr_number::<u32>(start, "value") {
                draft.device.claim(nmap_scripts::distance(hops));
            }
        }
        "osmatch" => on_osmatch(draft, start),
        "osclass" if draft.in_best_os => {
            if let Some(device_type) = attr_text(start, "type") {
                let accuracy = attr_number::<f64>(start, "accuracy").unwrap_or(0.0);
                draft.device.claim(Claim::new(
                    kind::DEVICE_TYPE,
                    device_type,
                    os_confidence(accuracy),
                ));
            }
        }
        "hop" => {
            if let Some(ttl) = attr_number::<u8>(start, "ttl") {
                draft.device.route.push(Hop {
                    ttl,
                    address: attr(start, "ipaddr").and_then(|a| parse_ip(&a)),
                    name: attr_text(start, "host"),
                    rtt_ms: attr_number::<f64>(start, "rtt"),
                });
            }
        }
        _ => {}
    }
}

fn on_address(device: &mut Device, start: &BytesStart<'_>) {
    let Some(addr) = attr(start, "addr") else {
        return;
    };
    if attr(start, "addrtype").as_deref() == Some("mac") {
        if let Some(mac) = parse_mac(&addr) {
            device.add_mac(mac);
            if let Some(vendor) = attr_text(start, "vendor") {
                // From nmap's own OUI table, which is larger than the
                // bundled one.
                device.claim(Claim::new(kind::VENDOR, vendor, 0.7));
            }
        }
    } else if let Some(ip) = parse_ip(&addr) {
        if !device.addresses.contains(&ip) {
            device.addresses.push(ip);
        }
    }
}

fn on_service(draft: &mut HostDraft, start: &BytesStart<'_>) {
    let Some(port) = draft.port.as_mut() else {
        return;
    };
    let probed = attr(start, "method").as_deref() == Some("probed");
    port.service.name = attr_text(start, "name");
    port.service.product = attr_text(start, "product");
    port.service.version = attr_text(start, "version");
    port.service.extra = attr_text(start, "extrainfo");
    if attr(start, "tunnel").as_deref() == Some("ssl") {
        if let Some(name) = port.service.name.as_mut() {
            name.insert_str(0, "ssl/");
        }
    }
    port.service.confidence = if probed {
        // `conf` runs 0-10; a probed match is 10 unless nmap hedged.
        PROBED_CONFIDENCE * attr_number::<f64>(start, "conf").unwrap_or(10.0) / 10.0
    } else {
        LOOKUP_CONFIDENCE
    };
    // Only what an open port told the scanner counts.
    if !probed {
        return;
    }
    if let Some(name) = attr_text(start, "hostname") {
        draft.device.claim(Claim::new(kind::HOSTNAME, name, 0.7));
    }
    if let Some(os) = attr_text(start, "ostype") {
        draft.device.claim(Claim::new(kind::OS, os, 0.5));
    }
    if let Some(device_type) = attr_text(start, "devicetype") {
        draft
            .device
            .claim(Claim::new(kind::DEVICE_TYPE, device_type, 0.6));
    }
}

/// nmap's accuracy is a percentage of matching fingerprint tests; even a
/// perfect match is a guess about the stack, not a statement by the device.
fn os_confidence(accuracy: f64) -> f64 {
    (accuracy / 100.0 * 0.8).clamp(0.0, 0.8)
}

/// `<uptime seconds="3628800" lastboot="Mon Sep 21 09:21:29 2026"/>`, said
/// the way the normal output says it.
fn on_uptime(device: &mut Device, start: &BytesStart<'_>) {
    let Some(seconds) = attr_number::<f64>(start, "seconds").filter(|s| s.is_finite()) else {
        return;
    };
    let days = format!("{:.3} days", seconds / 86_400.0);
    let value = match attr_text(start, "lastboot") {
        Some(since) => format!("{days} (since {since})"),
        None => days,
    };
    device.claim(nmap_scripts::uptime(&value));
}

fn on_osmatch(draft: &mut HostDraft, start: &BytesStart<'_>) {
    let accuracy = attr_number::<u8>(start, "accuracy").unwrap_or(0);
    let Some(name) = attr_text(start, "name") else {
        draft.in_best_os = false;
        return;
    };
    // Every match is a guess worth showing; the best is also the device's
    // operating system as far as the scan is concerned.
    draft
        .device
        .claim(nmap_scripts::os_guess(&name, f64::from(accuracy)));
    // Matches are listed best first; ties keep the first.
    draft.in_best_os = draft.os.as_ref().is_none_or(|(best, _)| accuracy > *best);
    if draft.in_best_os {
        draft.os = Some((accuracy, name));
    }
}

fn finish_port(draft: &mut HostDraft) {
    let Some(port) = draft.port.take() else {
        return;
    };
    if port.open && port.transport.is_some() && port.port != 0 {
        draft.device.add_service(port.service);
    }
}

fn finish_host(state: &mut State) {
    let Some(mut draft) = state.host.take() else {
        return;
    };
    state.hosts_seen += 1;
    draft.device.addresses.retain(|ip| is_device_address(*ip));
    if !draft.up || draft.device.addresses.is_empty() {
        state.survey.skipped.down += 1;
        return;
    }
    if let Some((accuracy, name)) = draft.os.take() {
        draft.device.claim(Claim::new(
            kind::OS,
            name,
            os_confidence(f64::from(accuracy)),
        ));
    }
    let address = draft.device.addresses[0];
    if let Some(&index) = state.index.get(&address) {
        state.survey.devices[index].absorb(draft.device);
    } else {
        state.index.insert(address, state.survey.devices.len());
        state.survey.devices.push(draft.device);
    }
}

fn on_start(state: &mut State, name: &str, start: &BytesStart<'_>) {
    if let Some(draft) = state.host.as_mut() {
        on_host_child(draft, name, start);
        return;
    }
    match name {
        "nmaprun" => {
            let run = &mut state.survey.run;
            run.tool_version = attr_text(start, "version");
            run.args = attr_text(start, "args");
            run.started = attr_number::<f64>(start, "start").filter(|t| *t > 0.0);
            state.start_text = attr_text(start, "startstr");
        }
        "host" => {
            let mut draft = HostDraft {
                device: Device::default(),
                up: true,
                os: None,
                in_best_os: false,
                port: None,
            };
            let from = attr_number::<f64>(start, "starttime").filter(|t| *t > 0.0);
            let to = attr_number::<f64>(start, "endtime").filter(|t| *t > 0.0);
            draft.device.seen = match (from, to) {
                (Some(from), Some(to)) => Some((from.min(to), from.max(to))),
                (Some(at), None) | (None, Some(at)) => Some((at, at)),
                (None, None) => None,
            };
            state.host = Some(draft);
        }
        "finished" => {
            state.survey.run.finished = attr_number::<f64>(start, "time").filter(|t| *t > 0.0);
            if attr(start, "exit").as_deref() == Some("error") {
                let why = attr_text(start, "errormsg").unwrap_or_else(|| "no reason given".into());
                state
                    .survey
                    .notes
                    .push(format!("The scan ended with an error: {why}"));
            }
        }
        _ => {}
    }
}

fn finish(mut state: State, complete: bool) -> Survey {
    // A scan that was interrupted has no closing tags; keep what it wrote.
    finish_host(&mut state);
    let tool = state.survey.format.tool();
    if !complete {
        state.survey.notes.push(format!(
            "The file ends before the scan does ({tool} was interrupted); what it had written is kept."
        ));
    }
    let run = &mut state.survey.run;
    if let Some(args) = run.args.as_deref() {
        let start = state
            .start_text
            .clone()
            .or_else(|| run.started.map(|t| t.to_string()))
            .unwrap_or_default();
        run.key = Some(run_key(tool, &start, args));
    }
    run.vantage = state
        .survey
        .devices
        .iter()
        .filter(|d| d.is_vantage)
        .filter_map(|d| d.addresses.first().copied())
        .collect();
    // A scan's own time bounds every device it does not time itself.
    let fallback = run.started.map(|from| (from, run.finished.unwrap_or(from)));
    for device in &mut state.survey.devices {
        if device.seen.is_none() {
            device.seen = fallback;
        }
        device.claims.retain(|c| non_empty(&c.value).is_some());
    }
    state.survey
}

/// Read an nmap or masscan XML document.
pub fn read<R: Read>(source: R, format: Format, progress: &AtomicU64) -> Result<Survey, CoreError> {
    let mut reader = xml::reader(source);
    let mut buf = Vec::new();
    let mut state = State {
        survey: Survey::new(format),
        index: HashMap::new(),
        host: None,
        hosts_seen: 0,
        start_text: None,
    };
    let mut saw_root = false;
    let mut complete = false;
    loop {
        buf.clear();
        let event = match reader.read_event_into(&mut buf) {
            Ok(event) => event,
            // Truncated mid-tag: an interrupted scan. Anything else that is
            // malformed before a single host was read is not nmap XML.
            Err(error) if saw_root && state.hosts_seen + usize::from(state.host.is_some()) > 0 => {
                state.survey.notes.push(format!(
                    "Reading stopped at byte {}: {error}",
                    reader.error_position()
                ));
                break;
            }
            Err(error) => {
                return Err(xml::parse_error(
                    "not readable as nmap XML",
                    &error,
                    reader.error_position(),
                ))
            }
        };
        match event {
            Event::Start(start) => {
                let name = xml::name_of(&start);
                saw_root |= name == "nmaprun";
                on_start(&mut state, &name, &start);
            }
            Event::End(end) => match end.name().as_ref() {
                "port" => {
                    if let Some(draft) = state.host.as_mut() {
                        finish_port(draft);
                    }
                }
                "host" => finish_host(&mut state),
                "nmaprun" => complete = true,
                _ => {}
            },
            Event::Eof => break,
            _ => {}
        }
        progress.store(reader.buffer_position(), Ordering::Relaxed);
    }
    if !saw_root {
        return Err(CoreError::Parse(
            "not readable as nmap XML: no <nmaprun> element".into(),
        ));
    }
    Ok(finish(state, complete))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(xml: &str) -> Survey {
        read(xml.as_bytes(), Format::NmapXml, &AtomicU64::new(0)).unwrap()
    }

    const SCAN: &str = r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE nmaprun>
<nmaprun scanner="nmap" args="nmap -sS -sV -O -&#45;traceroute -oA plant 192.168.10.0/24 10.20.0.5" start="1793613600" startstr="Mon Nov  2 10:00:00 2026" version="7.94" xmloutputversion="1.05">
<scaninfo type="syn" protocol="tcp" numservices="1000" services="1-1000"/>
<hosthint><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="192.168.10.1" addrtype="ipv4"/>
<address addr="00:1B:1B:44:55:66" addrtype="mac" vendor="Siemens AG"/>
<hostnames></hostnames>
</hosthint>
<host starttime="1793613601" endtime="1793613660"><status state="up" reason="arp-response" reason_ttl="0"/>
<address addr="192.168.10.1" addrtype="ipv4"/>
<address addr="00:1B:1B:44:55:66" addrtype="mac" vendor="Siemens AG"/>
<hostnames><hostname name="plc-line1.plant.example" type="PTR"/></hostnames>
<ports><extraports state="closed" count="997"><extrareasons reason="reset" count="997"/></extraports>
<port protocol="tcp" portid="80"><state state="open" reason="syn-ack" reason_ttl="30"/><service name="http" product="Siemens Simatic S7 httpd" method="probed" conf="10"><cpe>cpe:/h:siemens:simatic_s7</cpe></service></port>
<port protocol="tcp" portid="102"><state state="open" reason="syn-ack" reason_ttl="30"/><service name="iso-tsap" product="Siemens S7 PLC" devicetype="specialized" method="probed" conf="10"/>
<script id="s7-info" output="&#xa;  Module: 6ES7 315-2EH14-0AB0&#xa;  Module Type: CPU 315-2 PN/DP&#xa;  Serial Number: S C-C2UR28922012"><elem key="Module">6ES7 315-2EH14-0AB0</elem></script></port>
<port protocol="tcp" portid="443"><state state="closed" reason="reset" reason_ttl="30"/><service name="https" method="table" conf="3"/></port>
<port protocol="tcp" portid="502"><state state="open" reason="syn-ack" reason_ttl="30"/><service name="mbap" method="table" conf="3"/></port>
<port protocol="udp" portid="161"><state state="open|filtered" reason="no-response" reason_ttl="0"/><service name="snmp" method="table" conf="3"/></port>
</ports>
<os><portused state="open" proto="tcp" portid="80"/>
<osmatch name="Siemens Simatic 300 programmable logic controller" accuracy="100" line="1"><osclass type="specialized" vendor="Siemens" osfamily="embedded" accuracy="100"><cpe>cpe:/h:siemens:simatic_300</cpe></osclass></osmatch>
<osmatch name="Something else" accuracy="90" line="2"><osclass type="general purpose" vendor="X" osfamily="Y" accuracy="90"/></osmatch>
</os>
<distance value="1"/>
<trace><hop ttl="1" ipaddr="192.168.10.1" rtt="0.40"/></trace>
<times srtt="400" rttvar="100" to="100000"/>
</host>
<host starttime="1793613601" endtime="1793613700"><status state="up" reason="echo-reply" reason_ttl="61"/>
<address addr="10.20.0.5" addrtype="ipv4"/>
<hostnames><hostname name="hist01.plant.example" type="PTR"/></hostnames>
<ports><port protocol="tcp" portid="1433"><state state="open" reason="syn-ack" reason_ttl="125"/><service name="ms-sql-s" product="Microsoft SQL Server 2019" version="15.00.2000" ostype="Windows" method="probed" conf="10"/></port></ports>
<trace port="80" proto="tcp">
<hop ttl="1" ipaddr="192.168.10.254" rtt="0.50"/>
<hop ttl="2" ipaddr="10.0.0.1" rtt="1.20" host="core-rtr.plant.example"/>
<hop ttl="4" ipaddr="10.20.0.5" rtt="2.00" host="hist01.plant.example"/>
</trace>
</host>
<host><status state="down" reason="no-response" reason_ttl="0"/>
<address addr="192.168.10.9" addrtype="ipv4"/>
</host>
<host starttime="1793613601" endtime="1793613602"><status state="up" reason="localhost-response" reason_ttl="0"/>
<address addr="192.168.10.200" addrtype="ipv4"/>
<hostnames></hostnames>
</host>
<runstats><finished time="1793613900" timestr="Mon Nov  2 10:05:00 2026" elapsed="300.00" exit="success"/><hosts up="3" down="254" total="257"/>
</runstats>
</nmaprun>
"#;

    #[test]
    fn reads_a_scan_with_services_os_and_routes() {
        let survey = parse(SCAN);
        assert_eq!(survey.format, Format::NmapXml);
        assert_eq!(survey.run.tool_version.as_deref(), Some("7.94"));
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_613_900.0));
        assert_eq!(
            survey.run.key.as_deref(),
            Some(
                "nmap|Mon Nov 2 10:00:00 2026|nmap -sS -sV -O --traceroute -oA plant \
                 192.168.10.0/24 10.20.0.5"
            )
        );
        assert_eq!(survey.devices.len(), 3);
        assert_eq!(survey.skipped.down, 1);
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);

        let plc = &survey.devices[0];
        assert_eq!(
            plc.addresses,
            vec!["192.168.10.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(plc.macs, vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]);
        assert_eq!(plc.seen, Some((1_793_613_601.0, 1_793_613_660.0)));
        let ports: Vec<(u16, &str, Option<&str>)> = plc
            .services
            .iter()
            .map(|s| (s.port, s.transport.name(), s.name.as_deref()))
            .collect();
        // Closed 443 and open|filtered 161/udp are not services.
        assert_eq!(
            ports,
            vec![
                (80, "tcp", Some("http")),
                (102, "tcp", Some("iso-tsap")),
                (502, "tcp", Some("mbap")),
            ]
        );
        assert!(plc.services[0].confidence > plc.services[2].confidence);
        let claim = |kind: &str| -> Vec<&str> {
            plc.claims
                .iter()
                .filter(|c| c.kind == kind)
                .map(|c| c.value.as_str())
                .collect()
        };
        assert_eq!(claim("hostname"), vec!["plc-line1.plant.example"]);
        assert_eq!(claim("vendor"), vec!["Siemens AG"]);
        assert_eq!(
            claim("os"),
            vec!["Siemens Simatic 300 programmable logic controller"]
        );
        assert_eq!(claim("device-type"), vec!["specialized"]);
        assert_eq!(
            claim("model"),
            vec!["6ES7 315-2EH14-0AB0", "CPU 315-2 PN/DP"]
        );
        assert_eq!(claim("serial"), vec!["S C-C2UR28922012"]);
    }

    #[test]
    fn routes_keep_unanswered_hops_out_and_the_vantage_is_named() {
        let survey = parse(SCAN);
        let historian = &survey.devices[1];
        let hops: Vec<(u8, String)> = historian
            .route
            .iter()
            .map(|h| (h.ttl, h.address.unwrap().to_string()))
            .collect();
        assert_eq!(
            hops,
            vec![
                (1, "192.168.10.254".to_string()),
                (2, "10.0.0.1".to_string()),
                (4, "10.20.0.5".to_string()),
            ]
        );
        assert_eq!(
            historian.route[1].name.as_deref(),
            Some("core-rtr.plant.example")
        );
        assert!(historian
            .claims
            .iter()
            .any(|c| c.kind == "os" && c.value == "Windows"));
        assert_eq!(
            survey.run.vantage,
            vec!["192.168.10.200".parse::<IpAddr>().unwrap()]
        );
        assert!(survey.devices[2].is_vantage);
    }

    #[test]
    fn an_interrupted_scan_keeps_what_it_wrote() {
        let cut = &SCAN[..SCAN
            .find("<host starttime=\"1793613601\" endtime=\"1793613700\">")
            .unwrap()];
        let survey = parse(cut);
        assert_eq!(survey.devices.len(), 1);
        assert!(survey.notes.iter().any(|n| n.contains("interrupted")));
        // Cut in the middle of a tag.
        let ragged = &SCAN[..SCAN.find("portid=\"1433\"").unwrap()];
        let survey = parse(ragged);
        assert_eq!(survey.devices.len(), 2, "the host being read is kept");
    }

    #[test]
    fn masscan_records_for_one_address_become_one_device() {
        let xml = r#"<?xml version="1.0"?>
<nmaprun scanner="masscan" start="1793613600" version="1.0-BETA" xmloutputversion="1.03">
<scaninfo type="syn" protocol="tcp" />
<host endtime="1793613610"><address addr="192.168.10.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="502"><state state="open" reason="syn-ack" reason_ttl="30"/></port></ports></host>
<host endtime="1793613620"><address addr="192.168.10.1" addrtype="ipv4"/><ports><port protocol="tcp" portid="102"><state state="open" reason="syn-ack" reason_ttl="30"/></port></ports></host>
<host endtime="1793613615"><address addr="192.168.10.2" addrtype="ipv4"/><ports><port protocol="tcp" portid="44818"><state state="open" reason="syn-ack" reason_ttl="64"/></port></ports></host>
<runstats><finished time="1793613700" timestr="x" elapsed="100" /><hosts up="3" down="0" total="3" /></runstats>
</nmaprun>"#;
        let survey = read(xml.as_bytes(), Format::MasscanXml, &AtomicU64::new(0)).unwrap();
        assert_eq!(survey.devices.len(), 2);
        let first = &survey.devices[0];
        assert_eq!(
            first.services.iter().map(|s| s.port).collect::<Vec<_>>(),
            vec![502, 102]
        );
        assert_eq!(first.seen, Some((1_793_613_610.0, 1_793_613_620.0)));
    }

    #[test]
    fn other_xml_is_refused() {
        let error = read(
            "<html><body/></html>".as_bytes(),
            Format::NmapXml,
            &AtomicU64::new(0),
        )
        .unwrap_err();
        assert!(error.to_string().contains("no <nmaprun>"), "{error}");
    }
}

/// What is kept of a scan beyond its open ports: script output, every
/// operating-system match, uptime and distance.
#[cfg(test)]
mod scan_detail_tests {
    use super::*;

    const HOST: &str = r#"<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -O -sC 192.168.10.50" start="1793613600" startstr="Mon Nov  2 10:00:00 2026" version="7.94">
<prescript><script id="broadcast-ping" output="not about any host"/></prescript>
<host starttime="1793613601" endtime="1793613660"><status state="up" reason="arp-response"/>
<address addr="192.168.10.50" addrtype="ipv4"/>
<ports>
<port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/><service name="ssh" product="OpenSSH" version="9.3" extrainfo="protocol 2.0" method="probed" conf="10"/><script id="ssh-hostkey" output="&#xa;  256 3b:5e (ECDSA)&#xa;  256 7a:10 (ED25519)"><table><elem key="type">ecdsa-sha2-nistp256</elem></table></script></port>
<port protocol="tcp" portid="443"><state state="closed" reason="reset"/><service name="https" method="table" conf="3"/><script id="ssl-date" output="TLS randomness does not represent time"/></port>
<port protocol="tcp" portid="3389"><state state="open" reason="syn-ack"/><service name="ms-wbt-server" method="table" conf="3"/><script id="http-title" output="Login"><elem key="title">Login</elem></script><script id="empty" output=""/></port>
</ports>
<os>
<osmatch name="Microsoft Windows Server 2019" accuracy="96" line="1"><osclass type="general purpose" vendor="Microsoft" osfamily="Windows" accuracy="96"/></osmatch>
<osmatch name="Microsoft Windows 10 1909 (2004, 20H2)" accuracy="93" line="2"><osclass type="general purpose" vendor="Microsoft" osfamily="Windows" accuracy="93"/></osmatch>
<osmatch name="FreeBSD 13.0-RELEASE" accuracy="87" line="3"><osclass type="firewall" vendor="FreeBSD" osfamily="FreeBSD" accuracy="87"/></osmatch>
</os>
<uptime seconds="432000" lastboot="Wed Oct 28 09:21:49 2026"/>
<distance value="2"/>
<hostscript><script id="smb-os-discovery" output="&#xa;  OS: Windows 10 Enterprise 19045 (Windows 10 Enterprise 6.3)&#xa;  Computer name: HMI-01&#xa;"><elem key="os">Windows 10 Enterprise 19045</elem></script><script id="clock-skew" output="mean: -19m59s"/></hostscript>
</host>
<runstats><finished time="1793613660" exit="success"/></runstats>
</nmaprun>"#;

    fn scripts(list: &[Script]) -> Vec<(&str, &str)> {
        list.iter()
            .map(|script| (script.id.as_str(), script.output.as_str()))
            .collect()
    }

    fn claimed<'d>(device: &'d Device, kind: &str) -> Vec<(&'d str, f64)> {
        device
            .claims
            .iter()
            .filter(|claim| claim.kind == kind)
            .map(|claim| (claim.value.as_str(), claim.confidence))
            .collect()
    }

    #[test]
    fn scripts_stay_with_the_port_they_were_run_against() {
        let survey = read(HOST.as_bytes(), Format::NmapXml, &AtomicU64::new(0)).unwrap();
        assert_eq!(survey.devices.len(), 1);
        let device = &survey.devices[0];
        assert_eq!(device.services.len(), 2, "the closed port is not kept");
        assert_eq!(
            scripts(&device.services[0].scripts),
            [("ssh-hostkey", "  256 3b:5e (ECDSA)\n  256 7a:10 (ED25519)")]
        );
        // A script that printed nothing is not listed.
        assert_eq!(
            scripts(&device.services[1].scripts),
            [("http-title", "Login")]
        );
        // What ran against the host, and nothing from the closed port or
        // from before any host.
        assert_eq!(
            scripts(&device.scripts),
            [
                (
                    "smb-os-discovery",
                    "  OS: Windows 10 Enterprise 19045 (Windows 10 Enterprise 6.3)\n  \
                     Computer name: HMI-01"
                ),
                ("clock-skew", "mean: -19m59s"),
            ]
        );
    }

    #[test]
    fn every_os_match_uptime_and_distance_are_kept() {
        let survey = read(HOST.as_bytes(), Format::NmapXml, &AtomicU64::new(0)).unwrap();
        let device = &survey.devices[0];
        assert_eq!(
            claimed(device, kind::OS_GUESS),
            [
                ("Microsoft Windows Server 2019", 0.96),
                ("Microsoft Windows 10 1909 (2004, 20H2)", 0.93),
                ("FreeBSD 13.0-RELEASE", 0.87),
            ]
        );
        // Said the way the normal output of the same scan says it.
        assert_eq!(
            claimed(device, kind::UPTIME),
            [("5.000 days (since Wed Oct 28 09:21:49 2026)", 0.5)]
        );
        assert_eq!(claimed(device, kind::DISTANCE), [("2 hops", 0.9)]);
        // The type is still the best match's alone.
        assert_eq!(
            claimed(device, kind::DEVICE_TYPE)
                .iter()
                .map(|(value, _)| *value)
                .collect::<Vec<_>>(),
            ["general purpose"]
        );
    }

    #[test]
    fn a_long_script_output_is_cut_and_says_how_long_it_was() {
        let long = "x".repeat(20_000);
        let xml = format!(
            r#"<nmaprun scanner="nmap" args="nmap" start="1"><host><status state="up"/>
<address addr="192.168.10.50" addrtype="ipv4"/>
<ports><port protocol="tcp" portid="80"><state state="open"/><script id="http-enum" output="{long}"/></port></ports>
</host></nmaprun>"#
        );
        let survey = read(xml.as_bytes(), Format::NmapXml, &AtomicU64::new(0)).unwrap();
        let script = &survey.devices[0].services[0].scripts[0];
        assert_eq!(script.output.len(), crate::formats::model::OUTPUT_CAP);
        assert_eq!(script.bytes, 20_000);
    }
}
