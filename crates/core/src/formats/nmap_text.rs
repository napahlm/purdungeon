//! nmap's text outputs: normal (`-oN`, the `.nmap` of `-oA`, or a saved
//! terminal session) and grepable (`-oG`, `.gnmap`), plus masscan's `-oG`,
//! which uses the grepable grammar.
//!
//! Neither says as much as the XML. The grepable output is one line of
//! tab-separated `Key: value` fields per host, and keeps the address, a
//! name, the port list and the operating system when the match was exact.
//! The normal output is what nmap prints for people: a block per host with
//! a port table, script output, the MAC address, operating-system guesses
//! and the traced route. It is read a line at a time; what a line means
//! depends on how it starts and on the block it is in.
//!
//! Both are text, and text gets handled: pasted out of a terminal, a
//! report or a ticket before it is saved again. So neither reader depends
//! on what that loses. Lines pushed in by a shared indentation are read as
//! if they were not (see [`dedent`]), a port table whose padding is gone is
//! read word by word, and grepable fields whose tabs became spaces are
//! told apart by their labels (see [`grepable_fields`]).
//!
//! The dates in the headers are the scanner's local time with no zone (see
//! [`parse_asctime`]), and hosts are not timed one by one, so a device is
//! only known to have been seen between the start of the scan and its end.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::net::IpAddr;

use super::model::{Claim, Device, Hop, Script, Service, Survey, Transport, PROBED_CONFIDENCE};
use super::text::{epoch, is_device_address, non_empty, parse_asctime, parse_ip, parse_mac};
use super::{masscan, nmap_scripts, nmap_xml, Format};
use crate::ingest::evidence::kind;

/// How far a reverse-DNS or user-supplied name can be trusted: the figure
/// the XML reader uses for the same names.
const NAME_CONFIDENCE: f64 = 0.6;

/// An exact operating-system match. As in the XML reader, even that is a
/// guess about the network stack, not a statement by the device.
const OS_CONFIDENCE: f64 = 0.8;

/// The line both outputs open with when nmap writes them to a file:
/// `# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sS 192.168.10.0/24`.
/// masscan imitates it without the command line.
struct Header<'t> {
    version: &'t str,
    /// The start date exactly as printed. The XML output quotes the same
    /// text, which is what lets the files of one run share a key.
    start: &'t str,
    args: Option<&'t str>,
}

/// What follows `# Nmap ` (or `# Masscan `) on a comment line.
fn after_title<'t>(line: &'t str, title: &str) -> Option<&'t str> {
    line.strip_prefix("# ")?
        .strip_prefix(title)?
        .strip_prefix(' ')
}

impl<'t> Header<'t> {
    fn read(line: &'t str, title: &str) -> Option<Self> {
        let (version, rest) = after_title(line, title)?.split_once(" scan initiated ")?;
        let (start, args) = match rest.split_once(" as: ") {
            Some((start, args)) => (start, Some(args)),
            None => (rest, None),
        };
        Some(Self {
            version,
            start,
            args,
        })
    }
}

/// Whether a line of grepable output has a `Host:` field. nmap puts it
/// first; masscan puts a `Timestamp:` before it.
fn has_host_field(line: &str) -> bool {
    grepable_fields(line).iter().any(|(key, _)| *key == "Host")
}

/// The text with the indentation its lines share taken off. Output pasted
/// out of a report, a ticket or a chat arrives with every line pushed in by
/// the same amount, and everything below reads a line by how it starts.
/// The first line is left out of the count: the caller may already have
/// trimmed it.
fn dedent(text: &str) -> Cow<'_, str> {
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t']).len();
    let shared = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .skip(1)
        .map(indent)
        .min()
        .unwrap_or(0);
    if shared == 0 {
        return Cow::Borrowed(text);
    }
    let mut out = String::with_capacity(text.len());
    for line in text.lines() {
        out.push_str(&line[indent(line).min(shared)..]);
        out.push('\n');
    }
    Cow::Owned(out)
}

/// Which of the text outputs `text` is, if any.
///
/// A file nmap wrote opens with its header, and then the first host line
/// tells the two outputs apart. When the scan found no host at all the
/// content is the same for both and the extension decides. Output copied
/// from a terminal has no header: it opens with `Starting Nmap`, or, when
/// only part of it was copied, at least has a host's report line.
pub fn sniff(text: &str, extension: Option<&str>) -> Option<Format> {
    let text = &*dedent(text);
    let first = text.lines().next().unwrap_or_default();
    if first.starts_with("# Masscan") {
        let mut records = text
            .lines()
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'));
        let grepable = match records.next() {
            Some(record) => has_host_field(record),
            // A scan that found nothing is its header and nothing else.
            None => Header::read(first, "Masscan").is_some(),
        };
        return grepable.then_some(Format::MasscanGrepable);
    }
    let has_hosts = text.lines().any(|line| line.starts_with("Host: "));
    let has_reports = text
        .lines()
        .any(|line| line.starts_with("Nmap scan report for "));
    if Header::read(first, "Nmap").is_some() {
        let grepable = has_hosts || (!has_reports && extension == Some("gnmap"));
        return Some(if grepable {
            Format::NmapGrepable
        } else {
            Format::NmapNormal
        });
    }
    let from_terminal = has_reports
        || text
            .lines()
            .any(|line| line.starts_with("Starting Nmap ") && line.contains(" at "));
    from_terminal.then_some(Format::NmapNormal)
}

/// What both readers keep while they go through a file.
struct Roster {
    survey: Survey,
    /// Address to index in `survey.devices`: the grepable output spends two
    /// lines on a host and masscan one on every open port, and they must
    /// come out as one device.
    index: HashMap<IpAddr, usize>,
    /// Addresses the file reports as down or never probed, and addresses no
    /// device can have. A set, so that each counts once however many lines
    /// mention it.
    down: HashSet<IpAddr>,
    /// The tool's name as its header spells it: `Nmap` or `Masscan`.
    title: &'static str,
    /// The start date as the header prints it, for the run key.
    start_text: Option<String>,
    /// The file opens with a `scan initiated` header ...
    headed: bool,
    /// ... and ends with the `done at` line of a scan that ran to its end.
    closed: bool,
    /// When the scan whose terminal output is being read says it started.
    session_start: Option<f64>,
}

impl Roster {
    fn new(format: Format) -> Self {
        Self {
            survey: Survey::new(format),
            index: HashMap::new(),
            down: HashSet::new(),
            title: if format == Format::MasscanGrepable {
                "Masscan"
            } else {
                "Nmap"
            },
            start_text: None,
            headed: false,
            closed: false,
            session_start: None,
        }
    }

    /// The device at `address`, added if the file has not mentioned it yet.
    fn device(&mut self, address: IpAddr) -> &mut Device {
        let at = *self.index.entry(address).or_insert_with(|| {
            self.survey.devices.push(Device::at(address));
            self.survey.devices.len() - 1
        });
        &mut self.survey.devices[at]
    }

    /// A `#` line. Two of them matter: the header, and the line a finished
    /// scan closes with, `# Nmap done at <date> -- 256 IP addresses ...`.
    fn on_comment(&mut self, line: &str) {
        let run = &mut self.survey.run;
        if let Some(header) = Header::read(line, self.title) {
            // A second header is another scan appended to the same file
            // (`--append-output`); the first one describes the run.
            if self.headed {
                return;
            }
            self.headed = true;
            run.tool_version = non_empty(header.version);
            run.args = header.args.and_then(non_empty);
            run.started = parse_asctime(header.start);
            self.start_text = Some(header.start.to_string());
        } else if let Some(rest) =
            after_title(line, self.title).and_then(|rest| rest.strip_prefix("done at "))
        {
            self.closed = true;
            let date = rest.split(" -- ").next().unwrap_or(rest);
            run.finished = parse_asctime(date);
        }
    }

    fn finish(mut self) -> Survey {
        let tool = self.survey.format.tool();
        self.survey.skipped.down = self
            .down
            .iter()
            .filter(|address| !self.index.contains_key(address))
            .count();
        if self.headed && !self.closed {
            self.survey.notes.push(format!(
                "The file ends before the scan does ({tool} was interrupted); what it had written is kept."
            ));
        }
        let run = &mut self.survey.run;
        // Only nmap records its command line, so only nmap gets a key.
        if let (Some(start), Some(args)) = (self.start_text.as_deref(), run.args.as_deref()) {
            run.key = Some(nmap_xml::run_key(tool, start, args));
        }
        // masscan times every answer in real epoch seconds, which bounds
        // the run better than the dates of its header.
        if let Some((first, last)) = masscan::span(&self.survey.devices) {
            run.started = Some(first);
            run.finished = Some(last);
        }
        run.vantage = self
            .survey
            .devices
            .iter()
            .filter(|device| device.is_vantage)
            .filter_map(|device| device.addresses.first().copied())
            .collect();
        // The scan's own time bounds every device the file does not time.
        let bounds = run
            .started
            .map(|from| (from, run.finished.unwrap_or(from).max(from)));
        for device in &mut self.survey.devices {
            if device.seen.is_none() {
                device.seen = bounds;
            }
        }
        self.survey
    }
}

/// A service name as the text outputs print it: `unknown` stands for no
/// name, a trailing `?` marks a name nmap could not confirm, and the
/// grepable output writes `ssl|http` because `/` separates its fields.
fn service_name(cell: &str) -> Option<String> {
    let name = cell.trim().trim_end_matches('?').replace('|', "/");
    (!name.is_empty() && name != "unknown").then_some(name)
}

/// The value of a grepable `Host:` field, `192.168.10.1 (plc-line1.plant.example)`:
/// the address, and the name when the parentheses are not empty.
fn grepable_host(value: &str) -> Option<(IpAddr, Option<&str>)> {
    let (address, name) = value.split_once(' ').unwrap_or((value, ""));
    let name = name.trim();
    let name = name.strip_prefix('(').unwrap_or(name);
    let name = name.strip_suffix(')').unwrap_or(name).trim();
    Some((parse_ip(address)?, (!name.is_empty()).then_some(name)))
}

/// Whether `text` opens a port entry: a port number, a slash and a state.
fn starts_port_entry(text: &str) -> bool {
    let mut fields = text.split('/');
    let port = fields.next().unwrap_or_default();
    let state = fields.next().unwrap_or_default();
    !port.is_empty()
        && port.bytes().all(|b| b.is_ascii_digit())
        && !state.is_empty()
        && state.bytes().all(|b| b.is_ascii_lowercase() || b == b'|')
}

/// The entries of a `Ports:` field. They are separated by `, `, but so are
/// the words of some version strings (`Apache httpd ((Debian), mod_ssl)`),
/// so the field is only cut where a new entry begins.
fn port_entries(value: &str) -> Vec<&str> {
    let mut entries = Vec::new();
    let mut start = 0;
    for (at, separator) in value.match_indices(", ") {
        let next = at + separator.len();
        if starts_port_entry(&value[next..]) {
            entries.push(&value[start..at]);
            start = next;
        }
    }
    entries.push(&value[start..]);
    entries
}

/// One entry of a `Ports:` field, `port/state/protocol/owner/service/rpcinfo/version/`,
/// if the port is open: `80/open/tcp//http//Siemens Simatic S7 httpd/`.
/// masscan leaves the last slash out. A version means nmap talked to the
/// service; without one the name is a lookup by port number. nmap writes
/// `|` for every `/` in a version, which cannot be undone: the text may
/// have had a `|` of its own.
fn grepable_service(entry: &str) -> Option<Service> {
    let mut fields = entry.trim().splitn(7, '/');
    let port = fields.next()?.parse::<u16>().ok().filter(|p| *p != 0)?;
    let state = fields.next()?;
    let transport = Transport::parse(fields.next()?)?;
    if state != "open" {
        return None;
    }
    let _owner = fields.next();
    let mut service = Service::open(port, transport);
    service.name = fields.next().and_then(service_name);
    let _rpc_info = fields.next();
    let version = fields.next().unwrap_or_default();
    if let Some(version) = non_empty(version.strip_suffix('/').unwrap_or(version)) {
        service.product = Some(version);
        service.confidence = PROBED_CONFIDENCE;
    }
    Some(service)
}

/// The record masscan writes for a banner, in place of a `Ports:` field:
/// `Host: 192.168.10.1 ()\tPort: 80\tService: http\tBanner: Server: nginx`.
/// It does not say which transport the port is on; masscan grabs nearly
/// all of its banners over TCP, so that is assumed unless the file has
/// already listed the port as something else.
fn grepable_banner(device: &mut Device, port: &str, label: &str, banner: &str) {
    let Some(port) = port.parse::<u16>().ok().filter(|p| *p != 0) else {
        return;
    };
    let transport = device
        .services
        .iter()
        .find(|service| service.port == port)
        .map_or(Transport::Tcp, |service| service.transport);
    let mut service = Service::open(port, transport);
    masscan::describe(&mut service, label, banner);
    device.add_service(service);
}

/// The fields a line of grepable output is made of, as nmap and masscan
/// label them.
const GREPABLE_LABELS: &[&str] = &[
    "Timestamp",
    "Host",
    "Status",
    "Ports",
    "Protocols",
    "Ignored State",
    "OS",
    "Seq Index",
    "IP ID Seq",
    "Port",
    "Service",
    "Banner",
];

/// The `Key: value` fields of a line of grepable output.
///
/// The tools separate them with tabs. A line that has been through a
/// terminal's clipboard or an editor that turns tabs into spaces has none
/// left, and split on tabs it would be one field: a host named after the
/// whole rest of the line, with no ports. So without tabs a field ends
/// where the next of the tools' own labels begins. A banner is the last
/// field and is free text (an HTTP banner has a `Host:` of its own), so
/// nothing is looked for after it.
fn grepable_fields(line: &str) -> Vec<(&str, &str)> {
    if line.contains('\t') {
        return line
            .split('\t')
            .filter_map(|field| field.split_once(':'))
            .map(|(key, value)| (key.trim(), value.trim()))
            .collect();
    }
    let mut starts: Vec<(usize, &str)> = Vec::new();
    for label in GREPABLE_LABELS {
        for (at, _) in line.match_indices(label) {
            let after = &line[at + label.len()..];
            let begins = at == 0 || line[..at].ends_with(' ');
            if begins && (after.starts_with(": ") || after == ":") {
                starts.push((at, label));
            }
        }
    }
    starts.sort_unstable();
    if let Some(banner) = starts.iter().position(|(_, label)| *label == "Banner") {
        starts.truncate(banner + 1);
    }
    let mut fields = Vec::with_capacity(starts.len());
    for (i, (at, label)) in starts.iter().enumerate() {
        let end = starts.get(i + 1).map_or(line.len(), |(next, _)| *next);
        fields.push((*label, line[at + label.len() + 1..end].trim()));
    }
    fields
}

/// One host line of grepable output. `false` when the line is not one.
fn grepable_line(roster: &mut Roster, line: &str) -> bool {
    let fields = grepable_fields(line);
    let field = |key: &str| fields.iter().find(|(k, _)| *k == key).map(|(_, v)| *v);
    let Some((address, name)) = field("Host").and_then(grepable_host) else {
        return false;
    };
    // `Down`, or the `Unknown` of a list scan (`-sL`), which probes nothing.
    let up = field("Status").is_none_or(|status| status.eq_ignore_ascii_case("up"));
    if !up || !is_device_address(address) {
        roster.down.insert(address);
        return true;
    }
    let device = roster.device(address);
    if let Some(name) = name {
        device.claim(Claim::new(kind::HOSTNAME, name, NAME_CONFIDENCE));
    }
    let entries = field("Ports").map_or_default(port_entries);
    for service in entries.into_iter().filter_map(grepable_service) {
        device.add_service(service);
    }
    // Only exact matches are printed here, joined with `|` when several
    // fingerprints fit equally well; the first is as good as any.
    if let Some(all) = field("OS") {
        if let Some(os) = all.split('|').next() {
            device.claim(Claim::new(kind::OS, os.trim(), 0.6));
        }
        for os in all.split('|') {
            device.claim(nmap_scripts::os_guess(os, 100.0));
        }
    }
    if let Some(at) = field("Timestamp").and_then(|t| t.parse::<u64>().ok()) {
        if at > 0 {
            masscan::seen_at(device, at as f64);
        }
    }
    if let (Some(port), Some(banner)) = (field("Port"), field("Banner")) {
        grepable_banner(device, port, field("Service").unwrap_or_default(), banner);
    }
    true
}

/// Read nmap's or masscan's grepable output.
pub fn read_grepable(text: &str, format: Format) -> Survey {
    let mut roster = Roster::new(format);
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('#') {
            roster.on_comment(line);
        } else if !grepable_line(&mut roster, line) {
            roster.survey.skipped.unreadable += 1;
        }
    }
    roster.finish()
}

/// The cells of a port-table row that are kept.
#[derive(Default)]
struct Cells<'r> {
    state: &'r str,
    service: &'r str,
    version: Option<String>,
}

/// Where the columns of a host's port table start, as byte offsets into
/// its rows, each with the name its header gives it.
///
/// nmap pads every column to its widest cell plus one space, the header
/// included, so the header line places the cells of every row. Splitting a
/// row on spaces instead would not do: with `--reason` the REASON cell is
/// several words (`syn-ack ttl 64`), and nothing else says where it ends
/// and the version begins.
struct Columns<'t>(Vec<(&'t str, usize)>);

impl<'t> Columns<'t> {
    /// Read the header: `PORT    STATE SERVICE  REASON         VERSION`.
    fn read(header: &'t str) -> Self {
        let mut columns = Vec::new();
        let mut offset = 0;
        for word in header.split(' ') {
            if !word.is_empty() {
                columns.push((word, offset));
            }
            offset += word.len() + 1;
        }
        Self(columns)
    }

    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(column, _)| *column == name)
    }

    /// Cut `row` at the column offsets. `None` when the row does not sit
    /// under the header: its padding was lost on the way here.
    fn cells<'r>(&self, row: &'r str) -> Option<Cells<'r>> {
        let mut cells = Cells::default();
        for (i, (name, start)) in self.0.iter().enumerate() {
            // A row is not padded beyond its last cell.
            if *start >= row.len() {
                break;
            }
            // The padding puts a space before every cell but the first.
            if *start > 0 && row.as_bytes()[*start - 1] != b' ' {
                return None;
            }
            let end = match self.0.get(i + 1) {
                Some((_, next)) => (*next).min(row.len()),
                None => row.len(),
            };
            let cell = row.get(*start..end)?.trim();
            match *name {
                "STATE" => cells.state = cell,
                "SERVICE" => cells.service = cell,
                "VERSION" => cells.version = non_empty(cell),
                _ => {}
            }
        }
        Some(cells)
    }
}

/// A row whose padding is gone - a terminal session pasted through
/// something that collapses spaces - read word by word. The reason, when
/// the header has that column, is taken to be one word or `word ttl N`.
/// Without any header the usual `PORT STATE SERVICE VERSION` is assumed.
fn loose_cells<'r>(row: &'r str, columns: Option<&Columns<'_>>) -> Cells<'r> {
    let mut words = row.split_whitespace().skip(1);
    let state = words.next().unwrap_or_default();
    let service = words.next().unwrap_or_default();
    let mut rest: Vec<&str> = words.collect();
    if columns.is_some_and(|c| c.has("REASON")) {
        let reason = if rest.get(1) == Some(&"ttl") { 3 } else { 1 };
        rest.drain(..reason.min(rest.len()));
    }
    let version = if columns.is_none_or(|c| c.has("VERSION")) {
        non_empty(&rest.join(" "))
    } else {
        None
    };
    Cells {
        state,
        service,
        version,
    }
}

/// The first cell of a port-table row: `102/tcp`.
fn port_cell(cell: &str) -> Option<(u16, Transport)> {
    let (port, transport) = cell.split_once('/')?;
    let port = port.parse::<u16>().ok().filter(|p| *p != 0)?;
    Some((port, Transport::parse(transport)?))
}

/// The host being read, from its `Nmap scan report for` line to the next.
struct HostDraft<'t> {
    device: Device,
    /// `Host is up` was printed. A list scan (`-sL`) reports every address
    /// it was given, probed or not, and prints no such line.
    up: bool,
    /// The columns of this host's port table, once its header has passed.
    columns: Option<Columns<'t>>,
    /// The script whose output is being collected: its id and the text so
    /// far.
    script: Option<(String, String)>,
    /// What the scripts being read were run against.
    scripts_of: ScriptsOf,
    /// Inside the `TRACEROUTE` table, which runs to the next empty line.
    in_trace: bool,
}

/// What a script's output belongs to: nmap prints a script under the row
/// of the port it was run against, and the host's own after `Host script
/// results:`.
#[derive(Clone, Copy)]
enum ScriptsOf {
    Host,
    /// The open port whose row came last.
    Port(u16, Transport),
    /// A port that is not kept (closed, filtered). What ran against it is
    /// not kept either, as in the XML, where it goes with its `<port>`.
    DroppedPort,
}

/// The target of a report line, `NAME (ADDR)` or `ADDR`.
fn report_target(target: &str) -> Option<(IpAddr, Option<&str>)> {
    let target = target.trim();
    let named = target
        .strip_suffix(')')
        .and_then(|target| target.rsplit_once(" ("));
    if let Some((name, address)) = named {
        if let Some(address) = parse_ip(address) {
            let name = name.trim();
            return Some((address, (!name.is_empty()).then_some(name)));
        }
    }
    parse_ip(target).map(|address| (address, None))
}

/// Start on the host a report line names. `target` is what follows `Nmap
/// scan report for `, which for a host that did not answer ends in
/// `[host down]` (with `--reason`, `[host down, received no-response]`).
fn begin_host<'t>(roster: &mut Roster, target: &str) -> Option<HostDraft<'t>> {
    let (target, down) = match target.find(" [host down") {
        Some(at) => (&target[..at], true),
        None => (target, false),
    };
    let Some((address, name)) = report_target(target) else {
        roster.survey.skipped.unreadable += 1;
        return None;
    };
    // A scan of the scanner's own loopback describes nothing on the
    // network; like the XML reader, count it with the hosts not found.
    if down || !is_device_address(address) {
        roster.down.insert(address);
        return None;
    }
    let mut device = Device::at(address);
    if let Some(name) = name {
        device.claim(Claim::new(kind::HOSTNAME, name, NAME_CONFIDENCE));
    }
    Some(HostDraft {
        device,
        up: false,
        columns: None,
        script: None,
        scripts_of: ScriptsOf::Host,
        in_trace: false,
    })
}

fn finish_host(roster: &mut Roster, host: Option<HostDraft<'_>>) {
    let Some(mut draft) = host else {
        return;
    };
    close_script(&mut draft);
    let Some(&address) = draft.device.addresses.first() else {
        return;
    };
    // An open port or a MAC address is an answer too, should the status
    // line be missing from text that was copied in part.
    let answered = draft.up || !draft.device.services.is_empty() || !draft.device.macs.is_empty();
    if answered {
        // A file may hold more than one block for a host: a terminal session
        // with two scans in it, or a file written with `--append-output`.
        roster.device(address).absorb(draft.device);
    } else {
        roster.down.insert(address);
    }
}

/// Hand a collected script to the mapping the XML reader uses, and keep
/// what it printed with the port it was run against, or with the host.
fn close_script(draft: &mut HostDraft<'_>) {
    let Some((id, output)) = draft.script.take() else {
        return;
    };
    nmap_scripts::apply(&mut draft.device, &id, &output);
    let Some(script) = Script::new(&id, &output) else {
        return;
    };
    match draft.scripts_of {
        ScriptsOf::Host => draft.device.add_script(script),
        ScriptsOf::Port(port, transport) => {
            let services = &mut draft.device.services;
            if let Some(service) = services
                .iter_mut()
                .find(|service| service.port == port && service.transport == transport)
            {
                service.add_script(script);
            }
        }
        ScriptsOf::DroppedPort => {}
    }
}

/// One line of script output, under a port or under `Host script results:`.
///
/// nmap prints a script as `| id: first line`, then `| line` for each
/// further line of its output, and marks the last with `|_` - a script of
/// one line is `|_id: line`. The gutter is two characters wide and what
/// follows is the script's output untouched, so a line cannot be told from
/// the start of another script by its looks: a script ends at its `|_`
/// line, and the next `|` line starts a new one. Joined with newlines the
/// text is what the XML carries in `output`.
fn script_line(draft: &mut HostDraft<'_>, line: &str) {
    let content = line.get(2..).unwrap_or_default();
    if let Some((_, output)) = draft.script.as_mut() {
        output.push('\n');
        output.push_str(content);
    } else {
        let (id, first) = content.split_once(':').unwrap_or((content, ""));
        let first = first.strip_prefix(' ').unwrap_or(first);
        draft.script = Some((id.trim().to_string(), first.to_string()));
    }
    if line.starts_with("|_") {
        close_script(draft);
    }
}

/// A row of the port table: `102/tcp open  iso-tsap Siemens S7 PLC`. `false`
/// when the line is not one. Only open ports are kept; a version means nmap
/// talked to the service, and without one the name is a lookup by number.
fn port_line(draft: &mut HostDraft<'_>, line: &str) -> bool {
    let Some((port, transport)) = line.split_whitespace().next().and_then(port_cell) else {
        return false;
    };
    let columns = draft.columns.as_ref();
    let cells = columns
        .and_then(|columns| columns.cells(line))
        .unwrap_or_else(|| loose_cells(line, columns));
    draft.scripts_of = ScriptsOf::DroppedPort;
    if cells.state == "open" {
        let mut service = Service::open(port, transport);
        service.name = service_name(cells.service);
        if cells.version.is_some() {
            service.product = cells.version;
            service.confidence = PROBED_CONFIDENCE;
        }
        draft.device.add_service(service);
        draft.scripts_of = ScriptsOf::Port(port, transport);
    }
    true
}

/// `00:1B:1B:44:55:66 (Siemens AG)`, printed when the host is on the
/// scanner's own segment. The vendor is from nmap's table of prefixes,
/// which is larger than the bundled one.
fn mac_address(device: &mut Device, value: &str) {
    let (mac, vendor) = value.split_once(' ').unwrap_or((value, ""));
    let Some(mac) = parse_mac(mac) else {
        return;
    };
    device.add_mac(mac);
    let vendor = vendor
        .trim()
        .strip_prefix('(')
        .and_then(|vendor| vendor.strip_suffix(')'))
        .unwrap_or_default();
    if !vendor.eq_ignore_ascii_case("unknown") {
        device.claim(Claim::new(kind::VENDOR, vendor, 0.7));
    }
}

/// The guesses of `Microsoft Windows Server 2019 (96%), Microsoft Windows 10
/// 1909 (93%)`, each with its accuracy, best first as nmap lists them. A
/// name may have parentheses and commas of its own, so each guess is found
/// by the percentage it ends with.
fn rated_guesses(guesses: &str) -> Vec<(&str, f64)> {
    let mut found = Vec::new();
    let mut rest = guesses;
    while let Some(end) = rest.find("%)") {
        let guess = &rest[..end];
        let rated = guess.rfind(" (").and_then(|open| {
            let accuracy = guess[open + 2..].parse::<u8>().ok()?;
            Some((guess[..open].trim(), f64::from(accuracy)))
        });
        found.extend(rated);
        rest = rest[end + 2..].trim_start_matches([',', ' ']);
    }
    found
}

/// `Service Info: Host: HIST01; OS: Windows; Device: specialized; CPE: ...`:
/// what the open services said of the machine behind them, the facts the
/// XML carries as attributes of each `<service>`. When ports disagreed the
/// keys are plural and the values a list (`OSs: Linux, Windows`).
fn service_info(device: &mut Device, items: &str) {
    for item in items.split(';') {
        let Some((key, values)) = item.split_once(':') else {
            continue;
        };
        let (what, confidence) = match key.trim() {
            "Host" | "Hosts" => (kind::HOSTNAME, 0.7),
            "OS" | "OSs" => (kind::OS, 0.5),
            "Device" | "Devices" => (kind::DEVICE_TYPE, 0.6),
            _ => continue,
        };
        for value in values.split(',') {
            device.claim(Claim::new(what, value.trim(), confidence));
        }
    }
}

/// One of the `Key: value` lines nmap prints under a host's port table.
fn fact_line(device: &mut Device, line: &str) {
    let Some((key, value)) = line.split_once(": ") else {
        return;
    };
    let value = value.trim();
    match key {
        "MAC Address" => mac_address(device, value),
        "Device type" => {
            for device_type in value.split('|') {
                device.claim(Claim::new(kind::DEVICE_TYPE, device_type.trim(), 0.6));
            }
        }
        // Every fingerprint that matched exactly, comma-separated.
        "OS details" => {
            let first = value.split(", ").next().unwrap_or(value);
            device.claim(Claim::new(kind::OS, first, OS_CONFIDENCE));
            for exact in value.split(", ") {
                device.claim(nmap_scripts::os_guess(exact, 100.0));
            }
        }
        "Aggressive OS guesses" => {
            let guesses = rated_guesses(value);
            if let Some((name, accuracy)) = guesses.first() {
                let confidence = (OS_CONFIDENCE * accuracy / 100.0).clamp(0.0, OS_CONFIDENCE);
                device.claim(Claim::new(kind::OS, *name, confidence));
            }
            for (name, accuracy) in guesses {
                device.claim(nmap_scripts::os_guess(name, accuracy));
            }
        }
        "Service Info" => service_info(device, value),
        "Uptime guess" => device.claim(nmap_scripts::uptime(value)),
        // `1 hop`, `3 hops`.
        "Network Distance" => {
            let hops = value.split_whitespace().next().and_then(|n| n.parse().ok());
            if let Some(hops) = hops {
                device.claim(nmap_scripts::distance(hops));
            }
        }
        _ => {}
    }
}

/// `-   Hops 1-2 are the same as for 10.20.0.6` (or `Hop 1 is the same as
/// for ...`): the first and last shared hop, and the host they were
/// printed under.
fn shared_hops(line: &str) -> Option<(u8, u8, IpAddr)> {
    let mut words = line.split_whitespace().skip(2);
    let range = words.next()?;
    let (first, last) = range.split_once('-').unwrap_or((range, range));
    let host = parse_ip(words.last()?)?;
    Some((first.parse().ok()?, last.parse().ok()?, host))
}

/// A row of the `TRACEROUTE` table: `1   0.50 ms 192.168.10.254`, or with a
/// name `2   1.20 ms core-rtr.plant.example (10.0.0.1)`. A hop that did
/// not answer is `3   ...` and is left out, as the XML leaves it out.
fn hop_line(roster: &Roster, device: &mut Device, line: &str) {
    let mut words = line.split_whitespace();
    let Some(first) = words.next() else {
        return;
    };
    if first == "-" {
        // nmap prints the start of a route it has already printed for an
        // earlier host only once; copy it from there.
        let earlier = shared_hops(line).and_then(|(first, last, host)| {
            let at = *roster.index.get(&host)?;
            Some((first..=last, &roster.survey.devices[at].route))
        });
        if let Some((shared, route)) = earlier {
            let hops = route.iter().filter(|hop| shared.contains(&hop.ttl));
            device.route.extend(hops.cloned());
        }
        return;
    }
    // Anything else that does not start with a number is the table's
    // `HOP RTT ADDRESS` header.
    let Ok(ttl) = first.parse::<u8>() else {
        return;
    };
    let rest: Vec<&str> = words.collect();
    let (rtt_ms, target) = match rest.as_slice() {
        [rtt, "ms", target @ ..] => {
            let rtt = rtt.parse::<f64>().ok().filter(|ms| ms.is_finite());
            (rtt, target)
        }
        // No round-trip time was measured for this hop.
        ["--", target @ ..] => (None, target),
        _ => return,
    };
    let (name, address) = match target {
        [address] => (None, parse_ip(address)),
        [name, address] => (Some((*name).to_string()), parse_ip(address)),
        _ => return,
    };
    if address.is_some() {
        device.route.push(Hop {
            ttl,
            address,
            name,
            rtt_ms,
        });
    }
}

/// A line inside a host's block.
fn host_line<'t>(roster: &Roster, draft: &mut HostDraft<'t>, line: &'t str) {
    if line.starts_with('|') {
        script_line(draft, line);
        return;
    }
    // A script whose `|_` line is missing still ends where its block does.
    close_script(draft);
    if line.trim().is_empty() {
        draft.in_trace = false;
    } else if draft.in_trace {
        hop_line(roster, &mut draft.device, line);
    } else if line.starts_with("Host is up") {
        draft.up = true;
        // With `--reason`: nmap answers for its own address without
        // sending a packet, which gives the scanner away.
        draft.device.is_vantage |= line.contains("localhost-response");
    } else if let Some(record) = line.strip_prefix("rDNS record for ") {
        // Printed when the host was given by a name that is not the one
        // its address resolves back to.
        if let Some((_, name)) = record.split_once(": ") {
            let claim = Claim::new(kind::HOSTNAME, name.trim(), NAME_CONFIDENCE);
            draft.device.claim(claim);
        }
    } else if line.starts_with("PORT ") {
        draft.columns = Some(Columns::read(line));
    } else if line.starts_with("TRACEROUTE") {
        draft.in_trace = true;
    } else if line.starts_with("Host script results:") {
        // What follows was run against the host, not the last port.
        draft.scripts_of = ScriptsOf::Host;
    } else if !port_line(draft, line) {
        fact_line(&mut draft.device, line);
    }
}

/// `2026-11-02 10:00 CET`, the date of a terminal's `Starting Nmap` line.
/// The zone is an abbreviation on some systems and an offset (`+0100`) on
/// others. It is left out either way and the time read as UTC, so that it
/// agrees with the header dates in the files of the same scan, which have
/// no zone to go by.
fn terminal_date(text: &str) -> Option<f64> {
    let mut words = text.split_whitespace();
    let mut date = words.next()?.split('-').map(str::parse::<i64>);
    let mut clock = words.next()?.split(':').map(str::parse::<i64>);
    epoch(
        date.next()?.ok()?,
        date.next()?.ok()?,
        date.next()?.ok()?,
        clock.next()?.ok()?,
        clock.next()?.ok()?,
        clock.next().and_then(Result::ok).unwrap_or(0),
    )
}

/// What a terminal shows where a file has its header:
/// `Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET`.
/// `banner` is what follows `Starting Nmap `. There is no command line in
/// it, so such a scan has no key.
///
/// A saved session may hold several scans. The first describes the run,
/// and the run lasts from the start of the first to the end of the last.
fn terminal_start(roster: &mut Roster, banner: &str) {
    let run = &mut roster.survey.run;
    if run.tool_version.is_none() {
        run.tool_version = banner.split_whitespace().next().map(str::to_string);
    }
    roster.session_start = banner
        .rsplit_once(" at ")
        .and_then(|(_, date)| terminal_date(date));
    if run.started.is_none() {
        run.started = roster.session_start;
    }
}

/// The line a scan ends with on a terminal, `Nmap done: 257 IP addresses
/// (3 hosts up) scanned in 300.00 seconds`. `summary` is what follows
/// `Nmap done: `. It gives no date, but the time taken places the end.
fn terminal_done(roster: &mut Roster, summary: &str) {
    let elapsed = summary
        .rsplit_once(" scanned in ")
        .and_then(|(_, time)| time.split_whitespace().next()?.parse::<f64>().ok())
        .filter(|seconds| seconds.is_finite() && *seconds >= 0.0);
    if let (Some(start), Some(elapsed)) = (roster.session_start.take(), elapsed) {
        let end = start + elapsed;
        let run = &mut roster.survey.run;
        run.finished = Some(run.finished.map_or(end, |known| known.max(end)));
    }
}

/// Read nmap's normal output, from a file or copied off a terminal.
pub fn read_normal(text: &str) -> Survey {
    let text = &*dedent(text);
    let mut roster = Roster::new(Format::NmapNormal);
    let mut host: Option<HostDraft<'_>> = None;
    for line in text.lines() {
        let line = line.trim_end();
        if let Some(target) = line.strip_prefix("Nmap scan report for ") {
            finish_host(&mut roster, host.take());
            host = begin_host(&mut roster, target);
        } else if line.starts_with('#') {
            roster.on_comment(line);
        } else if let Some(banner) = line.strip_prefix("Starting Nmap ") {
            finish_host(&mut roster, host.take());
            terminal_start(&mut roster, banner);
        } else if let Some(summary) = line.strip_prefix("Nmap done: ") {
            finish_host(&mut roster, host.take());
            terminal_done(&mut roster, summary);
        } else if line.starts_with("Pre-scan script results:")
            || line.starts_with("Post-scan script results:")
        {
            // These scripts describe the network, not the host whose block
            // came before them.
            finish_host(&mut roster, host.take());
        } else if let Some(draft) = host.as_mut() {
            host_line(&roster, draft, line);
        }
    }
    finish_host(&mut roster, host.take());
    roster.finish()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::model::{Run, LOOKUP_CONFIDENCE};

    fn ip(text: &str) -> IpAddr {
        text.parse().unwrap()
    }

    /// The values a device claims for `kind`, in the order they were read.
    fn claims<'d>(device: &'d Device, kind: &str) -> Vec<&'d str> {
        device
            .claims
            .iter()
            .filter(|c| c.kind == kind)
            .map(|c| c.value.as_str())
            .collect()
    }

    fn confidence(device: &Device, kind: &str, value: &str) -> Option<f64> {
        device
            .claims
            .iter()
            .find(|c| c.kind == kind && c.value == value)
            .map(|c| c.confidence)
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

    fn hops(device: &Device) -> Vec<(u8, String)> {
        device
            .route
            .iter()
            .map(|hop| (hop.ttl, hop.address.unwrap().to_string()))
            .collect()
    }

    const ARGS: &str = "nmap -sS -sV -O --traceroute -oA plant 192.168.10.0/24 10.20.0.5";

    /// The `.nmap` file of the run whose `.xml` the XML reader's tests read.
    const NORMAL: &str = r"# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sS -sV -O --traceroute -oA plant 192.168.10.0/24 10.20.0.5
Nmap scan report for plc-line1.plant.example (192.168.10.1)
Host is up (0.00040s latency).
Not shown: 997 closed tcp ports (reset)
PORT    STATE SERVICE  VERSION
80/tcp  open  http     Siemens Simatic S7 httpd
102/tcp open  iso-tsap Siemens S7 PLC
| s7-info:
|   Module: 6ES7 315-2EH14-0AB0
|   Module Type: CPU 315-2 PN/DP
|_  Serial Number: S C-C2UR28922012
502/tcp open  mbap
MAC Address: 00:1B:1B:44:55:66 (Siemens AG)
Device type: specialized
Running: Siemens embedded
OS details: Siemens Simatic 300 programmable logic controller
Network Distance: 1 hop

Nmap scan report for hist01.plant.example (10.20.0.5)
Host is up (0.0020s latency).
PORT     STATE SERVICE  VERSION
1433/tcp open  ms-sql-s Microsoft SQL Server 2019 15.00.2000
Aggressive OS guesses: Microsoft Windows Server 2019 (96%), Microsoft Windows 10 1909 (93%)
Service Info: OS: Windows; CPE: cpe:/o:microsoft:windows

Host script results:
| nbstat: NetBIOS name: HIST01, NetBIOS user: <unknown>, NetBIOS MAC: 00:0c:29:aa:bb:cc (VMware)
|_  ...

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
1   0.50 ms 192.168.10.254
2   1.20 ms core-rtr.plant.example (10.0.0.1)
3   ...
4   2.00 ms hist01.plant.example (10.20.0.5)

Nmap scan report for 192.168.10.9 [host down]
# Nmap done at Mon Nov  2 10:05:00 2026 -- 257 IP addresses (3 hosts up) scanned in 300.00 seconds
";

    const GREPABLE: &str = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sS -sV -O -oA plant 192.168.10.0/24\n\
        Host: 192.168.10.1 (plc-line1.plant.example)\tStatus: Up\n\
        Host: 192.168.10.1 (plc-line1.plant.example)\tPorts: 80/open/tcp//http//Siemens Simatic S7 httpd/, 102/open/tcp//iso-tsap//Siemens S7 PLC/, 443/closed/tcp//https///, 502/open/tcp//mbap///\tIgnored State: closed (997)\tOS: Siemens Simatic 300 programmable logic controller\tSeq Index: 25\tIP ID Seq: Incremental\n\
        Host: 192.168.10.9 ()\tStatus: Down\n\
        # Nmap done at Mon Nov  2 10:05:00 2026 -- 256 IP addresses (12 hosts up) scanned in 300.00 seconds\n";

    const MASSCAN: &str = "# Masscan 1.3.2 scan initiated Mon Nov  2 10:00:00 2026\n\
        # Ports scanned: TCP(2;102-102,502-502) UDP(0;) SCTP(0;) PROTOCOLS(0;)\n\
        Timestamp: 1793613610\tHost: 192.168.10.1 ()\tPorts: 502/open/tcp//unknown//\n\
        Timestamp: 1793613615\tHost: 192.168.10.2 ()\tPorts: 80/open/tcp//http//\n\
        Timestamp: 1793613620\tHost: 192.168.10.1 ()\tPorts: 102/open/tcp//iso-tsap//\n\
        # Masscan done at Mon Nov  2 10:05:00 2026\n";

    #[test]
    fn sniff_tells_the_outputs_apart() {
        assert_eq!(sniff(NORMAL, Some("nmap")), Some(Format::NmapNormal));
        assert_eq!(sniff(NORMAL, Some("gnmap")), Some(Format::NmapNormal));
        assert_eq!(sniff(GREPABLE, Some("gnmap")), Some(Format::NmapGrepable));
        assert_eq!(sniff(GREPABLE, Some("txt")), Some(Format::NmapGrepable));
        assert_eq!(sniff(GREPABLE, None), Some(Format::NmapGrepable));
        assert_eq!(sniff(MASSCAN, Some("txt")), Some(Format::MasscanGrepable));
    }

    #[test]
    fn sniff_lets_the_extension_decide_an_empty_scan() {
        let empty = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -oA plant 192.168.10.0/24\n\
            # Nmap done at Mon Nov  2 10:00:03 2026 -- 256 IP addresses (0 hosts up) scanned in 3.00 seconds\n";
        assert_eq!(sniff(empty, Some("gnmap")), Some(Format::NmapGrepable));
        assert_eq!(sniff(empty, Some("nmap")), Some(Format::NmapNormal));
        assert_eq!(sniff(empty, None), Some(Format::NmapNormal));
        let nothing_found = "# Masscan 1.3.2 scan initiated Mon Nov  2 10:00:00 2026\n\
            # Ports scanned: TCP(1;502-502) UDP(0;) SCTP(0;) PROTOCOLS(0;)\n\
            # Masscan done at Mon Nov  2 10:05:00 2026\n";
        assert_eq!(sniff(nothing_found, None), Some(Format::MasscanGrepable));
    }

    #[test]
    fn sniff_knows_a_terminal_session() {
        let session = "Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET\n\
            Note: Host seems down. If it is really up, but blocking our ping probes, try -Pn\n\
            Nmap done: 1 IP address (0 hosts up) scanned in 3.05 seconds\n";
        assert_eq!(sniff(session, Some("txt")), Some(Format::NmapNormal));
        let with_prompt = "$ nmap -sn 192.168.10.1\n\
            Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET\n";
        assert_eq!(sniff(with_prompt, None), Some(Format::NmapNormal));
        let part = "Nmap scan report for 192.168.10.1\nHost is up (0.00040s latency).\n";
        assert_eq!(sniff(part, None), Some(Format::NmapNormal));
    }

    #[test]
    fn sniff_leaves_other_text_alone() {
        for text in [
            "Meeting notes\nBring the laptop.\n",
            "# Nmap cheat sheet\nUse -sV for versions.\n",
            "# Masscan notes\nRerun the scan on Monday.\n",
            "# Masscan notes\n",
            "We are starting Nmap at noon.\n",
            "The Nmap scan report for the plant is attached.\n",
            "ip,mac,hostname\n192.168.10.1,00:1b:1b:44:55:66,plc-line1\n",
            "Host: plc-line1\nAddress: 192.168.10.1\n",
            "Interface: 192.168.10.200 --- 0x4\n  192.168.10.1  00-1b-1b-44-55-66  dynamic\n",
            "#masscan\nopen tcp 502 192.168.10.1 1793613610\n# end\n",
        ] {
            assert_eq!(sniff(text, Some("txt")), None, "{text}");
        }
    }

    #[test]
    fn the_detector_sends_these_files_here() {
        // Through the module's own detector, as a dropped file would go.
        let detect = |text: &str, extension| crate::formats::sniff(text.as_bytes(), extension);
        assert_eq!(detect(NORMAL, Some("nmap")), Ok(Format::NmapNormal));
        assert_eq!(detect(GREPABLE, Some("gnmap")), Ok(Format::NmapGrepable));
        assert_eq!(detect(MASSCAN, Some("txt")), Ok(Format::MasscanGrepable));
        let session = "\nStarting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET\n";
        assert_eq!(detect(session, None), Ok(Format::NmapNormal));
    }

    #[test]
    fn a_verbose_session_is_read_past_its_progress_lines() {
        // `-v --reason` on a terminal, laid out as nmap 7.99 prints it.
        let text = "Starting Nmap 7.99 ( https://nmap.org ) at 2026-11-02 10:00 +0100
Initiating Ping Scan at 10:00
Scanning 2 hosts [2 ports/host]
Completed Ping Scan at 10:00, 1.22s elapsed (2 total hosts)
Nmap scan report for 192.168.10.9 [host down, received no-response]
Initiating Connect Scan at 10:00
Scanning 192.168.10.1 [3 ports]
Discovered open port 102/tcp on 192.168.10.1
Completed Connect Scan at 10:00, 0.00s elapsed (3 total ports)
Nmap scan report for 192.168.10.1
Host is up, received conn-refused (0.000073s latency).
Scanned at 2026-11-02 10:00:01 CET for 0s

PORT      STATE  SERVICE  REASON
102/tcp   open   iso-tsap syn-ack
443/tcp   closed https    conn-refused
44818/tcp open   unknown  syn-ack

Read data files from: /usr/share/nmap
Nmap done: 2 IP addresses (1 host up) scanned in 1.23 seconds
";
        let survey = read_normal(text);
        assert_eq!(survey.run.tool_version.as_deref(), Some("7.99"));
        // The zone is not applied, whichever way it is written.
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_613_601.23));
        assert_eq!(survey.skipped.down, 1);
        assert_eq!(survey.skipped.unreadable, 0);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (102, "tcp", Some("iso-tsap"), None, false),
                (44818, "tcp", None, None, false),
            ]
        );
    }

    #[test]
    fn grepable_lines_for_one_host_become_one_device() {
        let survey = read_grepable(GREPABLE, Format::NmapGrepable);
        assert_eq!(survey.format, Format::NmapGrepable);
        assert_eq!(survey.run.tool_version.as_deref(), Some("7.94"));
        assert_eq!(
            survey.run.args.as_deref(),
            Some("nmap -sS -sV -O -oA plant 192.168.10.0/24")
        );
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_613_900.0));
        assert_eq!(
            survey.run.key,
            Some(nmap_xml::run_key(
                "nmap",
                "Mon Nov  2 10:00:00 2026",
                "nmap -sS -sV -O -oA plant 192.168.10.0/24"
            ))
        );
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);
        assert_eq!(survey.skipped.down, 1);
        assert_eq!(survey.skipped.unreadable, 0);
        assert_eq!(survey.devices.len(), 1);

        let plc = &survey.devices[0];
        assert_eq!(plc.addresses, vec![ip("192.168.10.1")]);
        // Closed 443 is not a service; 502 was named by its number only.
        assert_eq!(
            services(plc),
            vec![
                (
                    80,
                    "tcp",
                    Some("http"),
                    Some("Siemens Simatic S7 httpd"),
                    true
                ),
                (102, "tcp", Some("iso-tsap"), Some("Siemens S7 PLC"), true),
                (502, "tcp", Some("mbap"), None, false),
            ]
        );
        assert_eq!(claims(plc, kind::HOSTNAME), vec!["plc-line1.plant.example"]);
        assert_eq!(
            confidence(plc, kind::HOSTNAME, "plc-line1.plant.example"),
            Some(0.6)
        );
        let os = "Siemens Simatic 300 programmable logic controller";
        assert_eq!(claims(plc, kind::OS), vec![os]);
        assert_eq!(confidence(plc, kind::OS, os), Some(0.6));
        assert_eq!(plc.seen, Some((1_793_613_600.0, 1_793_613_900.0)));
    }

    #[test]
    fn grepable_port_fields_with_awkward_entries() {
        let text = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sV -sU -sS 192.168.10.7\n\
            Host: 192.168.10.7 ()\tStatus: Up\n\
            Host: 192.168.10.7 ()\tPorts: 80/open/tcp//http//Apache httpd 2.4.41 ((Debian), mod_ssl)/, 443/open/tcp//ssl|http//Apache httpd/, 161/open|filtered/udp//snmp///, 8080/open/tcp//http-proxy?///, 9100/open/tcp//unknown///, 7768/open/tcp/////, 0/open/tcp/////, 53/open/udp//domain//ISC BIND 9.16/, 1/open/icmp/////, 22/filtered/tcp//ssh///\tOS: Linux 5.4|Linux 5.10\n\
            # Nmap done at Mon Nov  2 10:01:00 2026 -- 1 IP address (1 host up) scanned in 60.00 seconds\n";
        let survey = read_grepable(text, Format::NmapGrepable);
        let device = &survey.devices[0];
        assert_eq!(
            services(device),
            vec![
                (
                    80,
                    "tcp",
                    Some("http"),
                    Some("Apache httpd 2.4.41 ((Debian), mod_ssl)"),
                    true
                ),
                (443, "tcp", Some("ssl/http"), Some("Apache httpd"), true),
                (8080, "tcp", Some("http-proxy"), None, false),
                (9100, "tcp", None, None, false),
                // A port with no name in nmap's table has an empty field.
                (7768, "tcp", None, None, false),
                (53, "udp", Some("domain"), Some("ISC BIND 9.16"), true),
            ]
        );
        assert_eq!(claims(device, kind::OS), vec!["Linux 5.4"]);
    }

    #[test]
    fn grepable_hosts_that_are_down_count_once_each() {
        let text = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -v -oG - 192.168.10.0/29\r\n\
            Host: 192.168.10.1 ()\tStatus: Down\r\n\
            Host: 192.168.10.1 ()\tStatus: Down\r\n\
            Host: 192.168.10.2 (eng-ws01.plant.example)\tStatus: Unknown\r\n\
            Host: 127.0.0.1 (localhost)\tStatus: Up\r\n\
            Host: 127.0.0.1 (localhost)\tPorts: 22/open/tcp//ssh///\r\n\
            Host: 192.168.10.3 ()\tStatus: Up\r\n\
            Host: fe80::21b:1bff:fe44:5566 ()\tPorts: 102/open/tcp//iso-tsap///\r\n\
            Host: not-an-address ()\tStatus: Up\r\n\
            some stray line\r\n\
            \r\n\
            # Nmap done at Mon Nov  2 10:00:05 2026 -- 8 IP addresses (2 hosts up) scanned in 5.00 seconds\r\n";
        let survey = read_grepable(text, Format::NmapGrepable);
        // .1 twice, the list-scan host and loopback.
        assert_eq!(survey.skipped.down, 3);
        assert_eq!(survey.skipped.unreadable, 2);
        let addresses: Vec<IpAddr> = survey.devices.iter().map(|d| d.addresses[0]).collect();
        assert_eq!(
            addresses,
            vec![ip("192.168.10.3"), ip("fe80::21b:1bff:fe44:5566")]
        );
        // A host that is up is a device even with nothing open.
        assert_eq!(survey.devices[0].services, vec![]);
        assert_eq!(survey.devices[1].services.len(), 1);
    }

    #[test]
    fn masscan_grepable_lines_become_one_device_per_address() {
        let survey = read_grepable(MASSCAN, Format::MasscanGrepable);
        assert_eq!(survey.format, Format::MasscanGrepable);
        assert_eq!(survey.run.tool_version.as_deref(), Some("1.3.2"));
        assert_eq!(survey.run.args, None);
        assert_eq!(survey.run.key, None, "masscan records no command line");
        // The records' own times bound the run.
        assert_eq!(survey.run.started, Some(1_793_613_610.0));
        assert_eq!(survey.run.finished, Some(1_793_613_620.0));
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);
        assert_eq!(survey.skipped.total(), 0);
        assert_eq!(survey.devices.len(), 2);

        let first = &survey.devices[0];
        assert_eq!(first.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(
            services(first),
            vec![
                (502, "tcp", None, None, false),
                (102, "tcp", Some("iso-tsap"), None, false),
            ]
        );
        assert_eq!(first.seen, Some((1_793_613_610.0, 1_793_613_620.0)));
        assert_eq!(first.claims, vec![]);
        assert_eq!(
            survey.devices[1].seen,
            Some((1_793_613_615.0, 1_793_613_615.0))
        );
    }

    #[test]
    fn masscan_grepable_banners_name_the_service() {
        let text = "# Masscan 1.3.2 scan initiated Mon Nov  2 10:00:00 2026\n\
            Timestamp: 1793613610\tHost: 192.168.10.1 ()\tPorts: 80/open/tcp//http//\n\
            Host: 192.168.10.1 ()\tPort: 80\tService: http\tBanner: Server: nginx\n\
            Host: 192.168.10.1 ()\tPort: 22\tService: ssh\tBanner: SSH-2.0-dropbear_2022.83\n";
        let survey = read_grepable(text, Format::MasscanGrepable);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (80, "tcp", Some("http"), Some("Server: nginx"), true),
                (
                    22,
                    "tcp",
                    Some("ssh"),
                    Some("SSH-2.0-dropbear_2022.83"),
                    true
                ),
            ]
        );
        // The scan was cut short, and with no timestamp of its own a
        // header date would have had to do.
        assert!(survey.notes.iter().any(|n| n.contains("interrupted")));
        assert_eq!(survey.run.started, Some(1_793_613_610.0));
    }

    #[test]
    fn empty_scans_read_as_empty_surveys() {
        let empty = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -oA plant 192.168.10.0/24\n\
            # Nmap done at Mon Nov  2 10:00:03 2026 -- 256 IP addresses (0 hosts up) scanned in 3.00 seconds\n";
        for survey in [
            read_grepable(empty, Format::NmapGrepable),
            read_normal(empty),
        ] {
            assert_eq!(survey.devices, vec![]);
            assert_eq!(survey.skipped.total(), 0);
            assert!(survey.notes.is_empty(), "{:?}", survey.notes);
            assert_eq!(survey.run.started, Some(1_793_613_600.0));
            assert_eq!(survey.run.finished, Some(1_793_613_603.0));
            assert!(survey.run.key.is_some());
        }
        let masscan = "# Masscan 1.3.2 scan initiated Mon Nov  2 10:00:00 2026\n\
            # Masscan done at Mon Nov  2 10:05:00 2026\n";
        let survey = read_grepable(masscan, Format::MasscanGrepable);
        assert_eq!(survey.devices, vec![]);
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_613_900.0));
        assert_eq!(read_normal("").devices.len(), 0);
        assert_eq!(read_grepable("", Format::NmapGrepable).devices.len(), 0);
    }

    #[test]
    fn normal_output_reads_the_run() {
        let survey = read_normal(NORMAL);
        assert_eq!(survey.format, Format::NmapNormal);
        assert_eq!(survey.run.tool_version.as_deref(), Some("7.94"));
        assert_eq!(survey.run.args.as_deref(), Some(ARGS));
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_613_900.0));
        assert_eq!(survey.run.vantage, Vec::<IpAddr>::new());
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.down, 1);
        assert_eq!(survey.skipped.unreadable, 0);
        for device in &survey.devices {
            assert_eq!(device.seen, Some((1_793_613_600.0, 1_793_613_900.0)));
        }
    }

    #[test]
    fn the_three_files_of_one_run_share_a_key() {
        let key = nmap_xml::run_key("nmap", "Mon Nov  2 10:00:00 2026", ARGS);
        // What the XML reader's own test expects for this run.
        assert_eq!(
            key,
            "nmap|Mon Nov 2 10:00:00 2026|nmap -sS -sV -O --traceroute -oA plant \
             192.168.10.0/24 10.20.0.5"
        );
        assert_eq!(read_normal(NORMAL).run.key, Some(key.clone()));
        let grepable = format!(
            "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: {ARGS}\n\
             Host: 192.168.10.1 ()\tStatus: Up\n"
        );
        let survey = read_grepable(&grepable, Format::NmapGrepable);
        assert_eq!(survey.run.key, Some(key));
    }

    #[test]
    fn normal_output_reads_ports_scripts_mac_and_os() {
        let survey = read_normal(NORMAL);
        let plc = &survey.devices[0];
        assert_eq!(plc.addresses, vec![ip("192.168.10.1")]);
        assert_eq!(plc.macs, vec![[0x00, 0x1b, 0x1b, 0x44, 0x55, 0x66]]);
        assert_eq!(
            services(plc),
            vec![
                (
                    80,
                    "tcp",
                    Some("http"),
                    Some("Siemens Simatic S7 httpd"),
                    true
                ),
                (102, "tcp", Some("iso-tsap"), Some("Siemens S7 PLC"), true),
                (502, "tcp", Some("mbap"), None, false),
            ]
        );
        assert_eq!(claims(plc, kind::HOSTNAME), vec!["plc-line1.plant.example"]);
        assert_eq!(
            confidence(plc, kind::HOSTNAME, "plc-line1.plant.example"),
            Some(0.6)
        );
        assert_eq!(
            claims(plc, kind::MODEL),
            vec!["6ES7 315-2EH14-0AB0", "CPU 315-2 PN/DP"]
        );
        assert_eq!(claims(plc, kind::SERIAL), vec!["S C-C2UR28922012"]);
        let scripted = plc.claims.iter().filter(|c| c.via.is_some());
        assert!(scripted
            .clone()
            .all(|c| c.via.as_deref() == Some("s7-info")));
        assert_eq!(scripted.count(), 3);
        assert_eq!(claims(plc, kind::VENDOR), vec!["Siemens AG"]);
        assert_eq!(confidence(plc, kind::VENDOR, "Siemens AG"), Some(0.7));
        assert_eq!(claims(plc, kind::DEVICE_TYPE), vec!["specialized"]);
        assert_eq!(confidence(plc, kind::DEVICE_TYPE, "specialized"), Some(0.6));
        let os = "Siemens Simatic 300 programmable logic controller";
        assert_eq!(claims(plc, kind::OS), vec![os]);
        assert_eq!(confidence(plc, kind::OS, os), Some(0.8));
        assert_eq!(plc.route, vec![]);
        assert!(!plc.is_vantage);
    }

    #[test]
    fn normal_output_reads_guesses_host_scripts_and_the_route() {
        let survey = read_normal(NORMAL);
        let historian = &survey.devices[1];
        assert_eq!(historian.addresses, vec![ip("10.20.0.5")]);
        assert_eq!(
            services(historian),
            vec![(
                1433,
                "tcp",
                Some("ms-sql-s"),
                Some("Microsoft SQL Server 2019 15.00.2000"),
                true
            )]
        );
        // The best guess scaled by its accuracy, then what the service said.
        assert_eq!(
            claims(historian, kind::OS),
            vec!["Microsoft Windows Server 2019", "Windows"]
        );
        let guess = confidence(historian, kind::OS, "Microsoft Windows Server 2019").unwrap();
        assert!((guess - 0.768).abs() < 1e-9, "{guess}");
        assert_eq!(confidence(historian, kind::OS, "Windows"), Some(0.5));
        // The report line's name, then the one nbstat heard from the host.
        assert_eq!(
            claims(historian, kind::HOSTNAME),
            vec!["hist01.plant.example", "HIST01"]
        );
        assert_eq!(historian.macs, vec![[0x00, 0x0c, 0x29, 0xaa, 0xbb, 0xcc]]);
        assert_eq!(claims(historian, kind::VENDOR), Vec::<&str>::new());
        // The hop that did not answer is left out.
        assert_eq!(
            hops(historian),
            vec![
                (1, "192.168.10.254".to_string()),
                (2, "10.0.0.1".to_string()),
                (4, "10.20.0.5".to_string()),
            ]
        );
        assert_eq!(historian.route[0].name, None);
        assert_eq!(historian.route[0].rtt_ms, Some(0.5));
        assert_eq!(
            historian.route[1].name.as_deref(),
            Some("core-rtr.plant.example")
        );
    }

    #[test]
    fn a_reason_column_does_not_spill_into_the_version() {
        // `--reason -vv`: the REASON cells are several words wide.
        let text = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sV --reason -vv 192.168.10.1\n\
Nmap scan report for 192.168.10.1
Host is up, received arp-response (0.00040s latency).
Scanned at 2026-11-02 10:00:00 UTC for 12s

PORT      STATE  SERVICE    REASON         VERSION
80/tcp    open   http       syn-ack ttl 64 Siemens Simatic S7 httpd
102/tcp   open   iso-tsap   syn-ack ttl 64
443/tcp   closed https      reset ttl 64
502/tcp   open   mbap       syn-ack ttl 64 Modbus TCP
161/udp   open   snmp       udp-response   SNMPv1 server (public)
4840/tcp  open   opcua-tcp? syn-ack ttl 64
44818/tcp open   unknown    syn-ack ttl 64
MAC Address: 00:1B:1B:44:55:66 (Unknown)
";
        let survey = read_normal(text);
        let device = &survey.devices[0];
        assert_eq!(
            services(device),
            vec![
                (
                    80,
                    "tcp",
                    Some("http"),
                    Some("Siemens Simatic S7 httpd"),
                    true
                ),
                (102, "tcp", Some("iso-tsap"), None, false),
                (502, "tcp", Some("mbap"), Some("Modbus TCP"), true),
                (
                    161,
                    "udp",
                    Some("snmp"),
                    Some("SNMPv1 server (public)"),
                    true
                ),
                (4840, "tcp", Some("opcua-tcp"), None, false),
                (44818, "tcp", None, None, false),
            ]
        );
        assert_eq!(device.macs.len(), 1);
        assert!(
            claims(device, kind::VENDOR).is_empty(),
            "Unknown is no vendor"
        );
        assert!(!device.is_vantage);
        assert!(survey.notes.iter().any(|n| n.contains("interrupted")));
    }

    #[test]
    fn rows_are_cut_under_their_header_or_not_at_all() {
        const HEADER: &str = "PORT    STATE SERVICE  REASON         VERSION";
        /// State, service and version of a row under `HEADER`.
        fn read(row: &str) -> Option<(&str, &str, Option<String>)> {
            Columns::read(HEADER)
                .cells(row)
                .map(|cells| (cells.state, cells.service, cells.version))
        }
        // Reading word by word would take `ttl 64` here for part of the
        // reason and lose the start of the version.
        assert_eq!(
            read("502/tcp open  mbap     syn-ack        ttl 64 is not a reason here"),
            Some((
                "open",
                "mbap",
                Some("ttl 64 is not a reason here".to_string())
            ))
        );
        assert_eq!(
            read("102/tcp open  iso-tsap syn-ack ttl 64"),
            Some(("open", "iso-tsap", None))
        );
        // A row is as long as its last cell.
        assert_eq!(read("80/tcp  open  http"), Some(("open", "http", None)));
        assert_eq!(read("80/tcp  open"), Some(("open", "", None)));
        // The same rows once their padding has gone do not fit the header.
        assert_eq!(read("502/tcp open mbap syn-ack ttl 64 Modbus TCP"), None);
        assert_eq!(read("80/tcp open http"), None);
        // A cell boundary inside a character is not a boundary.
        assert_eq!(read("80/tcp  open  hh\u{e9}\u{e9}\u{e9}\u{e9} x"), None);
    }

    #[test]
    fn a_table_without_a_version_column_probes_nothing() {
        // Without `-sV` the last column is the service, or with `--reason`
        // the reason, and neither is a version.
        let text = "Nmap scan report for 192.168.10.1\n\
Host is up, received arp-response (0.00040s latency).
PORT    STATE SERVICE  REASON
102/tcp open  iso-tsap syn-ack ttl 30
502/tcp open  mbap     syn-ack ttl 30

Nmap scan report for 192.168.10.2
Host is up (0.00050s latency).
PORT      STATE         SERVICE
161/udp   open|filtered snmp
44818/tcp open          EtherNet-IP-2
2222/udp  open          EtherNet-IP-1
";
        let survey = read_normal(text);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (102, "tcp", Some("iso-tsap"), None, false),
                (502, "tcp", Some("mbap"), None, false),
            ]
        );
        // `open|filtered` is UDP's way of saying nothing answered.
        assert_eq!(
            services(&survey.devices[1]),
            vec![
                (44818, "tcp", Some("EtherNet-IP-2"), None, false),
                (2222, "udp", Some("EtherNet-IP-1"), None, false),
            ]
        );
    }

    #[test]
    fn rows_that_lost_their_padding_are_read_word_by_word() {
        let text = "Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET\n\
Nmap scan report for 192.168.10.1
Host is up (0.00040s latency).
PORT STATE SERVICE REASON VERSION
80/tcp open http syn-ack ttl 64 Siemens Simatic S7 httpd
102/tcp open iso-tsap syn-ack ttl 64
443/tcp closed https reset ttl 64
502/tcp open mbap syn-ack Modbus TCP

Nmap scan report for 192.168.10.2
Host is up (0.00050s latency).
PORT STATE SERVICE VERSION
22/tcp open ssh Dropbear sshd 2022.83 (protocol 2.0)
44818/tcp open EtherNet-IP-2

Nmap scan report for 192.168.10.3
22/tcp open ssh Dropbear sshd 2022.83
";
        let survey = read_normal(text);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (
                    80,
                    "tcp",
                    Some("http"),
                    Some("Siemens Simatic S7 httpd"),
                    true
                ),
                (102, "tcp", Some("iso-tsap"), None, false),
                (502, "tcp", Some("mbap"), Some("Modbus TCP"), true),
            ]
        );
        assert_eq!(
            services(&survey.devices[1]),
            vec![
                (
                    22,
                    "tcp",
                    Some("ssh"),
                    Some("Dropbear sshd 2022.83 (protocol 2.0)"),
                    true
                ),
                (44818, "tcp", Some("EtherNet-IP-2"), None, false),
            ]
        );
        // No header and no status line, but an open port is an answer.
        assert_eq!(
            services(&survey.devices[2]),
            vec![(22, "tcp", Some("ssh"), Some("Dropbear sshd 2022.83"), true)]
        );
    }

    #[test]
    fn a_terminal_session_has_a_time_but_no_key() {
        let text = "$ nmap -sn 192.168.10.0/24\n\
Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET
Nmap scan report for plc-line1.plant.example (192.168.10.1)
Host is up (0.00040s latency).
MAC Address: 00:1B:1B:44:55:66 (Siemens AG)
Nmap scan report for 192.168.10.200
Host is up.
Nmap done: 256 IP addresses (2 hosts up) scanned in 2.50 seconds
";
        let survey = read_normal(text);
        assert_eq!(survey.run.tool_version.as_deref(), Some("7.94"));
        assert_eq!(survey.run.args, None);
        assert_eq!(survey.run.key, None);
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_613_602.5));
        assert!(survey.notes.is_empty(), "{:?}", survey.notes);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(
            survey.devices[1].seen,
            Some((1_793_613_600.0, 1_793_613_602.5))
        );
        // Without even a start, nothing is said about when.
        let part = "Nmap scan report for 192.168.10.1\nHost is up (0.00040s latency).\n";
        let survey = read_normal(part);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.devices[0].seen, None);
        assert_eq!(survey.run, Run::default());
    }

    #[test]
    fn traceroutes_copy_the_hops_they_share_with_an_earlier_host() {
        let text = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sn --traceroute 10.20.0.5-8\n\
Nmap scan report for 10.20.0.6
Host is up (0.0020s latency).

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
1   0.50 ms 192.168.10.254
2   1.20 ms core-rtr.plant.example (10.0.0.1)
3   2.00 ms 10.20.0.6

Nmap scan report for hist01.plant.example (10.20.0.5)
Host is up (0.0020s latency).

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
-   Hops 1-2 are the same as for 10.20.0.6
3   ... 4
5   2.10 ms hist01.plant.example (10.20.0.5)

Nmap scan report for 10.20.0.7
Host is up (0.0020s latency).

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
-   Hop 1 is the same as for 10.20.0.5
2   --      10.0.0.2
3   2.30 ms 10.20.0.7

Nmap scan report for 10.20.0.8
Host is up (0.0020s latency).

TRACEROUTE (using port 80/tcp)
HOP RTT     ADDRESS
-   Hops 1-2 are the same as for 10.20.0.99
3   2.40 ms 10.20.0.8
# Nmap done at Mon Nov  2 10:00:09 2026 -- 4 IP addresses (4 hosts up) scanned in 9.00 seconds
";
        let survey = read_normal(text);
        assert_eq!(survey.devices.len(), 4);
        assert_eq!(
            hops(&survey.devices[1]),
            vec![
                (1, "192.168.10.254".to_string()),
                (2, "10.0.0.1".to_string()),
                (5, "10.20.0.5".to_string()),
            ]
        );
        assert_eq!(
            survey.devices[1].route[1].name.as_deref(),
            Some("core-rtr.plant.example")
        );
        // Copied from a host that had itself copied them.
        assert_eq!(
            hops(&survey.devices[2]),
            vec![
                (1, "192.168.10.254".to_string()),
                (2, "10.0.0.2".to_string()),
                (3, "10.20.0.7".to_string()),
            ]
        );
        assert_eq!(survey.devices[2].route[1].rtt_ms, None);
        // A host the file never printed has nothing to copy.
        assert_eq!(hops(&survey.devices[3]), vec![(3, "10.20.0.8".to_string())]);
    }

    #[test]
    fn the_scanner_gives_itself_away_with_reasons_on() {
        let text = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sn --reason 192.168.10.0/24\n\
Nmap scan report for 192.168.10.1
Host is up, received arp-response (0.00040s latency).
MAC Address: 00:1B:1B:44:55:66 (Siemens AG)
Nmap scan report for eng-ws01.plant.example (192.168.10.200)
Host is up, received localhost-response.
Nmap scan report for 192.168.10.9 [host down, received no-response]
# Nmap done at Mon Nov  2 10:00:03 2026 -- 256 IP addresses (2 hosts up) scanned in 3.00 seconds
";
        let survey = read_normal(text);
        assert_eq!(survey.devices.len(), 2);
        assert_eq!(survey.skipped.down, 1);
        assert!(!survey.devices[0].is_vantage);
        assert!(survey.devices[1].is_vantage);
        assert_eq!(survey.run.vantage, vec![ip("192.168.10.200")]);
    }

    #[test]
    fn hosts_that_did_not_answer_are_not_devices() {
        // A list scan names every address and probes none; a verbose scan
        // lists the ones that were down; loopback is not on the network.
        let text = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sL -v 192.168.10.0/30 localhost\n\
Nmap scan report for 192.168.10.0
Nmap scan report for plc-line1.plant.example (192.168.10.1)
Nmap scan report for 192.168.10.2 [host down]
Nmap scan report for 192.168.10.2 [host down]
Nmap scan report for localhost (127.0.0.1)
Host is up.
Other addresses for localhost (not scanned): ::1
Nmap scan report for something that is not an address
Nmap scan report for eng-ws01.plant.example (192.168.10.3)
Host is up (0.00040s latency).
rDNS record for 192.168.10.3: ws-0042.plant.example
# Nmap done at Mon Nov  2 10:00:01 2026 -- 5 IP addresses (0 hosts up) scanned in 1.00 seconds
";
        let survey = read_normal(text);
        assert_eq!(survey.skipped.down, 4);
        assert_eq!(survey.skipped.unreadable, 1);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(
            claims(&survey.devices[0], kind::HOSTNAME),
            vec!["eng-ws01.plant.example", "ws-0042.plant.example"]
        );
    }

    #[test]
    fn script_blocks_are_split_at_their_last_lines() {
        let text = "Nmap scan report for 192.168.10.3
Host is up (0.00040s latency).
PORT      STATE SERVICE
161/udp   open  snmp
| snmp-info:
|   enterprise: Siemens AG
|_  engineBoots: 12
|_snmp-sysdescr: Siemens, SIMATIC S7, CPU-1200
44818/tcp open  EtherNet-IP-2
| enip-info:
|   Vendor: Rockwell Automation/Allen-Bradley (1)
|   Product Name: 1769-L32E Ethernet Port
| Device Type: Programmable Logic Controller (14)
MAC Address: 00:00:BC:11:22:33 (Rockwell Automation)

Host script results:
| nbstat: NetBIOS name: LINE3-PLC, NetBIOS user: <unknown>, NetBIOS MAC: <unknown>
| Names:
|_  LINE3-PLC<00>        Flags: <unique><active>
|_smb-os-discovery: ERROR: Script execution failed (use -d to debug)

Post-scan script results:
| clock-skew:
|_  Computer name: not-this-host
";
        let survey = read_normal(text);
        let device = &survey.devices[0];
        assert_eq!(
            claims(device, kind::DESCRIPTION),
            vec!["Siemens, SIMATIC S7, CPU-1200"]
        );
        // The script that was never closed still counts, and a line of its
        // output that looks like a new script is not taken for one.
        assert_eq!(
            claims(device, kind::VENDOR),
            vec!["Rockwell Automation/Allen-Bradley", "Rockwell Automation"]
        );
        assert_eq!(claims(device, kind::MODEL), vec!["1769-L32E Ethernet Port"]);
        assert_eq!(
            claims(device, kind::DEVICE_TYPE),
            vec!["Programmable Logic Controller"]
        );
        assert_eq!(claims(device, kind::HOSTNAME), vec!["LINE3-PLC"]);
        assert_eq!(device.macs, vec![[0x00, 0x00, 0xbc, 0x11, 0x22, 0x33]]);
        assert_eq!(device.services.len(), 2);
    }

    #[test]
    fn service_info_and_device_types_may_list_several() {
        let text = "Nmap scan report for 192.168.10.4
Host is up (0.00040s latency).
PORT   STATE SERVICE VERSION
23/tcp open  telnet  BusyBox telnetd
Device type: router|switch
Running (JUST GUESSING): Linux 3.X (88%)
OS details: Linux 3.2 - 3.16, Linux 3.18
Service Info: Hosts: gw-line1, gw-line1.plant.example; OSs: Linux, Unix; Device: router; CPE: cpe:/o:linux:linux_kernel
OS:SCAN(V=7.94%E=4%D=11/2%OT=23%CT=1%CU=30000%PV=Y%DS=1%DC=D%G=Y%TM=65432100
";
        let survey = read_normal(text);
        let device = &survey.devices[0];
        assert_eq!(claims(device, kind::DEVICE_TYPE), vec!["router", "switch"]);
        assert_eq!(
            claims(device, kind::OS),
            vec!["Linux 3.2 - 3.16", "Linux", "Unix"]
        );
        assert_eq!(
            claims(device, kind::HOSTNAME),
            vec!["gw-line1", "gw-line1.plant.example"]
        );
        assert_eq!(confidence(device, kind::HOSTNAME, "gw-line1"), Some(0.7));
        assert_eq!(confidence(device, kind::DEVICE_TYPE, "router"), Some(0.6));
    }

    #[test]
    fn two_blocks_for_one_host_become_one_device() {
        let text = "Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:00 CET
Nmap scan report for 192.168.10.1
Host is up (0.00040s latency).
PORT    STATE SERVICE
102/tcp open  iso-tsap
Nmap done: 1 IP address (1 host up) scanned in 1.00 seconds
Starting Nmap 7.94 ( https://nmap.org ) at 2026-11-02 10:10 CET
Nmap scan report for plc-line1.plant.example (192.168.10.1)
Host is up (0.00040s latency).
PORT    STATE SERVICE  VERSION
102/tcp open  iso-tsap Siemens S7 PLC
502/tcp open  mbap
Nmap done: 1 IP address (1 host up) scanned in 9.00 seconds
";
        let survey = read_normal(text);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(
            services(&survey.devices[0]),
            vec![
                (102, "tcp", Some("iso-tsap"), Some("Siemens S7 PLC"), true),
                (502, "tcp", Some("mbap"), None, false),
            ]
        );
        assert_eq!(
            claims(&survey.devices[0], kind::HOSTNAME),
            vec!["plc-line1.plant.example"]
        );
        // From the start of the first scan to the end of the second.
        assert_eq!(survey.run.started, Some(1_793_613_600.0));
        assert_eq!(survey.run.finished, Some(1_793_614_209.0));
        assert_eq!(
            survey.devices[0].seen,
            Some((1_793_613_600.0, 1_793_614_209.0))
        );
    }

    #[test]
    fn an_interrupted_scan_keeps_what_it_wrote() {
        let cut = &NORMAL[..NORMAL.find("Nmap scan report for hist01").unwrap()];
        let survey = read_normal(cut);
        assert_eq!(survey.devices.len(), 1);
        assert_eq!(survey.run.finished, None);
        assert!(survey.notes.iter().any(|n| n.contains("interrupted")));
        assert_eq!(
            survey.devices[0].seen,
            Some((1_793_613_600.0, 1_793_613_600.0))
        );
        let cut = &GREPABLE[..GREPABLE.find("Host: 192.168.10.9").unwrap()];
        let survey = read_grepable(cut, Format::NmapGrepable);
        assert_eq!(survey.devices.len(), 1);
        assert!(survey.notes.iter().any(|n| n.contains("interrupted")));
    }

    #[test]
    fn a_file_cut_anywhere_or_mangled_still_reads() {
        // Nothing is asserted about what comes out, only that something
        // does: a reader skips what it cannot read, it never gives up.
        for text in [NORMAL, GREPABLE, MASSCAN] {
            for (cut, _) in text.char_indices() {
                let head = &text[..cut];
                let _ = sniff(head, None);
                let _ = read_normal(head);
                let _ = read_grepable(head, Format::NmapGrepable);
                let _ = read_grepable(head, Format::MasscanGrepable);
            }
        }
        let mangled = "Nmap scan report for  ()\n\
Nmap scan report for \u{e9} (\u{e9})
Nmap scan report for 192.168.10.1 (
Nmap scan report for 192.168.10.1
|
|_
|\u{e9}: x
| :
PORT
PORT STATE
\u{e9}\u{e9}/tcp open
80/tcp
80/tcp \u{e9}pen  http
99999/tcp open http
MAC Address:
MAC Address: zz (
Device type: |
OS details:
Aggressive OS guesses: %)
Aggressive OS guesses:  (x%)
Service Info: ;:;Host:;OS
rDNS record for
TRACEROUTE
-
-   Hops
-   Hops x-y are the same as for nothing
-   Hops 9-1 are the same as for 192.168.10.1
300 0.50 ms 192.168.10.254
1   nan ms 192.168.10.254
1   0.50 ms a b c
1   --
Nmap done: scanned in x seconds
Starting Nmap
Starting Nmap 7.94 at 9999-99-99 99:99
# Nmap
# Nmap 7.94 scan initiated  as:
# Nmap done at
";
        let _ = read_normal(mangled);
        let grepable = "Host:\n\
            Host: \t\n\
            Host: 192.168.10.1\n\
            Host: 192.168.10.1 (\tPorts: \tOS: \tTimestamp: x\n\
            Host: 192.168.10.1 ()\tPorts: , , /, //, 80, 80/, 80/open, 80/open/, 80/open/tcp, 80/open/\u{e9}\n\
            Host: 192.168.10.1 ()\tPort: x\tBanner: \n\
            Timestamp: 99999999999999999999\tHost: 192.168.10.1 ()\tPorts: 80/open/tcp//\n\
            \t\t\t\n\
            :\n";
        for format in [Format::NmapGrepable, Format::MasscanGrepable] {
            let survey = read_grepable(grepable, format);
            assert_eq!(survey.devices.len(), 1);
        }
    }
}

/// What the readers keep of a scan beyond the open ports, and what they
/// make of text that was handled before it was saved.
#[cfg(test)]
mod scan_detail_tests {
    use super::*;

    /// A host as `-sV -O -sC` prints it, with scripts under two ports and
    /// under the host.
    const HOST: &str = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sV -O -sC 192.168.10.50
Nmap scan report for 192.168.10.50
Host is up (0.00028s latency).
Not shown: 997 closed tcp ports (reset)
PORT     STATE SERVICE       VERSION
22/tcp   open  ssh           OpenSSH 9.3 (protocol 2.0)
| ssh-hostkey:
|   256 3b:5e:0c:91:aa:17:42:d0:6e:55:f1:08:9b:73:2a:c2 (ECDSA)
|_  256 7a:10:c4:6d:02:be:93:5f:e1:44:38:d7:0a:6c:59:11 (ED25519)
443/tcp  closed https
|_ssl-date: TLS randomness does not represent time
3389/tcp open  ms-wbt-server Microsoft Terminal Services
|_http-title: Login
MAC Address: 00:0C:29:AA:BB:CC (VMware)
Aggressive OS guesses: Microsoft Windows Server 2019 (96%), Microsoft Windows 10 1909 (2004, 20H2) (93%), FreeBSD 13.0-RELEASE (87%)
Uptime guess: 5.000 days (since Wed Oct 28 09:21:49 2026)
Network Distance: 2 hops

Host script results:
| smb-os-discovery:
|   OS: Windows 10 Enterprise 19045 (Windows 10 Enterprise 6.3)
|_  Computer name: HMI-01
|_nbstat: NetBIOS name: HMI-01, NetBIOS user: <unknown>, NetBIOS MAC: 00:0c:29:aa:bb:cc (VMware)

# Nmap done at Mon Nov  2 10:01:00 2026 -- 1 IP address (1 host up) scanned in 60.00 seconds
";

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
        let survey = read_normal(HOST);
        let device = &survey.devices[0];
        assert_eq!(device.services.len(), 2);
        assert_eq!(
            scripts(&device.services[0].scripts),
            [(
                "ssh-hostkey",
                "  256 3b:5e:0c:91:aa:17:42:d0:6e:55:f1:08:9b:73:2a:c2 (ECDSA)\n  \
                 256 7a:10:c4:6d:02:be:93:5f:e1:44:38:d7:0a:6c:59:11 (ED25519)"
            )]
        );
        assert_eq!(
            scripts(&device.services[1].scripts),
            [("http-title", "Login")]
        );
        // The script under the closed port goes with its port, which is
        // not kept. The ones after `Host script results:` are about the
        // host, not the port whose row came last.
        assert_eq!(
            scripts(&device.scripts),
            [
                (
                    "smb-os-discovery",
                    "  OS: Windows 10 Enterprise 19045 (Windows 10 Enterprise 6.3)\n  \
                     Computer name: HMI-01"
                ),
                (
                    "nbstat",
                    "NetBIOS name: HMI-01, NetBIOS user: <unknown>, NetBIOS MAC: \
                     00:0c:29:aa:bb:cc (VMware)"
                ),
            ]
        );
        // The scripts that describe the device still do.
        assert!(claimed(device, kind::HOSTNAME)
            .iter()
            .any(|(name, _)| *name == "HMI-01"));
    }

    #[test]
    fn every_os_guess_is_kept_with_nmaps_own_accuracy() {
        let survey = read_normal(HOST);
        let device = &survey.devices[0];
        // A name with commas and parentheses of its own is one guess.
        assert_eq!(
            claimed(device, kind::OS_GUESS),
            [
                ("Microsoft Windows Server 2019", 0.96),
                ("Microsoft Windows 10 1909 (2004, 20H2)", 0.93),
                ("FreeBSD 13.0-RELEASE", 0.87),
            ]
        );
        // The best of them is still the system the device is taken to run.
        assert_eq!(
            claimed(device, kind::OS)[0].0,
            "Microsoft Windows Server 2019"
        );
        assert_eq!(
            claimed(device, kind::UPTIME),
            [("5.000 days (since Wed Oct 28 09:21:49 2026)", 0.5)]
        );
        assert_eq!(claimed(device, kind::DISTANCE), [("2 hops", 0.9)]);

        // Exact matches, as `OS details` and the grepable output list them.
        let exact = "Nmap scan report for 192.168.10.7\nHost is up.\n\
            OS details: Linux 4.15 - 5.8, Linux 5.0 - 5.4\nNetwork Distance: 1 hop\n";
        let device = &read_normal(exact).devices[0];
        assert_eq!(
            claimed(device, kind::OS_GUESS),
            [("Linux 4.15 - 5.8", 1.0), ("Linux 5.0 - 5.4", 1.0)]
        );
        assert_eq!(claimed(device, kind::DISTANCE), [("1 hop", 0.9)]);
        let grepable =
            "Host: 192.168.10.7 ()\tPorts: 22/open/tcp//ssh///\tOS: Linux 5.4|Linux 5.10\n";
        let device = &read_grepable(grepable, Format::NmapGrepable).devices[0];
        assert_eq!(
            claimed(device, kind::OS_GUESS),
            [("Linux 5.4", 1.0), ("Linux 5.10", 1.0)]
        );
    }

    const GREPABLE: &str = "# Nmap 7.94 scan initiated Mon Nov  2 10:00:00 2026 as: nmap -sV -O -oG - 192.168.10.0/24\n\
        Host: 192.168.10.1 (plc-line1.plant.example)\tStatus: Up\n\
        Host: 192.168.10.1 (plc-line1.plant.example)\tPorts: 80/open/tcp//http//Apache httpd 2.4.41 ((Debian), mod_ssl)/, 445/open/tcp//microsoft-ds//Windows 10 microsoft-ds (workgroup: WORKGROUP)/, 502/open/tcp//mbap///\tIgnored State: closed (997)\tOS: Siemens Simatic 300\tSeq Index: 25\tIP ID Seq: Incremental\n\
        Host: 192.168.10.9 ()\tStatus: Down\n\
        # Nmap done at Mon Nov  2 10:05:00 2026 -- 256 IP addresses (1 host up) scanned in 300.00 seconds\n";

    /// A copy through a terminal's clipboard, or an editor set to turn tabs
    /// into spaces, leaves a grepable file with no tabs in it. It must read
    /// as it did before: the same devices, the same names and every port.
    #[test]
    fn grepable_output_whose_tabs_became_spaces_keeps_its_ports() {
        let expected = read_grepable(GREPABLE, Format::NmapGrepable);
        assert_eq!(expected.devices[0].services.len(), 3);
        for separator in ["    ", " ", "        "] {
            let handled = GREPABLE.replace('\t', separator);
            assert_eq!(
                sniff(&handled, Some("txt")),
                Some(Format::NmapGrepable),
                "{separator:?}"
            );
            let survey = read_grepable(&handled, Format::NmapGrepable);
            assert_eq!(survey.devices, expected.devices, "{separator:?}");
            assert_eq!(survey.skipped, expected.skipped, "{separator:?}");
        }
    }

    /// masscan's records use the same grammar, with the timestamp first and
    /// a banner that is free text.
    #[test]
    fn masscan_records_whose_tabs_became_spaces_keep_their_ports_and_banners() {
        let text = "# Masscan 1.3.2 scan initiated Mon Nov  2 10:00:00 2026\n\
            Timestamp: 1793613610\tHost: 192.168.10.1 ()\tPorts: 80/open/tcp//http//\n\
            Host: 192.168.10.1 ()\tPort: 80\tService: http\tBanner: HTTP/1.1 200 OK Host: plc Server: nginx\n";
        let expected = read_grepable(text, Format::MasscanGrepable);
        assert_eq!(expected.devices.len(), 1);
        let handled = text.replace('\t', "  ");
        assert_eq!(sniff(&handled, None), Some(Format::MasscanGrepable));
        let survey = read_grepable(&handled, Format::MasscanGrepable);
        assert_eq!(survey.devices, expected.devices);
        // The banner's own `Host:` and `Server:` did not start new fields.
        assert_eq!(
            survey.devices[0].services[0].product.as_deref(),
            Some("HTTP/1.1 200 OK Host: plc Server: nginx")
        );
    }

    /// Output pasted out of a report, a ticket or a chat has every line
    /// pushed in. It is the same scan.
    #[test]
    fn output_indented_as_a_whole_is_read_as_if_it_were_not() {
        let expected = read_normal(HOST);
        for indent in ["    ", "\t", "> "] {
            let mut pasted = String::new();
            for line in HOST.lines() {
                pasted.push_str(indent);
                pasted.push_str(line);
                pasted.push('\n');
            }
            if indent == "> " {
                // A quote mark is not indentation: this is not nmap output.
                assert_eq!(sniff(pasted.trim_start(), Some("txt")), None);
                continue;
            }
            // The detector is handed the text with its start trimmed.
            assert_eq!(
                sniff(pasted.trim_start(), Some("txt")),
                Some(Format::NmapNormal),
                "{indent:?}"
            );
            let survey = read_normal(&pasted);
            assert_eq!(survey.devices, expected.devices, "{indent:?}");
            assert_eq!(survey.run.key, expected.run.key, "{indent:?}");
        }
        // A script's own indentation is not shared by the lines around it,
        // and stays.
        assert!(expected.devices[0].services[0].scripts[0]
            .output
            .starts_with("  256 "));
    }
}
