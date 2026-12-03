//! The neutral model every non-capture reader produces: a [`Survey`] of
//! [`Device`]s, each with what the file says about it. Readers are pure -
//! bytes in, a survey out - and know nothing about the session; folding a
//! survey into one (identity, provenance, conflicts) is `ingest::survey`.

use std::net::IpAddr;

use super::Format;

/// One thing a file says about a device, with how far to trust it.
///
/// `kind` is one of [`crate::ingest::evidence::kind`]; `via` names the part
/// of the tool that said so when that is worth keeping (an nmap script id, a
/// Nessus plugin id), and becomes the evidence row's source as `tool:via`.
#[derive(Debug, Clone, PartialEq)]
pub struct Claim {
    pub kind: &'static str,
    pub value: String,
    pub confidence: f64,
    pub via: Option<String>,
}

impl Claim {
    pub fn new(kind: &'static str, value: impl Into<String>, confidence: f64) -> Self {
        Self {
            kind,
            value: value.into(),
            confidence,
            via: None,
        }
    }

    #[must_use]
    pub fn via(mut self, via: impl Into<String>) -> Self {
        self.via = Some(via.into());
        self
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Transport {
    Tcp,
    Udp,
    Sctp,
}

impl Transport {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Sctp => "sctp",
        }
    }

    /// Case-insensitive; `None` for anything that is not a port-bearing
    /// transport (nmap's `ip` protocol scan, say).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text.trim().to_ascii_lowercase().as_str() {
            "tcp" => Some(Self::Tcp),
            "udp" => Some(Self::Udp),
            "sctp" => Some(Self::Sctp),
            _ => None,
        }
    }
}

/// A port a scan found open. Readers keep open ports only: closed and
/// filtered ones say the device is there, which its record already does, and
/// UDP's `open|filtered` means nothing answered.
#[derive(Debug, Clone, PartialEq)]
pub struct Service {
    pub port: u16,
    pub transport: Transport,
    /// The scanner's own name for the service (`iso-tsap`, `www`).
    pub name: Option<String>,
    pub product: Option<String>,
    pub version: Option<String>,
    pub extra: Option<String>,
    /// How sure the scanner is of the name: a probed banner is high, a
    /// lookup by port number is low. The port being open is not in doubt.
    pub confidence: f64,
}

impl Service {
    #[must_use]
    pub fn open(port: u16, transport: Transport) -> Self {
        Self {
            port,
            transport,
            name: None,
            product: None,
            version: None,
            extra: None,
            confidence: LOOKUP_CONFIDENCE,
        }
    }
}

/// A service name read off a port table, not off the wire.
pub const LOOKUP_CONFIDENCE: f64 = 0.3;
/// A service the scanner identified by talking to it.
pub const PROBED_CONFIDENCE: f64 = 0.9;

/// One hop on the route a scan traced towards a device.
#[derive(Debug, Clone, PartialEq)]
pub struct Hop {
    pub ttl: u8,
    /// `None` when the hop did not answer.
    pub address: Option<IpAddr>,
    pub name: Option<String>,
    pub rtt_ms: Option<f64>,
}

/// One device as a file describes it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Device {
    /// Its addresses, the first being the one the file knows it by. Empty
    /// for a record that names a device by MAC or hostname only.
    pub addresses: Vec<IpAddr>,
    /// MAC addresses the file attributes to the device itself, the first
    /// being the interface the address above sits on.
    pub macs: Vec<[u8; 6]>,
    /// Names, operating system, model, description, role hints, ...
    pub claims: Vec<Claim>,
    pub services: Vec<Service>,
    /// The route the scan traced to this device, nearest hop first. May end
    /// with the device itself, as nmap's does.
    pub route: Vec<Hop>,
    /// When the tool looked at this device (epoch seconds), if it says.
    pub seen: Option<(f64, f64)>,
    /// The file marks this device as the one the scan or table was taken
    /// from (nmap's `localhost-response`, the `Interface:` of `arp -a`).
    pub is_vantage: bool,
}

impl Device {
    #[must_use]
    pub fn at(address: IpAddr) -> Self {
        Self {
            addresses: vec![address],
            ..Self::default()
        }
    }

    /// Record a claim, once: the same thing said twice by the same part of
    /// the tool keeps the higher confidence.
    pub fn claim(&mut self, claim: Claim) {
        if claim.value.trim().is_empty() {
            return;
        }
        match self
            .claims
            .iter_mut()
            .find(|c| c.kind == claim.kind && c.value == claim.value && c.via == claim.via)
        {
            Some(known) => known.confidence = known.confidence.max(claim.confidence),
            None => self.claims.push(claim),
        }
    }

    pub fn add_mac(&mut self, mac: [u8; 6]) {
        if !self.macs.contains(&mac) {
            self.macs.push(mac);
        }
    }

    /// Add an open port, or enrich the one already recorded for it: a tool
    /// may mention a port more than once (masscan writes one record per
    /// port, Nessus one per plugin).
    pub fn add_service(&mut self, service: Service) {
        let Some(known) = self
            .services
            .iter_mut()
            .find(|s| s.port == service.port && s.transport == service.transport)
        else {
            self.services.push(service);
            return;
        };
        if service.confidence > known.confidence {
            known.confidence = service.confidence;
            if service.name.is_some() {
                known.name = service.name;
            }
        } else if known.name.is_none() {
            known.name = service.name;
        }
        if known.product.is_none() {
            known.product = service.product;
        }
        if known.version.is_none() {
            known.version = service.version;
        }
        if known.extra.is_none() {
            known.extra = service.extra;
        }
    }

    /// Fold another record for the same device into this one.
    pub fn absorb(&mut self, more: Device) {
        for address in more.addresses {
            if !self.addresses.contains(&address) {
                self.addresses.push(address);
            }
        }
        for mac in more.macs {
            self.add_mac(mac);
        }
        for claim in more.claims {
            self.claim(claim);
        }
        for service in more.services {
            self.add_service(service);
        }
        if self.route.is_empty() {
            self.route = more.route;
        }
        self.seen = match (self.seen, more.seen) {
            (Some((a, b)), Some((c, d))) => Some((a.min(c), b.max(d))),
            (seen, None) | (None, seen) => seen,
        };
        self.is_vantage |= more.is_vantage;
    }

    /// Whether the record says anything that identifies a device.
    #[must_use]
    pub fn is_identifiable(&self) -> bool {
        !self.addresses.is_empty()
            || !self.macs.is_empty()
            || self
                .claims
                .iter()
                .any(|c| c.kind == crate::ingest::evidence::kind::HOSTNAME)
    }
}

/// What the file says about the tool run that produced it.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Run {
    pub tool_version: Option<String>,
    /// The command line, as the tool recorded it.
    pub args: Option<String>,
    /// The scan's own name (a Nessus report name).
    pub name: Option<String>,
    /// Epoch seconds.
    pub started: Option<f64>,
    pub finished: Option<f64>,
    /// The same for every output file of one run of the tool, so the three
    /// files `nmap -oA` writes are recognised as one scan.
    pub key: Option<String>,
    /// Addresses the file says the scan or table was taken from.
    pub vantage: Vec<IpAddr>,
}

/// Records a reader saw that describe no device, by reason. Together with
/// the devices they account for every record in the file.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct SkippedRecords {
    /// Hosts the scan reported as down or never reached.
    pub down: usize,
    /// Hosts that were up but had nothing worth keeping (no open port, no
    /// name, no MAC), from a tool that lists every address it tried.
    pub empty: usize,
    /// Lines or elements the reader could not make sense of.
    pub unreadable: usize,
}

impl SkippedRecords {
    #[must_use]
    pub fn total(&self) -> usize {
        self.down + self.empty + self.unreadable
    }
}

/// Everything one file says.
#[derive(Debug, Clone, PartialEq)]
pub struct Survey {
    pub format: Format,
    pub run: Run,
    pub devices: Vec<Device>,
    pub skipped: SkippedRecords,
    /// Things worth telling the user about this file, in plain words.
    pub notes: Vec<String>,
}

impl Survey {
    #[must_use]
    pub fn new(format: Format) -> Self {
        Self {
            format,
            run: Run::default(),
            devices: Vec::new(),
            skipped: SkippedRecords::default(),
            notes: Vec::new(),
        }
    }

    /// The device at `address`, added if the file has not mentioned it yet.
    /// For tools that spread one device over several records.
    pub fn device_at(&mut self, address: IpAddr) -> &mut Device {
        let index = match self
            .devices
            .iter()
            .position(|d| d.addresses.contains(&address))
        {
            Some(index) => index,
            None => {
                self.devices.push(Device::at(address));
                self.devices.len() - 1
            }
        };
        &mut self.devices[index]
    }
}
