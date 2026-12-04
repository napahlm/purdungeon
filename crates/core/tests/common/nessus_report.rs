//! A made-up Nessus report of any size, written the way Nessus writes one:
//! a `<Policy>`, then a `<ReportHost>` per target, each with its host
//! properties and one `<ReportItem>` per plugin, every item repeating the
//! plugin's whole text. Nothing in it comes from a real scan.
//!
//! The same input always gives the same bytes: the sizes the tests and the
//! `scale` example measure must not move between runs. The shape follows
//! what makes a real report large: a few hundred distinct plugins, most of
//! them informational, long descriptions said again for every host, outputs
//! that are short for most items, a few kilobytes for some, and a software
//! listing of tens of kilobytes once per host.

use std::fmt::Write as _;
use std::io::{self, Write};

/// How many distinct plugins the report draws from.
pub const PLUGINS: usize = 400;

/// A small repeatable generator: the report must not depend on a clock or
/// on the platform's random numbers.
struct Lcg(u64);

impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        self.0 >> 33
    }

    fn below(&mut self, limit: u64) -> u64 {
        self.next() % limit.max(1)
    }
}

const WORDS: &[&str] = &[
    "the",
    "remote",
    "host",
    "service",
    "version",
    "is",
    "affected",
    "by",
    "a",
    "vulnerability",
    "that",
    "allows",
    "an",
    "unauthenticated",
    "attacker",
    "to",
    "obtain",
    "sensitive",
    "information",
    "or",
    "execute",
    "arbitrary",
    "code",
    "through",
    "crafted",
    "request",
    "controller",
    "firmware",
    "update",
    "vendor",
    "advisory",
    "configuration",
    "protocol",
    "session",
    "certificate",
    "cipher",
    "interface",
    "station",
    "module",
    "network",
    "segment",
    "access",
    "default",
    "credentials",
    "installed",
    "detected",
    "according",
    "its",
    "banner",
];

fn prose(rng: &mut Lcg, bytes: usize) -> String {
    let mut text = String::with_capacity(bytes + 16);
    while text.len() < bytes {
        let word = WORDS[rng.below(WORDS.len() as u64) as usize];
        if !text.is_empty() {
            text.push(if rng.below(14) == 0 { '\n' } else { ' ' });
        }
        text.push_str(word);
    }
    text
}

/// One plugin of the pool: what Nessus says about it wherever it fires.
struct PoolPlugin {
    id: u32,
    name: String,
    family: &'static str,
    severity: u8,
    /// The children of a `<ReportItem>` that are the same for every host.
    body: String,
}

const FAMILIES: &[&str] = &[
    "General",
    "Service detection",
    "Windows",
    "Web Servers",
    "SCADA",
    "Misc.",
    "SNMP",
    "Settings",
];

const RISK: [&str; 5] = ["None", "Low", "Medium", "High", "Critical"];

/// The severity of plugin `n` of the pool: most are informational, and the
/// severe ones are few, as in a real scan.
fn pool_severity(n: usize) -> u8 {
    match n % 40 {
        0 => 4,
        1..=3 => 3,
        4..=8 => 2,
        9..=14 => 1,
        _ => 0,
    }
}

fn pool() -> Vec<PoolPlugin> {
    let mut rng = Lcg(0x5eed);
    (0..PLUGINS)
        .map(|n| {
            let severity = pool_severity(n);
            let id = 20_000 + n as u32 * 7;
            let mut body = String::new();
            let _ = write!(
                body,
                "<plugin_type>remote</plugin_type>\n<plugin_version>1.{}</plugin_version>\n\
                 <plugin_publication_date>2019/03/{:02}</plugin_publication_date>\n\
                 <plugin_modification_date>2026/01/{:02}</plugin_modification_date>\n\
                 <risk_factor>{}</risk_factor>\n<synopsis>{}</synopsis>\n\
                 <description>{}</description>\n<solution>{}</solution>\n",
                n % 30,
                n % 28 + 1,
                n % 28 + 1,
                RISK[usize::from(severity)],
                prose(&mut rng, 110),
                prose(&mut rng, 700 + (n % 9) * 220),
                prose(&mut rng, 150),
            );
            if n % 3 == 0 {
                let _ = writeln!(
                    body,
                    "<see_also>https://advisories.example/{id}\nhttps://vendor.example/kb/{n}</see_also>"
                );
            }
            if severity > 0 {
                for cve in 0..(n % 6) {
                    let _ = writeln!(body, "<cve>CVE-2000-{:04}</cve>", n * 10 + cve);
                }
                let _ = writeln!(body, "<xref>CWE:{}</xref>\n<xref>IAVA:2000-A-{n:04}</xref>", n % 900);
                let score = f64::from(severity) * 2.3 + 0.5;
                let _ = write!(
                    body,
                    "<cvss_base_score>{:.1}</cvss_base_score>\n\
                     <cvss_vector>CVSS2#AV:N/AC:L/Au:N/C:P/I:P/A:P</cvss_vector>\n\
                     <cvss3_base_score>{:.1}</cvss3_base_score>\n\
                     <cvss3_vector>CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H</cvss3_vector>\n\
                     <vuln_publication_date>2018/11/{:02}</vuln_publication_date>\n\
                     <patch_publication_date>2018/12/{:02}</patch_publication_date>\n",
                    score.min(10.0),
                    (score + 0.4).min(10.0),
                    n % 28 + 1,
                    n % 28 + 1,
                );
                let exploitable = n % 5 == 0;
                let _ = writeln!(
                    body,
                    "<exploit_available>{exploitable}</exploit_available>\n\
                     <exploitability_ease>{}</exploitability_ease>",
                    if exploitable {
                        "Exploits are available"
                    } else {
                        "No known exploits are available"
                    }
                );
                if exploitable && n % 10 == 0 {
                    let _ = writeln!(
                        body,
                        "<exploit_framework_metasploit>true</exploit_framework_metasploit>\n\
                         <metasploit_name>Example Module {n}</metasploit_name>"
                    );
                }
            }
            PoolPlugin {
                id,
                name: format!("Example Check {n} {}", prose(&mut rng, 24)),
                family: FAMILIES[n % FAMILIES.len()],
                severity,
                body,
            }
        })
        .collect()
}

/// What a plugin prints for one host. Most outputs are a few lines; some
/// run to kilobytes; one per host is a listing of everything installed.
fn output(rng: &mut Lcg, host: usize, item: usize) -> String {
    let bytes = if item == 7 {
        40_000 + rng.below(80_000) as usize
    } else if item % 25 == 3 {
        3_000 + rng.below(3_000) as usize
    } else {
        80 + rng.below(520) as usize
    };
    format!("Checked on host {host}:\n{}", prose(rng, bytes))
}

/// The address of host `n`: 10.50.x.y, never .0 or .255.
fn address(n: usize) -> String {
    format!("10.50.{}.{}", n / 250, n % 250 + 1)
}

/// Write a report of `hosts` targets with `items` items each. Returns how
/// many bytes were written.
pub fn write_report(out: &mut impl Write, hosts: usize, items: usize) -> io::Result<u64> {
    let pool = pool();
    let mut written = 0u64;
    let mut put = |out: &mut dyn Write, text: &str| -> io::Result<()> {
        written += text.len() as u64;
        out.write_all(text.as_bytes())
    };
    put(
        out,
        "<?xml version=\"1.0\" ?>\n<NessusClientData_v2>\n<Policy><policyName>Advanced Scan</policyName>\n\
         <Preferences><ServerPreferences><preference><name>TARGET</name><value>10.50.0.0/16</value></preference>\
         </ServerPreferences></Preferences>\n</Policy>\n\
         <Report name=\"Synthetic site\" xmlns:cm=\"http://www.nessus.org/cm\">\n",
    )?;
    let mut rng = Lcg(0xfeed);
    let mut text = String::new();
    for host in 0..hosts {
        text.clear();
        let ip = address(host);
        let start = 1_793_613_600 + host as u64 * 3;
        let _ = write!(
            text,
            "<ReportHost name=\"{ip}\"><HostProperties>\n\
             <tag name=\"HOST_END_TIMESTAMP\">{}</tag>\n\
             <tag name=\"operating-system\">Example Linux {}</tag>\n\
             <tag name=\"operating-system-conf\">{}</tag>\n\
             <tag name=\"system-type\">general-purpose</tag>\n\
             <tag name=\"mac-address\">02:50:{:02X}:{:02X}:{:02X}:01</tag>\n\
             <tag name=\"host-ip\">{ip}</tag>\n\
             <tag name=\"host-fqdn\">node{host}.synthetic.example</tag>\n\
             <tag name=\"Credentialed_Scan\">{}</tag>\n\
             <tag name=\"HOST_START_TIMESTAMP\">{start}</tag>\n\
             </HostProperties>\n",
            start + 240,
            host % 4 + 18,
            60 + host % 40,
            host >> 16 & 0xff,
            host >> 8 & 0xff,
            host & 0xff,
            host % 3 == 0,
        );
        for item in 0..items {
            // The first plugins of the pool fire on every host; the rest
            // are spread so that every plugin turns up somewhere.
            let plugin = if item < 30 {
                &pool[item]
            } else {
                &pool[30 + (host * 13 + item * 7) % (PLUGINS - 30)]
            };
            let port = match item % 6 {
                0 => 0,
                1 => 22,
                2 => 80,
                3 => 443,
                4 => 502,
                _ => 1024 + (item as u32 * 37) % 50_000,
            };
            let service = match port {
                0 => "general",
                22 => "ssh",
                80 | 443 => "www",
                502 => "modbus",
                _ => "unknown",
            };
            let _ = write!(
                text,
                "<ReportItem port=\"{port}\" svc_name=\"{service}\" protocol=\"tcp\" severity=\"{}\" \
                 pluginID=\"{}\" pluginName=\"{}\" pluginFamily=\"{}\">\n{}<plugin_output>{}</plugin_output>\n\
                 </ReportItem>\n",
                plugin.severity,
                plugin.id,
                plugin.name,
                plugin.family,
                plugin.body,
                output(&mut rng, host, item),
            );
        }
        text.push_str("</ReportHost>\n");
        put(out, &text)?;
    }
    put(out, "</Report>\n</NessusClientData_v2>\n")?;
    Ok(written)
}
