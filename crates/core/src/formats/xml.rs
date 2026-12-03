//! What the XML readers share: a streaming reader that survives bytes that
//! are not UTF-8, attribute access that survives a malformed attribute, and
//! element text with its entity references resolved.

use std::io::{BufRead, BufReader, Read};

use quick_xml::events::{BytesStart, Event};
use quick_xml::Reader;

use crate::CoreError;

/// Replaces bytes that are not UTF-8 with U+FFFD on the way in. Scan results
/// quote whatever a service sent back, and one Latin-1 banner must not cost
/// the rest of a report.
pub struct LossyUtf8<R> {
    inner: R,
    /// Bytes read but not yet handed on: the tail of the last read may end
    /// in the middle of a character.
    pending: Vec<u8>,
    out: Vec<u8>,
    out_pos: usize,
    done: bool,
}

impl<R: Read> LossyUtf8<R> {
    pub fn new(inner: R) -> Self {
        Self {
            inner,
            pending: Vec::new(),
            out: Vec::new(),
            out_pos: 0,
            done: false,
        }
    }

    /// Move the valid text at the front of `pending` to `out`, replacing
    /// invalid sequences. An incomplete character at the very end stays in
    /// `pending` unless the input is finished.
    fn convert(&mut self) {
        let mut rest: &[u8] = &self.pending;
        let mut kept = 0;
        loop {
            match std::str::from_utf8(rest) {
                Ok(valid) => {
                    self.out.extend_from_slice(valid.as_bytes());
                    kept = self.pending.len();
                    break;
                }
                Err(error) => {
                    let (valid, after) = rest.split_at(error.valid_up_to());
                    self.out.extend_from_slice(valid);
                    kept += valid.len();
                    match error.error_len() {
                        Some(bad) => {
                            self.out.extend_from_slice("\u{FFFD}".as_bytes());
                            kept += bad;
                            rest = &after[bad..];
                        }
                        None if self.done => {
                            self.out.extend_from_slice("\u{FFFD}".as_bytes());
                            kept = self.pending.len();
                            break;
                        }
                        None => break,
                    }
                }
            }
        }
        self.pending.drain(..kept);
    }
}

impl<R: Read> Read for LossyUtf8<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        while self.out_pos == self.out.len() {
            if self.done && self.pending.is_empty() {
                return Ok(0);
            }
            self.out.clear();
            self.out_pos = 0;
            if !self.done {
                let mut chunk = [0u8; 16 * 1024];
                let read = self.inner.read(&mut chunk)?;
                if read == 0 {
                    self.done = true;
                } else {
                    self.pending.extend_from_slice(&chunk[..read]);
                }
            }
            self.convert();
        }
        let available = &self.out[self.out_pos..];
        let n = available.len().min(buf.len());
        buf[..n].copy_from_slice(&available[..n]);
        self.out_pos += n;
        Ok(n)
    }
}

pub type XmlReader<R> = Reader<BufReader<LossyUtf8<R>>>;

/// A streaming reader over `source`. Empty elements are expanded, so every
/// element arrives as a start and an end, and text is left untrimmed for
/// the caller to judge.
pub fn reader<R: Read>(source: R) -> XmlReader<R> {
    let mut reader = Reader::from_reader(BufReader::new(LossyUtf8::new(source)));
    let config = reader.config_mut();
    config.expand_empty_elements = true;
    config.check_end_names = false;
    reader
}

pub fn parse_error(what: &str, error: &quick_xml::Error, position: u64) -> CoreError {
    CoreError::Parse(format!("{what}: {error} (at byte {position})"))
}

/// The value of attribute `name`, entity references resolved. A malformed
/// attribute elsewhere in the tag does not hide the ones that are sound.
pub fn attr(start: &BytesStart<'_>, name: &str) -> Option<String> {
    start
        .attributes()
        .with_checks(false)
        .filter_map(Result::ok)
        .find(|a| a.key.as_ref() == name)
        .and_then(|a| {
            a.normalized_value(quick_xml::XmlVersion::Implicit1_0)
                .ok()
                .map(std::borrow::Cow::into_owned)
        })
}

/// A non-empty attribute.
pub fn attr_text(start: &BytesStart<'_>, name: &str) -> Option<String> {
    attr(start, name).filter(|v| !v.trim().is_empty())
}

pub fn attr_number<T: std::str::FromStr>(start: &BytesStart<'_>, name: &str) -> Option<T> {
    attr(start, name).and_then(|v| v.trim().parse().ok())
}

/// The element's name as text.
pub fn name_of(start: &BytesStart<'_>) -> String {
    start.name().as_ref().to_string()
}

/// Append what a text-bearing event contributes to an element's content.
/// Entity and character references arrive as events of their own.
pub fn push_text(event: &Event<'_>, out: &mut String) {
    match event {
        Event::Text(text) => out.push_str(text),
        Event::CData(data) => out.push_str(data),
        Event::GeneralRef(reference) => match reference.resolve_char_ref() {
            Ok(Some(ch)) => out.push(ch),
            Ok(None) => match quick_xml::escape::resolve_predefined_entity(reference) {
                Some(resolved) => out.push_str(resolved),
                None => {
                    out.push('&');
                    out.push_str(reference);
                    out.push(';');
                }
            },
            Err(_) => out.push('\u{FFFD}'),
        },
        _ => {}
    }
}

/// Read up to the end of the element whose start tag was just consumed and
/// return its text content, nested markup dropped.
pub fn element_text<R: BufRead>(
    reader: &mut Reader<R>,
    buf: &mut Vec<u8>,
) -> Result<String, quick_xml::Error> {
    let mut text = String::new();
    let mut depth = 0usize;
    loop {
        buf.clear();
        match reader.read_event_into(buf)? {
            Event::Start(_) => depth += 1,
            Event::End(_) if depth == 0 => return Ok(text),
            Event::End(_) => depth -= 1,
            Event::Eof => return Ok(text),
            event => push_text(&event, &mut text),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lossy(bytes: &[u8]) -> String {
        let mut out = String::new();
        LossyUtf8::new(bytes).read_to_string(&mut out).unwrap();
        out
    }

    #[test]
    fn invalid_bytes_become_replacement_characters() {
        assert_eq!(lossy(b"plain"), "plain");
        assert_eq!(lossy(b"caf\xe9 ok"), "caf\u{FFFD} ok");
        assert_eq!(lossy("naïve".as_bytes()), "naïve");
        // A character cut off by the end of the input.
        assert_eq!(lossy(b"end\xc3"), "end\u{FFFD}");
    }

    #[test]
    fn characters_split_across_reads_survive() {
        struct OneByte<'a>(&'a [u8]);
        impl Read for OneByte<'_> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let Some((first, rest)) = self.0.split_first() else {
                    return Ok(0);
                };
                buf[0] = *first;
                self.0 = rest;
                Ok(1)
            }
        }
        let mut out = String::new();
        LossyUtf8::new(OneByte("señal ✓".as_bytes()))
            .read_to_string(&mut out)
            .unwrap();
        assert_eq!(out, "señal ✓");
    }

    #[test]
    fn element_text_resolves_references() {
        let mut xml = reader(&b"<a>x &amp; y &#65;<b>in</b><![CDATA[<raw>]]></a>"[..]);
        let mut buf = Vec::new();
        assert!(matches!(
            xml.read_event_into(&mut buf).unwrap(),
            Event::Start(_)
        ));
        assert_eq!(element_text(&mut xml, &mut buf).unwrap(), "x & y Ain<raw>");
    }

    #[test]
    fn attributes_unescape() {
        let mut xml = reader(&br#"<run args="nmap -&#45;top &amp; x" n="7"/>"#[..]);
        let mut buf = Vec::new();
        let Event::Start(start) = xml.read_event_into(&mut buf).unwrap() else {
            panic!("expected a start tag");
        };
        assert_eq!(attr(&start, "args").as_deref(), Some("nmap --top & x"));
        assert_eq!(attr_number::<u32>(&start, "n"), Some(7));
        assert_eq!(attr(&start, "missing"), None);
    }
}
