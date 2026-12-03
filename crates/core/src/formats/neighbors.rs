//! ARP and neighbour tables copied off a device.

use super::model::Survey;
use super::Format;

pub fn looks_like(_text: &str) -> bool {
    false
}

pub fn read(_text: &str) -> Survey {
    Survey::new(Format::NeighborTable)
}
