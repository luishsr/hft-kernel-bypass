//! Ethernet frame parsing — zero-copy, zero-allocation.
//!
//! Parses Ethernet headers by casting byte slices into `repr(C, packed)`
//! struct references. Each parse compiles to a bounds check and a pointer cast.

pub const ETH_HEADER_LEN: usize = 14;
pub const ETHERTYPE_IPV4: u16 = 0x0800;
pub const ETHERTYPE_ARP: u16 = 0x0806;

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct EthHeader {
    pub dst_mac: [u8; 6],
    pub src_mac: [u8; 6],
    pub ethertype: u16,
}

impl EthHeader {
    #[inline(always)]
    pub fn parse(data: &[u8]) -> Option<&Self> {
        if data.len() < ETH_HEADER_LEN {
            return None;
        }
        // SAFETY: EthHeader is repr(C, packed) and we've verified length.
        Some(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn ethertype(&self) -> u16 {
        u16::from_be(self.ethertype)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_valid_ethernet_frame() {
        let frame: [u8; 14] = [
            0xff, 0xff, 0xff, 0xff, 0xff, 0xff, // dst MAC (broadcast)
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, // src MAC
            0x08, 0x00, // ethertype IPv4
        ];
        let hdr = EthHeader::parse(&frame).unwrap();
        assert_eq!(hdr.ethertype(), ETHERTYPE_IPV4);
        assert_eq!(hdr.dst_mac, [0xff; 6]);
        assert_eq!(hdr.src_mac, [0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    }

    #[test]
    fn parse_arp_ethertype() {
        let frame: [u8; 14] = [
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // dst
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, // src
            0x08, 0x06, // ARP
        ];
        let hdr = EthHeader::parse(&frame).unwrap();
        assert_eq!(hdr.ethertype(), ETHERTYPE_ARP);
    }

    #[test]
    fn parse_too_short() {
        let frame: [u8; 10] = [0; 10];
        assert!(EthHeader::parse(&frame).is_none());
    }

    #[test]
    fn parse_empty() {
        assert!(EthHeader::parse(&[]).is_none());
    }
}
