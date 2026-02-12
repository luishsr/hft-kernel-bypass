//! IPv4 header parsing — zero-copy, zero-allocation.

pub const IP_HEADER_MIN_LEN: usize = 20;
pub const IP_PROTO_TCP: u8 = 6;

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct Ipv4Header {
    pub version_ihl: u8,
    pub dscp_ecn: u8,
    pub total_length: u16,
    pub identification: u16,
    pub flags_fragment: u16,
    pub ttl: u8,
    pub protocol: u8,
    pub checksum: u16,
    pub src_addr: u32,
    pub dst_addr: u32,
}

impl Ipv4Header {
    #[inline(always)]
    pub fn parse(data: &[u8]) -> Option<&Self> {
        if data.len() < IP_HEADER_MIN_LEN {
            return None;
        }
        Some(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn header_len(&self) -> usize {
        ((self.version_ihl & 0x0F) as usize) * 4
    }

    #[inline(always)]
    pub fn total_length(&self) -> u16 {
        u16::from_be(self.total_length)
    }

    #[inline(always)]
    pub fn ecn(&self) -> u8 {
        self.dscp_ecn & 0x03
    }

    #[inline(always)]
    pub fn protocol(&self) -> u8 {
        self.protocol
    }

    #[inline(always)]
    pub fn src_addr(&self) -> u32 {
        u32::from_be(self.src_addr)
    }

    #[inline(always)]
    pub fn dst_addr(&self) -> u32 {
        u32::from_be(self.dst_addr)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_ipv4_header() -> [u8; 20] {
        let mut h = [0u8; 20];
        h[0] = 0x45; // version=4, IHL=5 (20 bytes)
        h[1] = 0x02; // DSCP=0, ECN=10 (ECT(0))
        // total_length = 60
        h[2..4].copy_from_slice(&60u16.to_be_bytes());
        h[8] = 64; // TTL
        h[9] = 6; // TCP
        // src_addr = 10.0.0.1
        h[12..16].copy_from_slice(&0x0A000001u32.to_be_bytes());
        // dst_addr = 10.0.0.2
        h[16..20].copy_from_slice(&0x0A000002u32.to_be_bytes());
        h
    }

    #[test]
    fn parse_valid_header() {
        let data = make_ipv4_header();
        let hdr = Ipv4Header::parse(&data).unwrap();
        assert_eq!(hdr.header_len(), 20);
        assert_eq!(hdr.total_length(), 60);
        assert_eq!(hdr.protocol(), IP_PROTO_TCP);
        assert_eq!(hdr.ecn(), 0b10);
        assert_eq!(hdr.src_addr(), 0x0A000001);
        assert_eq!(hdr.dst_addr(), 0x0A000002);
    }

    #[test]
    fn parse_with_options() {
        let mut data = [0u8; 24];
        data[0] = 0x46; // IHL=6 (24 bytes with options)
        let hdr = Ipv4Header::parse(&data).unwrap();
        assert_eq!(hdr.header_len(), 24);
    }

    #[test]
    fn ecn_congestion_experienced() {
        let mut data = make_ipv4_header();
        data[1] = 0x03; // ECN = 11 (CE)
        let hdr = Ipv4Header::parse(&data).unwrap();
        assert_eq!(hdr.ecn(), 0b11);
    }

    #[test]
    fn parse_too_short() {
        assert!(Ipv4Header::parse(&[0u8; 19]).is_none());
    }
}
