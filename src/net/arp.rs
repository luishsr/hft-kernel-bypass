//! ARP responder for the userspace stack.
//!
//! Since the kernel doesn't see our NIC, we must respond to ARP requests
//! ourselves. The exchange gateway (or upstream switch) will ARP for our
//! IP before sending TCP packets, and will periodically re-ARP to refresh
//! its table.

pub const ARP_HARDWARE_ETHERNET: u16 = 1;
pub const ARP_OPERATION_REQUEST: u16 = 1;
pub const ARP_OPERATION_REPLY: u16 = 2;
pub const ARP_PACKET_LEN: usize = 28; // For IPv4 over Ethernet

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct ArpPacket {
    pub hardware_type: u16,
    pub protocol_type: u16,
    pub hw_addr_len: u8,
    pub proto_addr_len: u8,
    pub operation: u16,
    pub sender_hw_addr: [u8; 6],
    pub sender_proto_addr: u32,
    pub target_hw_addr: [u8; 6],
    pub target_proto_addr: u32,
}

impl ArpPacket {
    #[inline(always)]
    pub fn parse(data: &[u8]) -> Option<&Self> {
        if data.len() < ARP_PACKET_LEN {
            return None;
        }
        Some(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn operation(&self) -> u16 {
        u16::from_be(self.operation)
    }

    #[inline(always)]
    pub fn sender_ip(&self) -> u32 {
        u32::from_be(self.sender_proto_addr)
    }

    #[inline(always)]
    pub fn target_ip(&self) -> u32 {
        u32::from_be(self.target_proto_addr)
    }

    #[inline(always)]
    pub fn hardware_type(&self) -> u16 {
        u16::from_be(self.hardware_type)
    }
}

/// Build an ARP reply in the provided buffer.
///
/// Returns the number of bytes written, or None if the buffer is too small.
/// The reply is a full Ethernet frame (ETH header + ARP payload).
pub fn build_arp_reply(
    buf: &mut [u8],
    our_mac: &[u8; 6],
    our_ip: u32,
    request: &ArpPacket,
) -> Option<usize> {
    use crate::net::ethernet::{ETH_HEADER_LEN, ETHERTYPE_ARP};

    let total_len = ETH_HEADER_LEN + ARP_PACKET_LEN;
    if buf.len() < total_len {
        return None;
    }

    // Ethernet header: reply to sender
    buf[0..6].copy_from_slice(&request.sender_hw_addr);
    buf[6..12].copy_from_slice(our_mac);
    buf[12..14].copy_from_slice(&ETHERTYPE_ARP.to_be_bytes());

    // ARP reply
    let arp = &mut buf[ETH_HEADER_LEN..];
    arp[0..2].copy_from_slice(&ARP_HARDWARE_ETHERNET.to_be_bytes());
    arp[2..4].copy_from_slice(&0x0800u16.to_be_bytes()); // IPv4
    arp[4] = 6; // HW addr len
    arp[5] = 4; // Proto addr len
    arp[6..8].copy_from_slice(&ARP_OPERATION_REPLY.to_be_bytes());
    arp[8..14].copy_from_slice(our_mac);
    arp[14..18].copy_from_slice(&our_ip.to_be_bytes());
    arp[18..24].copy_from_slice(&request.sender_hw_addr);
    arp[24..28].copy_from_slice(&request.sender_proto_addr.to_be_bytes());

    Some(total_len)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::net::ethernet::ETH_HEADER_LEN;

    fn make_arp_request(sender_mac: [u8; 6], sender_ip: u32, target_ip: u32) -> [u8; 28] {
        let mut buf = [0u8; 28];
        buf[0..2].copy_from_slice(&ARP_HARDWARE_ETHERNET.to_be_bytes());
        buf[2..4].copy_from_slice(&0x0800u16.to_be_bytes());
        buf[4] = 6;
        buf[5] = 4;
        buf[6..8].copy_from_slice(&ARP_OPERATION_REQUEST.to_be_bytes());
        buf[8..14].copy_from_slice(&sender_mac);
        buf[14..18].copy_from_slice(&sender_ip.to_be_bytes());
        buf[18..24].copy_from_slice(&[0; 6]); // target hw unknown
        buf[24..28].copy_from_slice(&target_ip.to_be_bytes());
        buf
    }

    #[test]
    fn parse_arp_request() {
        let sender_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let data = make_arp_request(sender_mac, 0x0A000001, 0x0A000002);

        let arp = ArpPacket::parse(&data).unwrap();
        assert_eq!(arp.operation(), ARP_OPERATION_REQUEST);
        assert_eq!(arp.hardware_type(), ARP_HARDWARE_ETHERNET);
        assert_eq!(arp.sender_ip(), 0x0A000001);
        assert_eq!(arp.target_ip(), 0x0A000002);
        assert_eq!(arp.sender_hw_addr, sender_mac);
    }

    #[test]
    fn parse_too_short() {
        assert!(ArpPacket::parse(&[0u8; 20]).is_none());
    }

    #[test]
    fn build_reply() {
        let sender_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
        let our_mac = [0x11, 0x22, 0x33, 0x44, 0x55, 0x66];
        let our_ip = 0x0A000002u32;

        let request_data = make_arp_request(sender_mac, 0x0A000001, our_ip);
        let request = ArpPacket::parse(&request_data).unwrap();

        let mut reply_buf = [0u8; 128];
        let len = build_arp_reply(&mut reply_buf, &our_mac, our_ip, request).unwrap();
        assert_eq!(len, ETH_HEADER_LEN + ARP_PACKET_LEN);

        // Verify Ethernet header
        assert_eq!(&reply_buf[0..6], &sender_mac); // dst = requester
        assert_eq!(&reply_buf[6..12], &our_mac); // src = us

        // Verify ARP reply
        let reply_arp = ArpPacket::parse(&reply_buf[ETH_HEADER_LEN..]).unwrap();
        assert_eq!(reply_arp.operation(), ARP_OPERATION_REPLY);
        assert_eq!(reply_arp.sender_hw_addr, our_mac);
        assert_eq!(reply_arp.sender_ip(), our_ip);
    }

    #[test]
    fn build_reply_buffer_too_small() {
        let request_data = make_arp_request([0; 6], 0, 0);
        let request = ArpPacket::parse(&request_data).unwrap();
        let mut tiny_buf = [0u8; 10];
        assert!(build_arp_reply(&mut tiny_buf, &[0; 6], 0, request).is_none());
    }
}
