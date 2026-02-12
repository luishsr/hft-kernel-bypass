//! Checksum utilities.
//!
//! In production with DPDK, checksums are offloaded to NIC hardware
//! via ol_flags (RTE_MBUF_F_TX_IP_CKSUM, RTE_MBUF_F_TX_TCP_CKSUM).
//! These software implementations are provided for testing and validation only.

/// Compute the ones-complement checksum used by IP and TCP.
///
/// Operates on 16-bit words. If the data has an odd length, the last byte
/// is padded with zero.
#[inline]
pub fn ones_complement_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;

    // Process 16-bit words
    while i + 1 < data.len() {
        sum += u16::from_be_bytes([data[i], data[i + 1]]) as u32;
        i += 2;
    }

    // Handle odd byte
    if i < data.len() {
        sum += (data[i] as u32) << 8;
    }

    // Fold 32-bit sum to 16 bits
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !sum as u16
}

/// Compute IPv4 header checksum.
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    // Zero out the checksum field (bytes 10-11) before computing
    let mut buf = [0u8; 60]; // max IP header with options
    let len = header.len().min(60);
    buf[..len].copy_from_slice(&header[..len]);
    buf[10] = 0;
    buf[11] = 0;
    ones_complement_checksum(&buf[..len])
}

/// Compute TCP checksum with pseudo-header.
pub fn tcp_checksum(src_addr: u32, dst_addr: u32, tcp_segment: &[u8]) -> u16 {
    let tcp_len = tcp_segment.len() as u16;

    // Build pseudo-header
    let mut pseudo = [0u8; 12];
    pseudo[0..4].copy_from_slice(&src_addr.to_be_bytes());
    pseudo[4..8].copy_from_slice(&dst_addr.to_be_bytes());
    pseudo[8] = 0; // reserved
    pseudo[9] = 6; // protocol TCP
    pseudo[10..12].copy_from_slice(&tcp_len.to_be_bytes());

    // Sum pseudo-header + TCP segment
    let mut sum: u32 = 0;

    // Pseudo-header
    let mut i = 0;
    while i + 1 < pseudo.len() {
        sum += u16::from_be_bytes([pseudo[i], pseudo[i + 1]]) as u32;
        i += 2;
    }

    // TCP segment (with checksum field zeroed)
    i = 0;
    while i + 1 < tcp_segment.len() {
        if i == 16 {
            // Skip checksum field (bytes 16-17)
            i += 2;
            continue;
        }
        sum += u16::from_be_bytes([tcp_segment[i], tcp_segment[i + 1]]) as u32;
        i += 2;
    }
    if i < tcp_segment.len() {
        sum += (tcp_segment[i] as u32) << 8;
    }

    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    !sum as u16
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ones_complement_basic() {
        // RFC 1071 example
        let data = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7];
        let cksum = ones_complement_checksum(&data);
        assert_eq!(cksum, 0x220d);
    }

    #[test]
    fn ipv4_checksum_valid() {
        // Standard IPv4 header
        let mut header = [0u8; 20];
        header[0] = 0x45;
        header[1] = 0x00;
        header[2..4].copy_from_slice(&40u16.to_be_bytes()); // total length
        header[8] = 64; // TTL
        header[9] = 6; // TCP
        header[12..16].copy_from_slice(&0x0A000001u32.to_be_bytes());
        header[16..20].copy_from_slice(&0x0A000002u32.to_be_bytes());

        let cksum = ipv4_checksum(&header);
        // Verify: recompute with checksum in place should give 0
        header[10..12].copy_from_slice(&cksum.to_be_bytes());
        assert_eq!(ones_complement_checksum(&header), 0);
    }

    #[test]
    fn ones_complement_odd_length() {
        let data = [0x01, 0x02, 0x03];
        let _ = ones_complement_checksum(&data); // Should not panic
    }
}
