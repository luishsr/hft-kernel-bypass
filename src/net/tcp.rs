//! Minimal TCP state machine and packet transmission engine.
//!
//! Handles only the connection patterns needed for long-lived FIX sessions
//! to known exchange gateways, deliberately trading generality for speed.
//!
//! Omissions (by design): Nagle's algorithm, delayed ACKs, slow start,
//! full congestion control, out-of-order reassembly, silly window avoidance,
//! TIME_WAIT recycling. See the article for rationale and incident history.

use crate::dpdk::ffi as dpdk_ffi;
use crate::dpdk::mbuf::Mbuf;
use crate::net::ethernet::{ETH_HEADER_LEN, ETHERTYPE_IPV4};
use crate::net::ip::{Ipv4Header, IP_HEADER_MIN_LEN};

// ---- TCP Header Parsing ----

pub const TCP_HEADER_MIN_LEN: usize = 20;
pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_ECE: u8 = 0x40;
pub const TCP_CWR: u8 = 0x80;

#[repr(C, packed)]
#[derive(Clone, Copy)]
pub struct TcpHeader {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq_num: u32,
    pub ack_num: u32,
    pub data_offset_flags: u16,
    pub window: u16,
    pub checksum: u16,
    pub urgent_ptr: u16,
}

impl TcpHeader {
    #[inline(always)]
    pub fn parse(data: &[u8]) -> Option<&Self> {
        if data.len() < TCP_HEADER_MIN_LEN {
            return None;
        }
        Some(unsafe { &*(data.as_ptr() as *const Self) })
    }

    #[inline(always)]
    pub fn src_port(&self) -> u16 {
        u16::from_be(self.src_port)
    }

    #[inline(always)]
    pub fn dst_port(&self) -> u16 {
        u16::from_be(self.dst_port)
    }

    #[inline(always)]
    pub fn seq_num(&self) -> u32 {
        u32::from_be(self.seq_num)
    }

    #[inline(always)]
    pub fn ack_num(&self) -> u32 {
        u32::from_be(self.ack_num)
    }

    #[inline(always)]
    pub fn data_offset(&self) -> usize {
        ((u16::from_be(self.data_offset_flags) >> 12) as usize) * 4
    }

    #[inline(always)]
    pub fn flags(&self) -> u8 {
        (u16::from_be(self.data_offset_flags) & 0xFF) as u8
    }

    #[inline(always)]
    pub fn has_flag(&self, flag: u8) -> bool {
        self.flags() & flag != 0
    }

    #[inline(always)]
    pub fn window(&self) -> u16 {
        u16::from_be(self.window)
    }
}

// ---- Connection State ----

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpState {
    Closed,
    SynSent,
    Established,
    FinWait1,
    FinWait2,
    TimeWait,
}

/// 4-tuple connection identifier. Used as lookup key via perfect hashing.
#[derive(Debug, Clone, Copy, Hash, PartialEq, Eq)]
pub struct ConnKey {
    pub local_addr: u32,
    pub local_port: u16,
    pub remote_addr: u32,
    pub remote_port: u16,
}

/// Single TCP connection's state.
///
/// Hot fields are packed into the first cache line (64 bytes).
/// Cold fields (retransmit queue, stats) follow.
#[repr(C)]
pub struct TcpConnection {
    // === Cache line 0: Hot path (64 bytes) ===
    pub key: ConnKey,             // 12 bytes
    pub state: TcpState,          //  1 byte (enum)
    pub snd_nxt: u32,            //  4 bytes — next sequence to send
    pub snd_una: u32,            //  4 bytes — oldest unacknowledged
    pub rcv_nxt: u32,            //  4 bytes — next expected receive seq
    pub rcv_wnd: u16,            //  2 bytes — our advertised window
    pub snd_wnd: u16,            //  2 bytes — peer's advertised window
    pub last_ack_sent: u32,      //  4 bytes
    pub last_activity_tsc: u64,  //  8 bytes — TSC of last packet
    pub rtt_estimate_ns: u32,    //  4 bytes — smoothed RTT
    pub ecn_ce_count: u32,       //  4 bytes — ECN congestion signals

    // === Cache line 1+: Cold path ===
    pub retransmit_queue: RetransmitQueue,
    pub stats: ConnStats,
    pub rate_state: RateState,
}

/// Lightweight rate control based on ECN signals.
/// NOT full congestion control — just enough to back off when
/// the switch signals queue buildup via ECN CE marks.
pub struct RateState {
    /// Target inter-packet gap in TSC ticks. Increased on ECN CE,
    /// decayed back toward zero when signals clear.
    pub send_gap_tsc: u64,
    /// Timestamp of last ECN CE received.
    pub last_ce_tsc: u64,
    /// Number of CE marks in current measurement window.
    pub ce_in_window: u32,
    /// Total packets in current measurement window.
    pub packets_in_window: u32,
}

impl Default for RateState {
    fn default() -> Self {
        Self::new()
    }
}

impl RateState {
    pub fn new() -> Self {
        Self {
            send_gap_tsc: 0,
            last_ce_tsc: 0,
            ce_in_window: 0,
            packets_in_window: 0,
        }
    }
}

pub struct RetransmitQueue {
    entries: [Option<RetransmitEntry>; 16], // Fixed-size, no heap allocation
    head: usize,
    pub len: usize,
}

impl Default for RetransmitQueue {
    fn default() -> Self {
        Self::new()
    }
}

impl RetransmitQueue {
    pub fn new() -> Self {
        Self {
            entries: Default::default(),
            head: 0,
            len: 0,
        }
    }

    pub fn peek_front(&self) -> Option<&RetransmitEntry> {
        if self.len == 0 {
            return None;
        }
        self.entries[self.head].as_ref()
    }

    pub fn pop_front(&mut self) {
        if self.len == 0 {
            return;
        }
        self.entries[self.head] = None;
        self.head = (self.head + 1) % self.entries.len();
        self.len -= 1;
    }

    pub fn push_back(&mut self, entry: RetransmitEntry) -> bool {
        if self.len >= self.entries.len() {
            return false;
        }
        let idx = (self.head + self.len) % self.entries.len();
        self.entries[idx] = Some(entry);
        self.len += 1;
        true
    }
}

pub struct RetransmitEntry {
    pub seq: u32,
    pub data_len: u16,
    pub header_template: [u8; 66], // Pre-built ETH+IP+TCP headers
    pub sent_tsc: u64,
    pub retransmit_count: u8,
}

#[derive(Default)]
pub struct ConnStats {
    pub packets_rx: u64,
    pub packets_tx: u64,
    pub bytes_rx: u64,
    pub bytes_tx: u64,
    pub retransmits: u64,
    pub ecn_ce_marks: u64,
}

// ---- Segment Actions ----

#[derive(Debug)]
pub enum SegmentAction {
    Deliver {
        ack_immediately: bool,
        echo_ece: bool,
    },
    SendAck,
    Consumed,
    SendDuplicateAck,
    ConnectionReset,
    Drop,
}

// ---- TCP State Machine ----

impl TcpConnection {
    pub fn new(key: ConnKey) -> Self {
        Self {
            key,
            state: TcpState::Closed,
            snd_nxt: 0,
            snd_una: 0,
            rcv_nxt: 0,
            rcv_wnd: 65535,
            snd_wnd: 0,
            last_ack_sent: 0,
            last_activity_tsc: 0,
            rtt_estimate_ns: 1_000_000, // 1ms initial estimate
            ecn_ce_count: 0,
            retransmit_queue: RetransmitQueue::new(),
            stats: ConnStats::default(),
            rate_state: RateState::new(),
        }
    }

    /// Process an inbound TCP segment and return an action.
    #[inline(always)]
    pub fn on_segment(
        &mut self,
        ip: &Ipv4Header,
        tcp: &TcpHeader,
        payload: &[u8],
        now_tsc: u64,
    ) -> SegmentAction {
        self.last_activity_tsc = now_tsc;
        self.stats.packets_rx += 1;
        self.stats.bytes_rx += payload.len() as u64;

        // Check ECN Congestion Experienced (CE) in IP header
        if ip.ecn() == 0b11 {
            self.handle_ecn_ce(now_tsc);
        }

        match self.state {
            TcpState::Established => self.handle_established(tcp, payload),
            TcpState::SynSent => self.handle_syn_sent(tcp),
            TcpState::FinWait1 => self.handle_fin_wait1(tcp),
            TcpState::FinWait2 => self.handle_fin_wait2(tcp),
            _ => SegmentAction::Drop,
        }
    }

    #[inline(always)]
    fn handle_established(&mut self, tcp: &TcpHeader, payload: &[u8]) -> SegmentAction {
        let seg_seq = tcp.seq_num();
        let seg_ack = tcp.ack_num();
        let flags = tcp.flags();

        // Peer is signaling that it received our ECN CE echo
        if flags & TCP_CWR != 0 {
            // Peer acknowledged our ECE — we can stop echoing
        }

        // Fast path: in-order data with ACK
        if seg_seq == self.rcv_nxt && flags & TCP_ACK != 0 {
            if Self::seq_gt(seg_ack, self.snd_una) && Self::seq_leq(seg_ack, self.snd_nxt) {
                self.acknowledge_up_to(seg_ack);
            }

            self.snd_wnd = tcp.window();

            if !payload.is_empty() {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(payload.len() as u32);
                let echo_ece = self.ecn_ce_count > 0;
                return SegmentAction::Deliver {
                    ack_immediately: flags & TCP_PSH != 0,
                    echo_ece,
                };
            }

            // FIN can be combined with ACK on the same segment
            if flags & TCP_FIN != 0 {
                self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
                self.state = TcpState::TimeWait;
                return SegmentAction::SendAck;
            }

            return SegmentAction::Consumed;
        }

        if flags & TCP_FIN != 0 && seg_seq == self.rcv_nxt {
            self.rcv_nxt = self.rcv_nxt.wrapping_add(1);
            self.state = TcpState::TimeWait;
            return SegmentAction::SendAck;
        }

        if flags & TCP_RST != 0 {
            self.state = TcpState::Closed;
            return SegmentAction::ConnectionReset;
        }

        // Out-of-order — send duplicate ACK
        SegmentAction::SendDuplicateAck
    }

    fn handle_syn_sent(&mut self, tcp: &TcpHeader) -> SegmentAction {
        if tcp.has_flag(TCP_SYN) && tcp.has_flag(TCP_ACK) {
            self.rcv_nxt = tcp.seq_num().wrapping_add(1);
            self.snd_una = tcp.ack_num();
            self.snd_wnd = tcp.window();
            self.state = TcpState::Established;
            return SegmentAction::SendAck;
        }
        SegmentAction::Drop
    }

    fn handle_fin_wait1(&mut self, tcp: &TcpHeader) -> SegmentAction {
        if tcp.has_flag(TCP_ACK) {
            self.state = TcpState::FinWait2;
        }
        if tcp.has_flag(TCP_FIN) {
            self.rcv_nxt = tcp.seq_num().wrapping_add(1);
            self.state = TcpState::TimeWait;
            return SegmentAction::SendAck;
        }
        SegmentAction::Consumed
    }

    fn handle_fin_wait2(&mut self, tcp: &TcpHeader) -> SegmentAction {
        if tcp.has_flag(TCP_FIN) {
            self.rcv_nxt = tcp.seq_num().wrapping_add(1);
            self.state = TcpState::TimeWait;
            return SegmentAction::SendAck;
        }
        SegmentAction::Consumed
    }

    /// Handle ECN Congestion Experienced mark from IP header.
    ///
    /// This is our minimal congestion response. When the switch marks
    /// a packet with CE, it means queue depth is building. We increase
    /// the inter-packet send gap to reduce our rate, similar to DCTCP's
    /// approach but much simpler.
    fn handle_ecn_ce(&mut self, now_tsc: u64) {
        self.ecn_ce_count += 1;
        self.stats.ecn_ce_marks += 1;
        self.rate_state.ce_in_window += 1;
        self.rate_state.last_ce_tsc = now_tsc;

        // Increase send gap: DCTCP-inspired proportional response.
        if self.rate_state.packets_in_window > 0 {
            let ce_fraction = self.rate_state.ce_in_window as f64
                / self.rate_state.packets_in_window as f64;
            // At 100% CE marking, impose a 2us inter-packet gap (~6000 TSC at 3GHz)
            self.rate_state.send_gap_tsc = (6000.0 * ce_fraction) as u64;
        }
    }

    /// Called periodically to decay the send gap when CE signals clear.
    pub fn decay_rate_control(&mut self, now_tsc: u64, tsc_hz: u64) {
        // If no CE in the last 1ms, halve the send gap
        let one_ms_tsc = tsc_hz / 1000;
        if now_tsc.wrapping_sub(self.rate_state.last_ce_tsc) > one_ms_tsc {
            self.rate_state.send_gap_tsc /= 2;
            self.rate_state.ce_in_window = 0;
            self.rate_state.packets_in_window = 0;
        }
    }

    #[inline(always)]
    fn acknowledge_up_to(&mut self, ack: u32) {
        self.snd_una = ack;
        // Retire acknowledged entries from retransmit queue
        while self.retransmit_queue.len > 0 {
            if let Some(front) = self.retransmit_queue.peek_front() {
                let end_seq = front.seq.wrapping_add(front.data_len as u32);
                if Self::seq_leq(end_seq, ack) {
                    self.retransmit_queue.pop_front();
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }

    #[inline(always)]
    pub fn seq_gt(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) > 0
    }

    #[inline(always)]
    pub fn seq_leq(a: u32, b: u32) -> bool {
        (a.wrapping_sub(b) as i32) <= 0
    }
}

// ---- Packet Transmission ----

pub struct TcpTxEngine {
    pub local_mac: [u8; 6],
    pub gateway_mac: [u8; 6],
    pub mempool: *mut dpdk_ffi::rte_mempool,
    pub port_id: u16,
    pub tx_queue_id: u16,
}

#[derive(Debug)]
pub enum TxError {
    MbufExhausted,
    BufferTooSmall,
    TxRingFull,
    RateControlled,
}

impl std::fmt::Display for TxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            TxError::MbufExhausted => write!(f, "mbuf pool exhausted"),
            TxError::BufferTooSmall => write!(f, "mbuf buffer too small"),
            TxError::TxRingFull => write!(f, "TX ring full"),
            TxError::RateControlled => write!(f, "rate controlled by ECN"),
        }
    }
}

impl TcpTxEngine {
    /// Build and transmit a TCP segment with optional payload.
    #[inline]
    pub fn send_segment(
        &self,
        conn: &mut TcpConnection,
        flags: u8,
        payload: Option<&[u8]>,
    ) -> Result<usize, TxError> {
        // Respect ECN-based rate control
        if conn.rate_state.send_gap_tsc > 0 {
            #[cfg(target_arch = "x86_64")]
            {
                let now = unsafe { std::arch::x86_64::_rdtsc() };
                let elapsed = now.wrapping_sub(conn.last_activity_tsc);
                if elapsed < conn.rate_state.send_gap_tsc {
                    return Err(TxError::RateControlled);
                }
            }
        }

        let payload_len = payload.map_or(0, |p| p.len());
        let total_len = ETH_HEADER_LEN + IP_HEADER_MIN_LEN + TCP_HEADER_MIN_LEN + payload_len;

        let mbuf_ptr = unsafe { dpdk_ffi::rte_pktmbuf_alloc(self.mempool) };
        if mbuf_ptr.is_null() {
            return Err(TxError::MbufExhausted);
        }

        let mut mbuf = unsafe { Mbuf::from_raw(mbuf_ptr) };
        let buf = mbuf.data_mut();

        if buf.len() < total_len {
            return Err(TxError::BufferTooSmall);
        }

        // ---- Ethernet ----
        buf[0..6].copy_from_slice(&self.gateway_mac);
        buf[6..12].copy_from_slice(&self.local_mac);
        buf[12..14].copy_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

        // ---- IPv4 ----
        let ip = &mut buf[ETH_HEADER_LEN..];
        ip[0] = 0x45; // version=4, IHL=5
        ip[1] = 0x02; // DSCP=0, ECN=10 (ECT(0)) — we support ECN
        let ip_total = (IP_HEADER_MIN_LEN + TCP_HEADER_MIN_LEN + payload_len) as u16;
        ip[2..4].copy_from_slice(&ip_total.to_be_bytes());
        ip[4..6].copy_from_slice(&0u16.to_be_bytes()); // identification
        ip[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
        ip[8] = 64; // TTL
        ip[9] = 6; // TCP
        ip[10..12].copy_from_slice(&0u16.to_be_bytes()); // Checksum (HW offload)
        ip[12..16].copy_from_slice(&conn.key.local_addr.to_be_bytes());
        ip[16..20].copy_from_slice(&conn.key.remote_addr.to_be_bytes());

        // ---- TCP ----
        let tcp = &mut buf[ETH_HEADER_LEN + IP_HEADER_MIN_LEN..];
        tcp[0..2].copy_from_slice(&conn.key.local_port.to_be_bytes());
        tcp[2..4].copy_from_slice(&conn.key.remote_port.to_be_bytes());
        tcp[4..8].copy_from_slice(&conn.snd_nxt.to_be_bytes());
        tcp[8..12].copy_from_slice(&conn.rcv_nxt.to_be_bytes());
        let data_offset_flags: u16 = (5 << 12) | (flags as u16);
        tcp[12..14].copy_from_slice(&data_offset_flags.to_be_bytes());
        tcp[14..16].copy_from_slice(&conn.rcv_wnd.to_be_bytes());
        tcp[16..18].copy_from_slice(&0u16.to_be_bytes()); // Checksum (HW offload)
        tcp[18..20].copy_from_slice(&0u16.to_be_bytes()); // Urgent pointer

        if let Some(data) = payload {
            let offset = ETH_HEADER_LEN + IP_HEADER_MIN_LEN + TCP_HEADER_MIN_LEN;
            buf[offset..offset + data.len()].copy_from_slice(data);
            conn.snd_nxt = conn.snd_nxt.wrapping_add(data.len() as u32);
        }

        // Packet metadata for HW checksum offload
        unsafe {
            (*mbuf_ptr).data_len = total_len as u16;
            (*mbuf_ptr).pkt_len = total_len as u32;
            (*mbuf_ptr).ol_flags |= dpdk_ffi::RTE_MBUF_F_TX_IP_CKSUM
                | dpdk_ffi::RTE_MBUF_F_TX_TCP_CKSUM
                | dpdk_ffi::RTE_MBUF_F_TX_IPV4;
            (*mbuf_ptr).l2_len = ETH_HEADER_LEN as u64;
            (*mbuf_ptr).l3_len = IP_HEADER_MIN_LEN as u64;
        }

        let mut tx_ptr = mbuf.into_raw();
        let sent = unsafe {
            dpdk_ffi::rte_eth_tx_burst(self.port_id, self.tx_queue_id, &mut tx_ptr, 1)
        };

        if sent == 0 {
            unsafe {
                dpdk_ffi::rte_pktmbuf_free(tx_ptr);
            }
            return Err(TxError::TxRingFull);
        }

        conn.stats.packets_tx += 1;
        conn.stats.bytes_tx += payload_len as u64;
        conn.rate_state.packets_in_window += 1;

        Ok(payload_len)
    }
}

// ---- Connection Table ----

/// Connection lookup table.
///
/// In production this would use a perfect hash or direct-index scheme
/// for O(1) lookup. For this implementation we use a Vec-based linear
/// scan — acceptable for the small number of connections (< 10) typical
/// in a single trading process.
pub struct ConnectionTable {
    entries: Vec<ConnectionEntry>,
}

pub struct ConnectionEntry {
    pub key: ConnKey,
    pub tcp: TcpConnection,
    pub fix_session: crate::protocol::fix::FixSession,
}

impl Default for ConnectionTable {
    fn default() -> Self {
        Self::new()
    }
}

impl ConnectionTable {
    pub fn new() -> Self {
        Self {
            entries: Vec::with_capacity(16),
        }
    }

    #[inline(always)]
    pub fn get_mut(&mut self, key: &ConnKey) -> Option<&mut ConnectionEntry> {
        self.entries.iter_mut().find(|e| &e.key == key)
    }

    pub fn insert(&mut self, entry: ConnectionEntry) {
        self.entries.push(entry);
    }

    pub fn remove(&mut self, key: &ConnKey) {
        self.entries.retain(|e| &e.key != key);
    }

    pub fn iter_mut(&mut self) -> impl Iterator<Item = &mut ConnectionEntry> {
        self.entries.iter_mut()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

// ---- Utility ----

/// Convert TSC delta to nanoseconds.
#[inline(always)]
pub fn tsc_to_ns(tsc_delta: u64, tsc_hz: u64) -> u64 {
    if tsc_hz == 0 {
        return 0;
    }
    (tsc_delta as u128 * 1_000_000_000 / tsc_hz as u128) as u64
}

#[cfg(test)]
mod tests {
    use super::*;

    // ---- Header Parsing Tests ----

    fn make_tcp_header(
        src_port: u16,
        dst_port: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        window: u16,
    ) -> [u8; 20] {
        let mut h = [0u8; 20];
        h[0..2].copy_from_slice(&src_port.to_be_bytes());
        h[2..4].copy_from_slice(&dst_port.to_be_bytes());
        h[4..8].copy_from_slice(&seq.to_be_bytes());
        h[8..12].copy_from_slice(&ack.to_be_bytes());
        let doff_flags: u16 = (5 << 12) | (flags as u16);
        h[12..14].copy_from_slice(&doff_flags.to_be_bytes());
        h[14..16].copy_from_slice(&window.to_be_bytes());
        h
    }

    fn make_ipv4_header_ecn(ecn: u8) -> [u8; 20] {
        let mut h = [0u8; 20];
        h[0] = 0x45;
        h[1] = ecn; // ECN in low 2 bits
        h[2..4].copy_from_slice(&40u16.to_be_bytes());
        h[8] = 64;
        h[9] = 6;
        h[12..16].copy_from_slice(&0x0A000001u32.to_be_bytes());
        h[16..20].copy_from_slice(&0x0A000002u32.to_be_bytes());
        h
    }

    #[test]
    fn parse_tcp_header() {
        let data = make_tcp_header(8080, 9090, 1000, 2000, TCP_ACK | TCP_PSH, 32768);
        let hdr = TcpHeader::parse(&data).unwrap();
        assert_eq!(hdr.src_port(), 8080);
        assert_eq!(hdr.dst_port(), 9090);
        assert_eq!(hdr.seq_num(), 1000);
        assert_eq!(hdr.ack_num(), 2000);
        assert!(hdr.has_flag(TCP_ACK));
        assert!(hdr.has_flag(TCP_PSH));
        assert!(!hdr.has_flag(TCP_SYN));
        assert_eq!(hdr.data_offset(), 20);
        assert_eq!(hdr.window(), 32768);
    }

    #[test]
    fn parse_tcp_too_short() {
        assert!(TcpHeader::parse(&[0u8; 19]).is_none());
    }

    #[test]
    fn parse_syn_ack_flags() {
        let data = make_tcp_header(80, 12345, 500, 100, TCP_SYN | TCP_ACK, 8192);
        let hdr = TcpHeader::parse(&data).unwrap();
        assert!(hdr.has_flag(TCP_SYN));
        assert!(hdr.has_flag(TCP_ACK));
        assert!(!hdr.has_flag(TCP_FIN));
        assert!(!hdr.has_flag(TCP_RST));
    }

    // ---- Sequence Number Tests ----

    #[test]
    fn seq_comparison_basic() {
        assert!(TcpConnection::seq_gt(100, 50));
        assert!(!TcpConnection::seq_gt(50, 100));
        assert!(TcpConnection::seq_leq(50, 100));
        assert!(TcpConnection::seq_leq(100, 100));
    }

    #[test]
    fn seq_comparison_wraparound() {
        // Wrapping case: 0xFFFFFF00 + 0x200 = 0x100
        assert!(TcpConnection::seq_gt(0x100, 0xFFFFFF00));
        assert!(TcpConnection::seq_leq(0xFFFFFF00, 0x100));
    }

    // ---- TCP State Machine Tests ----

    fn test_key() -> ConnKey {
        ConnKey {
            local_addr: 0x0A000001,
            local_port: 8080,
            remote_addr: 0x0A000002,
            remote_port: 9090,
        }
    }

    #[test]
    fn syn_sent_to_established() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::SynSent;
        conn.snd_nxt = 100;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 500, 100, TCP_SYN | TCP_ACK, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let action = conn.on_segment(ip, tcp, &[], 1000);
        assert!(matches!(action, SegmentAction::SendAck));
        assert_eq!(conn.state, TcpState::Established);
        assert_eq!(conn.rcv_nxt, 501); // SYN consumes 1 seq
        assert_eq!(conn.snd_una, 100);
        assert_eq!(conn.snd_wnd, 32768);
    }

    #[test]
    fn established_receive_data() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 600;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 1000, 600, TCP_ACK | TCP_PSH, 16384);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let payload = b"Hello, world!";
        let action = conn.on_segment(ip, tcp, payload, 2000);

        match action {
            SegmentAction::Deliver {
                ack_immediately: true,
                echo_ece: false,
            } => {}
            _ => panic!("expected Deliver with ack_immediately, got {:?}", action),
        }
        assert_eq!(conn.rcv_nxt, 1000 + payload.len() as u32);
        assert_eq!(conn.snd_una, 600);
        assert_eq!(conn.snd_wnd, 16384);
    }

    #[test]
    fn established_pure_ack() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 600;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 1000, 550, TCP_ACK, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let action = conn.on_segment(ip, tcp, &[], 3000);
        assert!(matches!(action, SegmentAction::Consumed));
        assert_eq!(conn.snd_una, 550);
    }

    #[test]
    fn established_out_of_order() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 600;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        // Seq 2000 — out of order (expected 1000)
        let tcp_data = make_tcp_header(9090, 8080, 2000, 600, TCP_ACK | TCP_PSH, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let action = conn.on_segment(ip, tcp, b"data", 4000);
        assert!(matches!(action, SegmentAction::SendDuplicateAck));
    }

    #[test]
    fn established_fin_received() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 500;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 1000, 500, TCP_FIN | TCP_ACK, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let action = conn.on_segment(ip, tcp, &[], 5000);
        assert!(matches!(action, SegmentAction::SendAck));
        assert_eq!(conn.state, TcpState::TimeWait);
        assert_eq!(conn.rcv_nxt, 1001);
    }

    #[test]
    fn established_rst_received() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 500;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 5000, 0, TCP_RST, 0);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let action = conn.on_segment(ip, tcp, &[], 6000);
        assert!(matches!(action, SegmentAction::ConnectionReset));
        assert_eq!(conn.state, TcpState::Closed);
    }

    #[test]
    fn ecn_ce_triggers_rate_control() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 600;
        conn.rate_state.packets_in_window = 100;

        let ip_data = make_ipv4_header_ecn(0b11); // CE
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 1000, 600, TCP_ACK, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        conn.on_segment(ip, tcp, &[], 7000);

        assert_eq!(conn.ecn_ce_count, 1);
        assert_eq!(conn.stats.ecn_ce_marks, 1);
        assert!(conn.rate_state.send_gap_tsc > 0);
    }

    #[test]
    fn ecn_deliver_echoes_ece() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 600;
        conn.ecn_ce_count = 3; // Previous CE marks

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 1000, 600, TCP_ACK | TCP_PSH, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        let action = conn.on_segment(ip, tcp, b"data", 8000);
        match action {
            SegmentAction::Deliver {
                echo_ece: true, ..
            } => {}
            _ => panic!("expected Deliver with echo_ece=true"),
        }
    }

    #[test]
    fn rate_decay() {
        let mut conn = TcpConnection::new(test_key());
        conn.rate_state.send_gap_tsc = 6000;
        conn.rate_state.last_ce_tsc = 0;

        let tsc_hz = 3_000_000_000u64;
        let now = tsc_hz / 500; // 2ms later

        conn.decay_rate_control(now, tsc_hz);
        assert_eq!(conn.rate_state.send_gap_tsc, 3000); // Halved
    }

    #[test]
    fn fin_wait_transitions() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::FinWait1;
        conn.rcv_nxt = 1000;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        // Receive ACK of our FIN
        let tcp_data = make_tcp_header(9090, 8080, 1000, 600, TCP_ACK, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();
        conn.on_segment(ip, tcp, &[], 9000);
        assert_eq!(conn.state, TcpState::FinWait2);

        // Receive peer's FIN
        let tcp_data = make_tcp_header(9090, 8080, 1000, 600, TCP_FIN, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();
        let action = conn.on_segment(ip, tcp, &[], 10000);
        assert!(matches!(action, SegmentAction::SendAck));
        assert_eq!(conn.state, TcpState::TimeWait);
    }

    // ---- Retransmit Queue Tests ----

    #[test]
    fn retransmit_queue_push_pop() {
        let mut q = RetransmitQueue::new();
        assert_eq!(q.len, 0);
        assert!(q.peek_front().is_none());

        let entry = RetransmitEntry {
            seq: 1000,
            data_len: 100,
            header_template: [0; 66],
            sent_tsc: 5000,
            retransmit_count: 0,
        };
        assert!(q.push_back(entry));
        assert_eq!(q.len, 1);

        let front = q.peek_front().unwrap();
        assert_eq!(front.seq, 1000);
        assert_eq!(front.data_len, 100);

        q.pop_front();
        assert_eq!(q.len, 0);
    }

    #[test]
    fn retransmit_queue_full() {
        let mut q = RetransmitQueue::new();
        for i in 0..16 {
            assert!(q.push_back(RetransmitEntry {
                seq: i * 100,
                data_len: 100,
                header_template: [0; 66],
                sent_tsc: 0,
                retransmit_count: 0,
            }));
        }
        assert!(!q.push_back(RetransmitEntry {
            seq: 9999,
            data_len: 1,
            header_template: [0; 66],
            sent_tsc: 0,
            retransmit_count: 0,
        }));
    }

    #[test]
    fn acknowledge_retires_entries() {
        let mut conn = TcpConnection::new(test_key());
        conn.retransmit_queue.push_back(RetransmitEntry {
            seq: 100,
            data_len: 50,
            header_template: [0; 66],
            sent_tsc: 0,
            retransmit_count: 0,
        });
        conn.retransmit_queue.push_back(RetransmitEntry {
            seq: 150,
            data_len: 50,
            header_template: [0; 66],
            sent_tsc: 0,
            retransmit_count: 0,
        });

        conn.acknowledge_up_to(200);
        assert_eq!(conn.retransmit_queue.len, 0);
    }

    #[test]
    fn acknowledge_partial() {
        let mut conn = TcpConnection::new(test_key());
        conn.retransmit_queue.push_back(RetransmitEntry {
            seq: 100,
            data_len: 50,
            header_template: [0; 66],
            sent_tsc: 0,
            retransmit_count: 0,
        });
        conn.retransmit_queue.push_back(RetransmitEntry {
            seq: 150,
            data_len: 50,
            header_template: [0; 66],
            sent_tsc: 0,
            retransmit_count: 0,
        });

        conn.acknowledge_up_to(155); // ACKs first entry only
        assert_eq!(conn.retransmit_queue.len, 1);
        assert_eq!(conn.retransmit_queue.peek_front().unwrap().seq, 150);
    }

    // ---- Connection Table Tests ----

    #[test]
    fn connection_table_insert_lookup() {
        let mut table = ConnectionTable::new();
        let key = test_key();

        table.insert(ConnectionEntry {
            key,
            tcp: TcpConnection::new(key),
            fix_session: crate::protocol::fix::FixSession::new(),
        });

        assert!(table.get_mut(&key).is_some());
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn connection_table_remove() {
        let mut table = ConnectionTable::new();
        let key = test_key();

        table.insert(ConnectionEntry {
            key,
            tcp: TcpConnection::new(key),
            fix_session: crate::protocol::fix::FixSession::new(),
        });

        table.remove(&key);
        assert!(table.get_mut(&key).is_none());
        assert!(table.is_empty());
    }

    #[test]
    fn connection_table_miss() {
        let mut table = ConnectionTable::new();
        let key = ConnKey {
            local_addr: 1,
            local_port: 2,
            remote_addr: 3,
            remote_port: 4,
        };
        assert!(table.get_mut(&key).is_none());
    }

    // ---- TSC Utility Tests ----

    #[test]
    fn tsc_to_ns_basic() {
        let hz = 3_000_000_000u64;
        assert_eq!(tsc_to_ns(3_000_000_000, hz), 1_000_000_000); // 1 second
        assert_eq!(tsc_to_ns(3_000, hz), 1_000); // 1 microsecond
        assert_eq!(tsc_to_ns(3, hz), 1); // ~1 nanosecond
    }

    #[test]
    fn tsc_to_ns_zero_hz() {
        assert_eq!(tsc_to_ns(1000, 0), 0);
    }

    // ---- Stats Tests ----

    #[test]
    fn stats_accumulate() {
        let mut conn = TcpConnection::new(test_key());
        conn.state = TcpState::Established;
        conn.rcv_nxt = 1000;
        conn.snd_una = 500;
        conn.snd_nxt = 600;

        let ip_data = make_ipv4_header_ecn(0);
        let ip = Ipv4Header::parse(&ip_data).unwrap();

        let tcp_data = make_tcp_header(9090, 8080, 1000, 600, TCP_ACK | TCP_PSH, 32768);
        let tcp = TcpHeader::parse(&tcp_data).unwrap();

        conn.on_segment(ip, tcp, b"hello", 1000);
        assert_eq!(conn.stats.packets_rx, 1);
        assert_eq!(conn.stats.bytes_rx, 5);

        conn.rcv_nxt = 1000 + 5; // adjust for next segment
        let tcp_data2 = make_tcp_header(9090, 8080, 1005, 600, TCP_ACK | TCP_PSH, 32768);
        let tcp2 = TcpHeader::parse(&tcp_data2).unwrap();
        conn.on_segment(ip, tcp2, b"world!", 2000);
        assert_eq!(conn.stats.packets_rx, 2);
        assert_eq!(conn.stats.bytes_rx, 11);
    }
}
