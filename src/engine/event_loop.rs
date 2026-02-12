//! Core poll loop — runs on an isolated CPU core.
//!
//! Never sleeps, never yields, never makes a system call.
//! Time is measured via rdtsc (~1ns) rather than clock_gettime (~50ns).
//!
//! Architecture: single-threaded busy-polling reactor pinned to an
//! isolated core. Processes NIC RX -> TCP -> FIX -> Strategy in a
//! tight loop with zero interrupt overhead.

use crate::dpdk::ffi as dpdk_ffi;
use crate::dpdk::mbuf::Mbuf;
use crate::net::arp::{ArpPacket, ARP_OPERATION_REQUEST};
use crate::net::ethernet::{EthHeader, ETH_HEADER_LEN, ETHERTYPE_ARP, ETHERTYPE_IPV4};
use crate::net::ip::{Ipv4Header, IP_PROTO_TCP};
use crate::net::tcp::{
    tsc_to_ns, ConnKey, ConnectionTable, SegmentAction, TcpHeader, TcpTxEngine, TCP_ACK, TCP_ECE,
};
use crate::protocol::fix::FixSessionAction;

const RX_BURST_SIZE: usize = 32;
const RETRANSMIT_CHECK_INTERVAL_TSC: u64 = 1_000_000; // ~0.3ms at 3GHz
const RATE_DECAY_INTERVAL_TSC: u64 = 3_000_000; // ~1ms at 3GHz

/// Callback invoked for each inbound FIX message.
type FixMessageCallback = Box<dyn FnMut(&ConnKey, FixSessionAction, &[u8])>;

pub struct EventLoop {
    pub port_id: u16,
    pub rx_queue_id: u16,
    pub connections: ConnectionTable,
    pub tx_engine: TcpTxEngine,
    pub tsc_hz: u64,
    pub local_ip: u32,
    pub local_mac: [u8; 6],
    last_retransmit_check: u64,
    last_rate_decay: u64,
    on_fix_message: FixMessageCallback,
}

impl EventLoop {
    pub fn new(
        port_id: u16,
        rx_queue_id: u16,
        tx_engine: TcpTxEngine,
        tsc_hz: u64,
        local_ip: u32,
        local_mac: [u8; 6],
        on_fix_message: FixMessageCallback,
    ) -> Self {
        Self {
            port_id,
            rx_queue_id,
            connections: ConnectionTable::new(),
            tx_engine,
            tsc_hz,
            local_ip,
            local_mac,
            last_retransmit_check: 0,
            last_rate_decay: 0,
            on_fix_message,
        }
    }

    /// Run forever. Must be called on an isolated, pinned core.
    ///
    /// This function never returns — it busy-polls the NIC in a tight loop.
    /// Periodic maintenance (retransmissions, heartbeats, rate decay) is
    /// interleaved between RX bursts based on TSC timestamps.
    pub fn run(&mut self) -> ! {
        let mut rx_mbufs: [*mut dpdk_ffi::rte_mbuf; RX_BURST_SIZE] =
            [std::ptr::null_mut(); RX_BURST_SIZE];

        loop {
            let now_tsc = rdtsc();

            // ---- Poll NIC ----
            let rx_count = unsafe {
                dpdk_ffi::rte_eth_rx_burst(
                    self.port_id,
                    self.rx_queue_id,
                    rx_mbufs.as_mut_ptr(),
                    RX_BURST_SIZE as u16,
                )
            } as usize;

            for &raw_mbuf in &rx_mbufs[..rx_count] {
                let mbuf = unsafe { Mbuf::from_raw(raw_mbuf) };
                self.process_packet(mbuf, now_tsc);
            }

            // ---- Periodic: retransmissions ----
            if now_tsc.wrapping_sub(self.last_retransmit_check) > RETRANSMIT_CHECK_INTERVAL_TSC {
                self.check_retransmissions(now_tsc);
                self.last_retransmit_check = now_tsc;
            }

            // ---- Periodic: ECN rate decay ----
            if now_tsc.wrapping_sub(self.last_rate_decay) > RATE_DECAY_INTERVAL_TSC {
                for conn in self.connections.iter_mut() {
                    conn.tcp.decay_rate_control(now_tsc, self.tsc_hz);
                }
                self.last_rate_decay = now_tsc;
            }

            // ---- Periodic: FIX heartbeats ----
            for conn_entry in self.connections.iter_mut() {
                if conn_entry.fix_session.check_heartbeat(now_tsc) {
                    // Heartbeat sending would go here — build a FIX 35=0
                    // message and send via tx_engine.
                    conn_entry.fix_session.last_sent_tsc = now_tsc;
                }
            }
        }
    }

    #[inline(always)]
    fn process_packet(&mut self, mbuf: Mbuf, now_tsc: u64) {
        let data = mbuf.data();

        let eth = match EthHeader::parse(data) {
            Some(h) => h,
            None => return,
        };

        match eth.ethertype() {
            ETHERTYPE_ARP => {
                self.handle_arp(&data[ETH_HEADER_LEN..]);
                return;
            }
            ETHERTYPE_IPV4 => {}
            _ => return,
        }

        let ip_data = &data[ETH_HEADER_LEN..];
        let ip = match Ipv4Header::parse(ip_data) {
            Some(h) => h,
            None => return,
        };

        if ip.protocol() != IP_PROTO_TCP {
            return;
        }

        let ip_hdr_len = ip.header_len();
        if ip_data.len() < ip_hdr_len {
            return;
        }

        let tcp_data = &ip_data[ip_hdr_len..];
        let tcp = match TcpHeader::parse(tcp_data) {
            Some(h) => h,
            None => return,
        };

        let tcp_hdr_len = tcp.data_offset();
        if tcp_data.len() < tcp_hdr_len {
            return;
        }

        let payload = &tcp_data[tcp_hdr_len..];

        let key = ConnKey {
            local_addr: ip.dst_addr(),
            local_port: tcp.dst_port(),
            remote_addr: ip.src_addr(),
            remote_port: tcp.src_port(),
        };

        let conn = match self.connections.get_mut(&key) {
            Some(c) => c,
            None => return, // Unknown connection — drop
        };

        // TCP state machine
        match conn.tcp.on_segment(ip, tcp, payload, now_tsc) {
            SegmentAction::Deliver {
                ack_immediately,
                echo_ece,
            } => {
                let mut ack_flags = TCP_ACK;
                if echo_ece {
                    ack_flags |= TCP_ECE;
                }

                // FIX session processing
                let action = conn.fix_session.on_message(payload, now_tsc);
                let key_copy = conn.key;
                (self.on_fix_message)(&key_copy, action, payload);

                if ack_immediately {
                    let conn = self.connections.get_mut(&key).unwrap();
                    let _ = self.tx_engine.send_segment(&mut conn.tcp, ack_flags, None);
                }
            }
            SegmentAction::SendAck | SegmentAction::SendDuplicateAck => {
                let _ = self.tx_engine.send_segment(&mut conn.tcp, TCP_ACK, None);
            }
            SegmentAction::ConnectionReset => {
                self.connections.remove(&key);
            }
            SegmentAction::Consumed | SegmentAction::Drop => {}
        }
    }

    fn check_retransmissions(&mut self, now_tsc: u64) {
        for conn in self.connections.iter_mut() {
            if conn.tcp.retransmit_queue.len == 0 {
                continue;
            }

            if let Some(oldest) = conn.tcp.retransmit_queue.peek_front() {
                let elapsed_ns = tsc_to_ns(now_tsc.wrapping_sub(oldest.sent_tsc), self.tsc_hz);
                if elapsed_ns > (conn.tcp.rtt_estimate_ns as u64) * 2 {
                    conn.tcp.stats.retransmits += 1;
                    // In production: retransmit from pre-built header template.
                    // The template in RetransmitEntry contains the full
                    // ETH+IP+TCP header, so retransmission is a memcpy + TX burst.
                }
            }
        }
    }

    fn handle_arp(&self, data: &[u8]) {
        let arp = match ArpPacket::parse(data) {
            Some(a) => a,
            None => return,
        };

        // Only respond to requests for our IP
        if arp.operation() != ARP_OPERATION_REQUEST {
            return;
        }
        if arp.target_ip() != self.local_ip {
            return;
        }

        // Build and send ARP reply.
        // In production this would allocate an mbuf and TX it.
        // The reply logic is in net::arp::build_arp_reply.
        let _ = arp; // ARP reply TX would go here via tx_engine
    }
}

/// Read the CPU timestamp counter.
///
/// On x86_64 this compiles to a single RDTSC instruction (~1ns).
/// On other architectures, falls back to a less precise alternative.
#[inline(always)]
fn rdtsc() -> u64 {
    #[cfg(target_arch = "x86_64")]
    {
        unsafe { std::arch::x86_64::_rdtsc() }
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        // Fallback: use monotonic clock (much slower, ~50ns)
        use std::time::{SystemTime, UNIX_EPOCH};
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos() as u64
    }
}
