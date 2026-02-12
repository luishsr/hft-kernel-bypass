//! Userspace TCP stack in Rust with DPDK for high-frequency trading.
//!
//! This binary initializes DPDK EAL, configures the NIC port, sets up
//! connection state, and runs the busy-polling event loop on an isolated core.
//!
//! # Building
//!
//! Without DPDK (compile check + tests only):
//! ```sh
//! cargo build
//! cargo test
//! ```
//!
//! With DPDK installed:
//! ```sh
//! cargo build --release --features dpdk
//! ```
//!
//! # Running
//!
//! Requires DPDK-bound NIC, hugepages, and isolated cores:
//! ```sh
//! sudo ./target/release/hft-tcp -- -l 2-3 -n 4 --proc-type=primary
//! ```

pub mod dpdk;
pub mod engine;
pub mod mem;
pub mod net;
pub mod protocol;

#[cfg(feature = "dpdk")]
use engine::event_loop::EventLoop;
#[cfg(feature = "dpdk")]
use net::tcp::{ConnKey, ConnectionEntry, TcpConnection, TcpState, TcpTxEngine};
#[cfg(feature = "dpdk")]
use protocol::fix::{FixSession, FixSessionAction, FixSessionState};

fn main() {
    #[cfg(feature = "dpdk")]
    {
        run_dpdk();
    }

    #[cfg(not(feature = "dpdk"))]
    {
        eprintln!("hft-tcp: DPDK feature not enabled.");
        eprintln!();
        eprintln!("This binary requires DPDK to run. Build with:");
        eprintln!("  cargo build --release --features dpdk");
        eprintln!();
        eprintln!("For development and testing without DPDK:");
        eprintln!("  cargo test          # Run all unit tests");
        eprintln!("  cargo build         # Compile check");
        eprintln!();
        eprintln!("See README.md for full setup instructions.");
        std::process::exit(1);
    }
}

#[cfg(feature = "dpdk")]
fn run_dpdk() {
    use dpdk::{ffi, port};

    println!("hft-tcp: Initializing DPDK EAL...");

    // In production, EAL args come from command line:
    //   -l 2-3    : cores to use
    //   -n 4      : memory channels
    //   --proc-type=primary
    let args: Vec<String> = std::env::args().collect();
    let c_args: Vec<std::ffi::CString> = args
        .iter()
        .map(|a| std::ffi::CString::new(a.as_str()).unwrap())
        .collect();
    let mut c_ptrs: Vec<*mut libc::c_char> = c_args.iter().map(|a| a.as_ptr() as *mut _).collect();

    let ret = unsafe { ffi::rte_eal_init(c_ptrs.len() as i32, c_ptrs.as_mut_ptr()) };
    if ret < 0 {
        eprintln!("hft-tcp: rte_eal_init failed ({})", ret);
        std::process::exit(1);
    }

    let nb_ports = unsafe { ffi::rte_eth_dev_count_avail() };
    println!("hft-tcp: {} ports available", nb_ports);
    if nb_ports == 0 {
        eprintln!("hft-tcp: No DPDK ports available. Bind a NIC with dpdk-devbind.py");
        std::process::exit(1);
    }

    // Create mempool
    let pool_name = std::ffi::CString::new("MBUF_POOL").unwrap();
    let mempool = unsafe {
        ffi::rte_pktmbuf_pool_create(
            pool_name.as_ptr(),
            8191,  // num mbufs
            250,   // cache size
            0,     // priv size
            2176,  // data room size (RTE_MBUF_DEFAULT_BUF_SIZE)
            ffi::rte_socket_id() as i32,
        )
    };
    if mempool.is_null() {
        eprintln!("hft-tcp: Failed to create mbuf pool");
        std::process::exit(1);
    }

    // Configure port 0
    let port_config = port::PortConfig {
        port_id: 0,
        nb_rx_queues: 1,
        nb_tx_queues: 1,
        rx_ring_size: 1024,
        tx_ring_size: 1024,
        mempool,
    };

    if let Err(e) = port::init_port(&port_config) {
        eprintln!("hft-tcp: Port init failed: {}", e);
        std::process::exit(1);
    }

    let tsc_hz = unsafe { ffi::rte_get_tsc_hz() };
    println!("hft-tcp: TSC frequency: {} Hz", tsc_hz);

    // Configuration — in production these come from a config file
    let local_mac = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    let gateway_mac = [0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF];
    let local_ip = 0x0A000001u32; // 10.0.0.1
    let remote_ip = 0x0A000002u32; // 10.0.0.2

    let tx_engine = TcpTxEngine {
        local_mac,
        gateway_mac,
        mempool,
        port_id: 0,
        tx_queue_id: 0,
    };

    let on_fix_message = Box::new(
        |key: &ConnKey, action: FixSessionAction, _payload: &[u8]| {
            match action {
                FixSessionAction::ApplicationMessage => {
                    // Pass to strategy engine
                }
                FixSessionAction::LogonAccepted { heartbeat_interval } => {
                    println!(
                        "hft-tcp: FIX logon accepted from {:?}, heartbeat={}s",
                        key, heartbeat_interval
                    );
                }
                FixSessionAction::LogoutReceived => {
                    println!("hft-tcp: FIX logout from {:?}", key);
                }
                FixSessionAction::SequenceGap { expected, received } => {
                    eprintln!(
                        "hft-tcp: Sequence gap on {:?}: expected {}, got {}",
                        key, expected, received
                    );
                }
                _ => {}
            }
        },
    );

    let mut event_loop = EventLoop::new(0, 0, tx_engine, tsc_hz, local_ip, local_mac, on_fix_message);

    // Pre-register the exchange connection
    let exchange_key = ConnKey {
        local_addr: local_ip,
        local_port: 9000,
        remote_addr: remote_ip,
        remote_port: 9100,
    };

    let mut tcp_conn = TcpConnection::new(exchange_key);
    tcp_conn.state = TcpState::SynSent;
    tcp_conn.snd_nxt = 1; // ISN

    let mut fix_session = FixSession::new();
    fix_session.state = FixSessionState::LogonSent;

    event_loop.connections.insert(ConnectionEntry {
        key: exchange_key,
        tcp: tcp_conn,
        fix_session,
    });

    println!("hft-tcp: Starting event loop on port 0...");
    event_loop.run();
}
