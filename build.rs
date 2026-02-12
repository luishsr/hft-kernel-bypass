fn main() {
    #[cfg(feature = "dpdk")]
    {
        let dpdk_libs = [
            "rte_eal",
            "rte_mempool",
            "rte_mbuf",
            "rte_ring",
            "rte_ethdev",
            "rte_net",
            "rte_hash",
            "rte_timer",
        ];

        for lib in &dpdk_libs {
            println!("cargo:rustc-link-lib={lib}");
        }

        let dpdk = pkg_config::Config::new()
            .probe("libdpdk")
            .expect("DPDK not found via pkg-config. Install DPDK or build without --features dpdk");

        for path in &dpdk.include_paths {
            println!("cargo:include={}", path.display());
        }

        println!("cargo:rustc-link-lib=numa");
        println!("cargo:rustc-link-lib=pthread");
    }
}
