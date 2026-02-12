//! Zero-copy wrapper around DPDK's rte_mbuf.
//!
//! This type does NOT implement Clone — mbufs are unique resources
//! that must be explicitly freed back to their mempool.
//!
//! The Drop implementation guarantees that every mbuf is returned to its
//! mempool on every code path. This prevents the class of bug where a C
//! programmer adds an early return and forgets the `goto out_free`.
//! The `unsafe` at the FFI boundary is still manual and still your
//! responsibility — Rust doesn't make DPDK safe; it makes the wrapper
//! harder to misuse.

use std::ptr::NonNull;
use std::slice;

use crate::dpdk::ffi as dpdk_ffi;

pub struct Mbuf {
    raw: NonNull<dpdk_ffi::rte_mbuf>,
}

// SAFETY: Mbufs are pinned to a single core's mempool and never shared
// across threads. The Send impl is required because the Mbuf moves from
// the RX burst call into the event loop, but this happens on a single core.
unsafe impl Send for Mbuf {}

impl Mbuf {
    /// Wrap a raw mbuf pointer received from rte_eth_rx_burst.
    ///
    /// # Safety
    /// The pointer must be a valid, non-null mbuf from a DPDK mempool.
    /// Caller must ensure the mbuf is not accessed through any other pointer
    /// for the lifetime of this wrapper.
    #[inline(always)]
    pub unsafe fn from_raw(ptr: *mut dpdk_ffi::rte_mbuf) -> Self {
        Self {
            raw: NonNull::new_unchecked(ptr),
        }
    }

    /// Returns a slice over the packet data, starting from the
    /// current data offset. Points directly into DMA memory —
    /// no copies performed.
    #[inline(always)]
    pub fn data(&self) -> &[u8] {
        unsafe {
            let mbuf = self.raw.as_ref();
            let data_ptr = mbuf.buf_addr.add(mbuf.data_off as usize);
            slice::from_raw_parts(data_ptr, mbuf.data_len as usize)
        }
    }

    /// Mutable slice over packet data for in-place modification
    /// (e.g., swapping MAC addresses for response packets).
    #[inline(always)]
    pub fn data_mut(&mut self) -> &mut [u8] {
        unsafe {
            let mbuf = self.raw.as_mut();
            let data_ptr = mbuf.buf_addr.add(mbuf.data_off as usize);
            slice::from_raw_parts_mut(data_ptr, mbuf.data_len as usize)
        }
    }

    #[inline(always)]
    pub fn pkt_len(&self) -> u32 {
        unsafe { self.raw.as_ref().pkt_len }
    }

    #[inline(always)]
    pub fn data_len(&self) -> u16 {
        unsafe { self.raw.as_ref().data_len }
    }

    /// Prepend space to the packet (move data_off backward).
    #[inline(always)]
    pub fn prepend(&mut self, len: u16) -> Option<&mut [u8]> {
        unsafe {
            let mbuf = self.raw.as_mut();
            if mbuf.data_off < len {
                return None;
            }
            mbuf.data_off -= len;
            mbuf.data_len += len;
            mbuf.pkt_len += len as u32;
            Some(slice::from_raw_parts_mut(
                mbuf.buf_addr.add(mbuf.data_off as usize),
                len as usize,
            ))
        }
    }

    /// Append space to the packet (increase data_len).
    #[inline(always)]
    pub fn append(&mut self, len: u16) -> Option<&mut [u8]> {
        unsafe {
            let mbuf = self.raw.as_mut();
            let new_data_len = mbuf.data_len + len;
            let available = mbuf.buf_len - mbuf.data_off;
            if new_data_len > available {
                return None;
            }
            let start = mbuf.data_off as usize + mbuf.data_len as usize;
            mbuf.data_len = new_data_len;
            mbuf.pkt_len += len as u32;
            Some(slice::from_raw_parts_mut(
                mbuf.buf_addr.add(start),
                len as usize,
            ))
        }
    }

    /// Consume the wrapper and return the raw pointer.
    /// Used when passing mbufs to rte_eth_tx_burst.
    #[inline(always)]
    pub fn into_raw(self) -> *mut dpdk_ffi::rte_mbuf {
        let ptr = self.raw.as_ptr();
        std::mem::forget(self); // Don't run Drop — ownership transfers to DPDK
        ptr
    }

    /// Get a raw pointer to the underlying mbuf without consuming self.
    #[inline(always)]
    pub fn as_raw(&self) -> *mut dpdk_ffi::rte_mbuf {
        self.raw.as_ptr()
    }
}

impl Drop for Mbuf {
    fn drop(&mut self) {
        unsafe {
            dpdk_ffi::rte_pktmbuf_free(self.raw.as_ptr());
        }
    }
}
