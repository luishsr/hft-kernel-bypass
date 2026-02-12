//! Bounded, lock-free, wait-free SPSC ring buffer.
//!
//! Designed for single-producer, single-consumer communication between
//! pinned cores in the HFT pipeline (e.g., net core -> strategy core).
//!
//! Cache-line padded to prevent false sharing between producer (head)
//! and consumer (tail). On x86_64, the Release store compiles to a
//! plain MOV — the strong memory model gives us release semantics for free.

use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicUsize, Ordering};

#[repr(C)]
pub struct SpscRing<T, const N: usize> {
    head: AtomicUsize,
    _pad0: [u8; 56], // pad to 64-byte cache line
    tail: AtomicUsize,
    _pad1: [u8; 56], // pad to 64-byte cache line
    buffer: [UnsafeCell<Option<T>>; N],
}

// SAFETY: SpscRing is designed for single-producer, single-consumer use.
// The producer only writes head and buffer[head], the consumer only writes
// tail and reads buffer[tail]. Atomic ordering ensures visibility.
unsafe impl<T: Send, const N: usize> Send for SpscRing<T, N> {}
unsafe impl<T: Send, const N: usize> Sync for SpscRing<T, N> {}

impl<T, const N: usize> Default for SpscRing<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T, const N: usize> SpscRing<T, N> {
    /// Create a new empty ring buffer.
    ///
    /// N must be a power of two for optimal performance (modulo becomes
    /// a bitmask), but correctness does not require it.
    pub fn new() -> Self {
        Self {
            head: AtomicUsize::new(0),
            _pad0: [0u8; 56],
            tail: AtomicUsize::new(0),
            _pad1: [0u8; 56],
            buffer: core::array::from_fn(|_| UnsafeCell::new(None)),
        }
    }

    /// Push an item into the ring. Returns `Err(item)` if full.
    ///
    /// Must only be called from the producer thread.
    #[inline(always)]
    pub fn push(&self, item: T) -> Result<(), T> {
        let head = self.head.load(Ordering::Relaxed);
        let next_head = (head + 1) % N;

        if next_head == self.tail.load(Ordering::Acquire) {
            return Err(item);
        }

        unsafe {
            *self.buffer[head].get() = Some(item);
        }
        self.head.store(next_head, Ordering::Release);
        Ok(())
    }

    /// Pop an item from the ring. Returns `None` if empty.
    ///
    /// Must only be called from the consumer thread.
    #[inline(always)]
    pub fn pop(&self) -> Option<T> {
        let tail = self.tail.load(Ordering::Relaxed);

        if tail == self.head.load(Ordering::Acquire) {
            return None;
        }

        let item = unsafe { (*self.buffer[tail].get()).take() };
        self.tail.store((tail + 1) % N, Ordering::Release);
        item
    }

    /// Returns the number of items currently in the ring.
    #[inline(always)]
    pub fn len(&self) -> usize {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Relaxed);
        (head + N - tail) % N
    }

    /// Returns true if the ring is empty.
    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Returns the capacity (max items before full).
    /// Actual usable capacity is N-1 (one slot reserved to distinguish full from empty).
    #[inline(always)]
    pub fn capacity(&self) -> usize {
        N - 1
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn push_pop_single() {
        let ring: SpscRing<u64, 4> = SpscRing::new();
        assert!(ring.is_empty());

        ring.push(42).unwrap();
        assert_eq!(ring.len(), 1);

        let val = ring.pop().unwrap();
        assert_eq!(val, 42);
        assert!(ring.is_empty());
    }

    #[test]
    fn push_until_full() {
        let ring: SpscRing<u32, 4> = SpscRing::new();

        // Capacity is N-1 = 3
        ring.push(1).unwrap();
        ring.push(2).unwrap();
        ring.push(3).unwrap();
        assert_eq!(ring.len(), 3);

        // Should fail — ring is full
        let result = ring.push(4);
        assert!(result.is_err());
        assert_eq!(result.unwrap_err(), 4);
    }

    #[test]
    fn pop_empty() {
        let ring: SpscRing<u32, 4> = SpscRing::new();
        assert!(ring.pop().is_none());
    }

    #[test]
    fn fifo_order() {
        let ring: SpscRing<u32, 8> = SpscRing::new();

        for i in 0..7 {
            ring.push(i).unwrap();
        }
        for i in 0..7 {
            assert_eq!(ring.pop().unwrap(), i);
        }
    }

    #[test]
    fn wrap_around() {
        let ring: SpscRing<u32, 4> = SpscRing::new();

        // Fill and drain multiple times to test wrap-around
        for _ in 0..10 {
            ring.push(1).unwrap();
            ring.push(2).unwrap();
            ring.push(3).unwrap();

            assert_eq!(ring.pop().unwrap(), 1);
            assert_eq!(ring.pop().unwrap(), 2);
            assert_eq!(ring.pop().unwrap(), 3);
            assert!(ring.is_empty());
        }
    }

    #[test]
    fn capacity() {
        let ring: SpscRing<u32, 16> = SpscRing::new();
        assert_eq!(ring.capacity(), 15);
    }

    #[test]
    fn spsc_across_threads() {
        use std::sync::Arc;
        use std::thread;

        let ring = Arc::new(SpscRing::<u64, 1024>::new());
        let producer_ring = Arc::clone(&ring);
        let consumer_ring = Arc::clone(&ring);
        let count = 10_000u64;

        let producer = thread::spawn(move || {
            for i in 0..count {
                loop {
                    if producer_ring.push(i).is_ok() {
                        break;
                    }
                    std::hint::spin_loop();
                }
            }
        });

        let consumer = thread::spawn(move || {
            let mut received = Vec::with_capacity(count as usize);
            while received.len() < count as usize {
                if let Some(val) = consumer_ring.pop() {
                    received.push(val);
                } else {
                    std::hint::spin_loop();
                }
            }
            received
        });

        producer.join().unwrap();
        let received = consumer.join().unwrap();

        // Verify FIFO ordering
        for (i, val) in received.iter().enumerate() {
            assert_eq!(*val, i as u64);
        }
    }
}
