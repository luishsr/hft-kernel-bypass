//! Fixed-size object pool allocator.
//!
//! Pre-allocates N objects at startup and serves them from a free list.
//! No heap allocation on the hot path — acquire and release are O(1)
//! index operations.
//!
//! Used for pre-allocating connection state, retransmit entries, and
//! other fixed-size objects that must not trigger malloc during trading.

use std::mem::MaybeUninit;

pub struct ObjectPool<T> {
    storage: Box<[MaybeUninit<T>]>,
    free_indices: Vec<usize>,
    capacity: usize,
}

impl<T> ObjectPool<T> {
    /// Create a pool with capacity for `n` objects.
    /// All objects start as free (uninitialized).
    pub fn new(n: usize) -> Self {
        let storage: Vec<MaybeUninit<T>> = (0..n).map(|_| MaybeUninit::uninit()).collect();
        let free_indices: Vec<usize> = (0..n).rev().collect();

        Self {
            storage: storage.into_boxed_slice(),
            free_indices,
            capacity: n,
        }
    }

    /// Acquire a slot from the pool, initialize it with `value`, and
    /// return its index. Returns None if the pool is exhausted.
    #[inline]
    pub fn acquire(&mut self, value: T) -> Option<usize> {
        let idx = self.free_indices.pop()?;
        self.storage[idx] = MaybeUninit::new(value);
        Some(idx)
    }

    /// Release a slot back to the pool.
    ///
    /// # Safety
    /// The index must have been previously acquired and not yet released.
    /// The caller must not use the reference after releasing.
    #[inline]
    pub fn release(&mut self, idx: usize) {
        debug_assert!(idx < self.capacity);
        // SAFETY: The slot was initialized in acquire() and the caller
        // guarantees it hasn't been released yet.
        unsafe {
            self.storage[idx].assume_init_drop();
        }
        self.free_indices.push(idx);
    }

    /// Get a reference to the object at `idx`.
    ///
    /// # Safety
    /// The index must be currently acquired (not free).
    #[inline(always)]
    pub fn get(&self, idx: usize) -> &T {
        debug_assert!(idx < self.capacity);
        unsafe { self.storage[idx].assume_init_ref() }
    }

    /// Get a mutable reference to the object at `idx`.
    ///
    /// # Safety
    /// The index must be currently acquired (not free).
    #[inline(always)]
    pub fn get_mut(&mut self, idx: usize) -> &mut T {
        debug_assert!(idx < self.capacity);
        unsafe { self.storage[idx].assume_init_mut() }
    }

    /// Number of free slots remaining.
    #[inline]
    pub fn available(&self) -> usize {
        self.free_indices.len()
    }

    /// Total capacity.
    #[inline]
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

impl<T> Drop for ObjectPool<T> {
    fn drop(&mut self) {
        // We need to drop any initialized objects that haven't been released.
        // Build a set of free indices for O(1) lookup.
        let mut is_free = vec![false; self.capacity];
        for &idx in &self.free_indices {
            is_free[idx] = true;
        }
        for (idx, slot) in self.storage.iter_mut().enumerate() {
            if !is_free[idx] {
                unsafe {
                    slot.assume_init_drop();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn acquire_and_get() {
        let mut pool: ObjectPool<u64> = ObjectPool::new(4);
        assert_eq!(pool.available(), 4);

        let idx = pool.acquire(42).unwrap();
        assert_eq!(*pool.get(idx), 42);
        assert_eq!(pool.available(), 3);
    }

    #[test]
    fn acquire_until_exhausted() {
        let mut pool: ObjectPool<u32> = ObjectPool::new(2);

        let _a = pool.acquire(1).unwrap();
        let _b = pool.acquire(2).unwrap();
        assert!(pool.acquire(3).is_none());
        assert_eq!(pool.available(), 0);
    }

    #[test]
    fn release_and_reuse() {
        let mut pool: ObjectPool<u64> = ObjectPool::new(1);

        let idx = pool.acquire(10).unwrap();
        assert_eq!(*pool.get(idx), 10);

        pool.release(idx);
        assert_eq!(pool.available(), 1);

        let idx2 = pool.acquire(20).unwrap();
        assert_eq!(*pool.get(idx2), 20);
    }

    #[test]
    fn get_mut() {
        let mut pool: ObjectPool<u64> = ObjectPool::new(2);
        let idx = pool.acquire(100).unwrap();

        *pool.get_mut(idx) = 200;
        assert_eq!(*pool.get(idx), 200);
    }

    #[test]
    fn capacity() {
        let pool: ObjectPool<u8> = ObjectPool::new(16);
        assert_eq!(pool.capacity(), 16);
        assert_eq!(pool.available(), 16);
    }

    #[test]
    fn drop_cleans_up_acquired_objects() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        static DROP_COUNT: AtomicUsize = AtomicUsize::new(0);

        struct Tracked;
        impl Drop for Tracked {
            fn drop(&mut self) {
                DROP_COUNT.fetch_add(1, Ordering::SeqCst);
            }
        }

        DROP_COUNT.store(0, Ordering::SeqCst);
        {
            let mut pool = ObjectPool::new(4);
            pool.acquire(Tracked).unwrap();
            pool.acquire(Tracked).unwrap();
            let idx = pool.acquire(Tracked).unwrap();
            pool.release(idx); // This one dropped via release
            // 2 remain acquired when pool drops
        }
        // 3 total: 1 from release + 2 from pool drop
        assert_eq!(DROP_COUNT.load(Ordering::SeqCst), 3);
    }
}
