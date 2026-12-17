//! Keys that must never reach storage (the S6 epoch keys): a separate page-locked mapping
//! with fixed 32-byte slots. Destroying a slot overwrites it with non-temporal zero stores,
//! flushes it and reads it back.

use crate::arena::{os, LockStatus};
use crate::cpu;

pub struct KeyStore {
    base: *mut u8,
    len: usize,
    used: Vec<bool>,
    pub lock: LockStatus,
    platform: cpu::Platform,
}
// SAFETY: `base` is a mapping owned by this KeyStore alone; slots are written only through
// `&mut self` and read through `&self`, so Rust's borrow rules keep access exclusive.
unsafe impl Send for KeyStore {}
// SAFETY: `&KeyStore` only reads slots (`get`); writes need `&mut KeyStore`.
unsafe impl Sync for KeyStore {}

const SLOT: usize = 32;

impl KeyStore {
    pub fn create(slots: usize) -> Result<Self, String> {
        let len = (slots * SLOT).next_multiple_of(crate::arena::MAP_GRANULE);
        let (base, lock) = os::map_locked(len)?;
        Ok(Self { base, len, used: vec![false; slots], lock, platform: cpu::detect() })
    }
    pub fn slots(&self) -> usize {
        self.used.len()
    }
    /// Fill a slot with fresh random bytes from the operating system.
    pub fn generate(&mut self, slot: usize) {
        let s = self.slot_mut(slot);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, s);
        self.used[slot] = true;
    }
    pub fn put(&mut self, slot: usize, key: &[u8; SLOT]) {
        self.slot_mut(slot).copy_from_slice(key);
        self.used[slot] = true;
    }
    pub fn get(&self, slot: usize) -> Option<&[u8; SLOT]> {
        if !self.used[slot] {
            return None;
        }
        // SAFETY: `used[slot]` above panics unless slot < slots, and the mapping holds at
        // least slots * SLOT bytes; the reference borrows `self`, so no write can overlap it.
        Some(unsafe { &*(self.base.add(slot * SLOT) as *const [u8; SLOT]) })
    }
    fn slot_mut(&mut self, slot: usize) -> &mut [u8; SLOT] {
        assert!(slot < self.used.len(), "slot out of range");
        // SAFETY: slot < slots (asserted), the mapping holds slots * SLOT bytes, and the
        // reference borrows `self` mutably, so it is the only one.
        unsafe { &mut *(self.base.add(slot * SLOT) as *mut [u8; SLOT]) }
    }
    /// Overwrite, flush and read back one slot. True when the slot reads back as zeros.
    pub fn destroy(&mut self, slot: usize) -> bool {
        assert!(slot < self.used.len(), "slot out of range");
        // SAFETY: one slot inside the mapping (slot asserted in range), with `&mut self`.
        unsafe {
            let p = self.base.add(slot * SLOT);
            cpu::zero_nontemporal(p, SLOT);
            cpu::flush_and_fence(p, SLOT, &self.platform);
        }
        self.used[slot] = false;
        // SAFETY: the same slot, read after the writes above, still under `&mut self`.
        unsafe { std::slice::from_raw_parts(self.base.add(slot * SLOT), SLOT) }.iter().all(|b| *b == 0)
    }
}

impl Drop for KeyStore {
    fn drop(&mut self) {
        // SAFETY: the whole mapping from `create`, dropped once; no slot reference can
        // outlive `self`.
        unsafe {
            cpu::zero_nontemporal(self.base, self.len);
            cpu::flush_and_fence(self.base, self.len, &self.platform);
            os::retire(self.base, self.len);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn destroy_reads_back_zero() {
        let mut k = KeyStore::create(4).unwrap();
        k.generate(1);
        assert!(k.get(1).unwrap().iter().any(|b| *b != 0));
        assert!(k.get(0).is_none());
        assert!(k.destroy(1));
        assert!(k.get(1).is_none());
        k.put(2, &[9; 32]);
        assert_eq!(k.get(2).unwrap(), &[9; 32]);
    }
}
