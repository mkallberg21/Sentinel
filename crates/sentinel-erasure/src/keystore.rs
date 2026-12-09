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
unsafe impl Send for KeyStore {}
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
        Some(unsafe { &*(self.base.add(slot * SLOT) as *const [u8; SLOT]) })
    }
    fn slot_mut(&mut self, slot: usize) -> &mut [u8; SLOT] {
        assert!(slot < self.used.len(), "slot out of range");
        unsafe { &mut *(self.base.add(slot * SLOT) as *mut [u8; SLOT]) }
    }
    /// Overwrite, flush and read back one slot. True when the slot reads back as zeros.
    pub fn destroy(&mut self, slot: usize) -> bool {
        assert!(slot < self.used.len(), "slot out of range");
        unsafe {
            let p = self.base.add(slot * SLOT);
            cpu::zero_nontemporal(p, SLOT);
            cpu::flush_and_fence(p, SLOT, &self.platform);
        }
        self.used[slot] = false;
        unsafe { std::slice::from_raw_parts(self.base.add(slot * SLOT), SLOT) }.iter().all(|b| *b == 0)
    }
}

impl Drop for KeyStore {
    fn drop(&mut self) {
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
