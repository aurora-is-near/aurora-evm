use super::{prelude::*, Valids};
use crate::prelude::BTreeMap;

/// Interpreter-only result of analysing one immutable code allocation.
/// There is deliberately no constructor that accepts a map separately from its code.
#[derive(Clone)]
pub(super) struct AnalyzedCode {
    code: Rc<Vec<u8>>,
    jump_dests: Rc<Valids>,
}

impl AnalyzedCode {
    /// The only constructor: the map is built here, from `code` itself.
    pub(super) fn new(code: Rc<Vec<u8>>) -> Self {
        let jump_dests = Rc::new(Valids::new(&code));
        Self { code, jump_dests }
    }

    /// Hands the code and its own map to the machine that runs them.
    pub(super) fn into_parts(self) -> (Rc<Vec<u8>>, Rc<Valids>) {
        (self.code, self.jump_dests)
    }
}

/// Caches one JUMPDEST map per non-empty, shared code allocation during a root execution.
/// The key is the allocation's address; it is only compared, never dereferenced.
///
/// Each entry holds strong references to both the code and its map, so the address cannot
/// be reused while the entry exists. There is no entry limit: the cache keeps both across
/// child returns and reverts, even if the backend drops its reference. At the end of the
/// root execution the cache drops its references; other owners may keep either value alive.
pub struct JumpDestCache(BTreeMap<*const Vec<u8>, AnalyzedCode>);

impl JumpDestCache {
    pub(crate) const fn new() -> Self {
        Self(BTreeMap::new())
    }

    /// Returns the analysis of `code`, building it unless this very allocation was analysed
    /// earlier in the same root execution.
    pub(super) fn analyze(&mut self, code: Rc<Vec<u8>>) -> AnalyzedCode {
        // A fresh buffer from Backend::code_rc has no other owner to return it again.
        if code.is_empty() || Rc::strong_count(&code) == 1 {
            return AnalyzedCode::new(code);
        }

        self.0
            .entry(Rc::as_ptr(&code))
            .or_insert_with(|| AnalyzedCode::new(code))
            .clone()
    }

    /// Releases every retained code and map; a root execution ends with it.
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: [u8; 3] = [0x60, 0x5b, 0x5b]; // PUSH1 0x5b; JUMPDEST
    const OTHER: [u8; 3] = [0x5b, 0x60, 0x5b]; // JUMPDEST; PUSH1 0x5b

    #[test]
    fn repeated_frames_share_one_eager_analysis() {
        let code = Rc::new(CODE.to_vec());
        let mut cache = JumpDestCache::new();
        let first = cache.analyze(Rc::clone(&code));

        for _ in 1..10 {
            let next = cache.analyze(Rc::clone(&code));

            assert!(Rc::ptr_eq(&next.jump_dests, &first.jump_dests));
            assert!(Rc::ptr_eq(&next.code, &code));
        }

        assert_eq!(cache.0.len(), 1);
        assert_eq!(*first.jump_dests, Valids::new(&CODE));
    }

    #[test]
    fn a_replacement_keeps_its_own_map_while_the_old_frame_is_alive() {
        let mut code = Rc::new(CODE.to_vec());
        let mut cache = JumpDestCache::new();
        let old = cache.analyze(Rc::clone(&code));
        Rc::make_mut(&mut code).copy_from_slice(&OTHER);
        let new = cache.analyze(Rc::clone(&code));

        assert!(Rc::ptr_eq(&new.code, &code));
        assert!(!Rc::ptr_eq(&new.code, &old.code));
        assert_eq!(*old.jump_dests, Valids::new(&CODE));
        assert_eq!(*new.jump_dests, Valids::new(&OTHER));
        assert_ne!(old.jump_dests, new.jump_dests);
    }

    #[test]
    fn owned_and_empty_code_are_analysed_without_retaining_them() {
        let mut cache = JumpDestCache::new();
        let empty = Rc::new(Vec::new());
        let no_code = cache.analyze(Rc::clone(&empty));
        let owned = cache.analyze(Rc::new(CODE.to_vec()));

        assert!(no_code.jump_dests.is_empty());
        assert_eq!(*owned.jump_dests, Valids::new(&CODE));
        assert!(cache.0.is_empty());
    }

    #[test]
    fn equal_bytes_in_another_allocation_get_their_own_entry() {
        let code = Rc::new(CODE.to_vec());
        let twin = Rc::new(CODE.to_vec());
        let mut cache = JumpDestCache::new();
        let first = cache.analyze(Rc::clone(&code));
        let second = cache.analyze(Rc::clone(&twin));

        assert!(Rc::ptr_eq(&first.code, &code));
        assert!(Rc::ptr_eq(&second.code, &twin));
        assert!(!Rc::ptr_eq(&first.jump_dests, &second.jump_dests));
        assert_eq!(first.jump_dests, second.jump_dests);
        assert_eq!(cache.0.len(), 2);
    }

    #[test]
    fn every_shared_allocation_keeps_its_own_analysis() {
        // `index` STOP bytes and one JUMPDEST: every code has a map of its own.
        let codes: Vec<_> = (0..500)
            .map(|index| {
                let mut code = vec![0x00; index];
                code.push(0x5b);
                Rc::new(code)
            })
            .collect();
        let mut cache = JumpDestCache::new();
        let analyses: Vec<_> = codes
            .iter()
            .map(|code| cache.analyze(Rc::clone(code)))
            .collect();

        assert_eq!(cache.0.len(), codes.len());

        // Looked up in the opposite order, every allocation still finds its own entry.
        for (code, first) in codes.iter().zip(&analyses).rev() {
            let again = cache.analyze(Rc::clone(code));

            assert!(Rc::ptr_eq(&again.code, code));
            assert!(Rc::ptr_eq(&again.jump_dests, &first.jump_dests));
            assert_eq!(*again.jump_dests, Valids::new(code));
        }

        assert_eq!(cache.0.len(), codes.len());
    }

    #[test]
    fn clearing_releases_the_retained_code_and_maps() {
        let code = Rc::new(CODE.to_vec());
        let mut cache = JumpDestCache::new();
        let first = cache.analyze(Rc::clone(&code));
        let map = Rc::downgrade(&first.jump_dests);
        drop(first);

        // Between frames the cache alone keeps the code and its map alive.
        assert_eq!(Rc::strong_count(&code), 2);
        assert_eq!(map.strong_count(), 1);

        cache.clear();

        assert_eq!(Rc::strong_count(&code), 1);
        assert_eq!(map.strong_count(), 0);
        assert!(cache.0.is_empty());

        let again = cache.analyze(Rc::clone(&code));

        // The same allocation is analysed anew and retained again.
        assert_eq!(*again.jump_dests, Valids::new(&CODE));
        assert_eq!(Rc::strong_count(&code), 3);
        assert_eq!(cache.0.len(), 1);
    }
}
