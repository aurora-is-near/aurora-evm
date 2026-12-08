use crate::prelude::*;
use core::mem;

/// A linear merge pays off when neither tree is more than twice the size of the other.
const fn comparable(left: usize, right: usize) -> bool {
    left.abs_diff(right) <= if left < right { left } else { right }
}

/// Child values win on overlap. Avoid rebuilding a large tree to merge a small one.
pub(super) fn overlay<K: Ord, V>(parent: &mut BTreeMap<K, V>, mut child: BTreeMap<K, V>) {
    if comparable(parent.len(), child.len()) {
        parent.append(&mut child);
    } else if child.len() <= parent.len() {
        parent.extend(child);
    } else {
        for (key, value) in mem::take(parent) {
            child.entry(key).or_insert(value);
        }
        *parent = child;
    }
}

pub(super) fn union<K: Ord>(parent: &mut BTreeSet<K>, mut child: BTreeSet<K>) {
    if comparable(parent.len(), child.len()) {
        parent.append(&mut child);
        return;
    }
    if parent.len() < child.len() {
        mem::swap(parent, &mut child);
    }
    parent.extend(child);
}

#[cfg(test)]
mod tests {
    use super::{union, BTreeSet};

    #[test]
    fn union_preserves_parent_and_child_keys_for_all_size_ratios() {
        let cases = [
            (0..4, 2..6, 0..6), // comparable sizes
            (0..5, 4..6, 0..6), // larger parent
            (4..6, 0..5, 0..6), // larger child
            (2..4, 2..4, 2..4), // complete overlap
            (2..5, 0..0, 2..5),
            (0..0, 2..5, 2..5),
            (0..0, 0..0, 0..0),
        ];

        for (parent_keys, child_keys, expected) in cases {
            let mut parent: BTreeSet<_> = parent_keys.collect();
            union(&mut parent, child_keys.collect());

            assert_eq!(parent, expected.collect());
        }
    }
}
