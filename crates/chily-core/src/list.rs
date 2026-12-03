// SPDX-License-Identifier: MIT OR Apache-2.0
//! Index-stable doubly linked list over a fixed-capacity array.
//!
//! This exists because the Windows loader's driver ordering algorithm is
//! defined in terms of moving elements within a linked list. The result
//! depends on move semantics, not on a comparison sort, so a plain
//! `sort_by` cannot reproduce it. Indices stay valid across moves, exactly
//! like `dlv_list` handles in the reference implementation.

pub(crate) const NONE: u16 = u16::MAX;

/// A fixed-capacity doubly linked list with stable indices.
pub struct IndexList<T, const N: usize> {
    values: [Option<T>; N],
    prev: [u16; N],
    next: [u16; N],
    front: u16,
    back: u16,
    len: usize,
}

impl<T, const N: usize> IndexList<T, N> {
    pub const fn new() -> Self {
        Self {
            values: [const { None }; N],
            prev: [NONE; N],
            next: [NONE; N],
            front: NONE,
            back: NONE,
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn is_full(&self) -> bool {
        self.len == N
    }

    pub fn front_index(&self) -> Option<u16> {
        if self.front == NONE {
            None
        } else {
            Some(self.front)
        }
    }

    pub fn back_index(&self) -> Option<u16> {
        if self.back == NONE {
            None
        } else {
            Some(self.back)
        }
    }

    pub fn get(&self, index: u16) -> Option<&T> {
        self.values.get(index as usize)?.as_ref()
    }

    pub fn get_mut(&mut self, index: u16) -> Option<&mut T> {
        self.values.get_mut(index as usize)?.as_mut()
    }

    pub fn get_next_index(&self, index: u16) -> Option<u16> {
        let next = *self.next.get(index as usize)?;
        if next == NONE {
            None
        } else {
            Some(next)
        }
    }

    pub fn get_previous_index(&self, index: u16) -> Option<u16> {
        let prev = *self.prev.get(index as usize)?;
        if prev == NONE {
            None
        } else {
            Some(prev)
        }
    }

    /// Push a value to the front, returning its stable index.
    pub fn push_front(&mut self, value: T) -> u16 {
        let index = self.len as u16;
        assert!(!self.is_full(), "IndexList capacity exceeded");
        self.values[index as usize] = Some(value);
        self.prev[index as usize] = NONE;
        self.next[index as usize] = self.front;
        if self.front != NONE {
            self.prev[self.front as usize] = index;
        } else {
            self.back = index;
        }
        self.front = index;
        self.len += 1;
        index
    }

    /// Insert a value after `index`, returning its stable index.
    pub fn insert_after(&mut self, index: u16, value: T) -> u16 {
        let new = self.len as u16;
        assert!(!self.is_full(), "IndexList capacity exceeded");
        self.values[new as usize] = Some(value);
        let next = self.next[index as usize];
        self.prev[new as usize] = index;
        self.next[new as usize] = next;
        self.next[index as usize] = new;
        if next != NONE {
            self.prev[next as usize] = new;
        } else {
            self.back = new;
        }
        self.len += 1;
        new
    }

    /// Move `index` to sit directly before `target`.
    pub fn move_before(&mut self, index: u16, target: u16) {
        if index == target {
            return;
        }
        debug_assert!((index as usize) < self.len && (target as usize) < self.len);
        // Detach.
        let prev = self.prev[index as usize];
        let next = self.next[index as usize];
        if prev != NONE {
            self.next[prev as usize] = next;
        } else {
            self.front = next;
        }
        if next != NONE {
            self.prev[next as usize] = prev;
        } else {
            self.back = prev;
        }
        // Insert before target.
        let target_prev = self.prev[target as usize];
        self.prev[index as usize] = target_prev;
        self.next[index as usize] = target;
        if target_prev != NONE {
            self.next[target_prev as usize] = index;
        } else {
            self.front = index;
        }
        self.prev[target as usize] = index;
    }

    /// Iterate values in list order.
    pub fn iter(&self) -> Iter<'_, T, N> {
        Iter {
            list: self,
            current: self.front,
        }
    }
}

impl<T, const N: usize> Default for IndexList<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

pub struct Iter<'a, T, const N: usize> {
    list: &'a IndexList<T, N>,
    current: u16,
}

impl<'a, T, const N: usize> Iterator for Iter<'a, T, N> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        if self.current == NONE {
            return None;
        }
        let index = self.current;
        self.current = self.list.next[index as usize];
        self.list.get(index)
    }
}
