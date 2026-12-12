use std::borrow::Borrow;
use std::collections::HashMap;
use std::hash::Hash;

/// Bounded tick-based LRU cache shared by the embedding, classifier, and topic-judge layers.
pub(crate) struct BoundedLruCache<K, V> {
    capacity: usize,
    clock: u64,
    entries: HashMap<K, (V, u64)>,
}

impl<K, V> BoundedLruCache<K, V>
where
    K: Eq + Hash + Clone,
{
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            clock: 0,
            entries: HashMap::with_capacity(capacity.min(256)),
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn get<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: Borrow<Q>,
        Q: Eq + Hash + ?Sized,
        V: Clone,
    {
        let (val, tick) = self.entries.get_mut(key)?;
        self.clock = self.clock.wrapping_add(1);
        *tick = self.clock;
        Some(val.clone())
    }

    pub fn insert(&mut self, key: K, value: V) {
        if self.capacity == 0 {
            return;
        }
        self.clock = self.clock.wrapping_add(1);
        let tick = self.clock;
        if let Some(existing) = self.entries.get_mut(&key) {
            *existing = (value, tick);
            return;
        }
        if self.entries.len() >= self.capacity
            && let Some(oldest_key) = self
                .entries
                .iter()
                .min_by_key(|(_, (_, last_used))| *last_used)
                .map(|(k, _)| k.clone())
        {
            self.entries.remove(&oldest_key);
        }
        self.entries.insert(key, (value, tick));
    }
}

impl<V> BoundedLruCache<String, V> {
    pub fn insert_within_bytes(&mut self, key: String, value: V, max_key_bytes: usize) {
        if key.len() > max_key_bytes {
            return;
        }
        self.insert(key, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bounded_lru_eviction_and_max_key_bytes() {
        let mut cache = BoundedLruCache::new(2);
        cache.insert_within_bytes("a".to_string(), 1, 4);
        cache.insert_within_bytes("b".to_string(), 2, 4);
        assert_eq!(cache.get("a"), Some(1));
        cache.insert_within_bytes("c".to_string(), 3, 4);
        assert_eq!(cache.get("b"), None);
        assert_eq!(cache.get("a"), Some(1));
        assert_eq!(cache.get("c"), Some(3));

        cache.insert_within_bytes("oversized".to_string(), 99, 4);
        assert_eq!(cache.get("oversized"), None);
        assert_eq!(cache.len(), 2);
    }
}
