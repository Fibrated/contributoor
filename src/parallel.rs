//! Bounded-concurrency parallel mapping using `std::thread::scope`.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

/// Runs `work` across `items` with at most `max_workers` OS threads and returns
/// results in the original input order.
pub fn map_bounded<T, R, F>(items: &[T], max_workers: usize, work: F) -> Vec<R>
where
    T: Sync,
    R: Send,
    F: Fn(&T) -> R + Sync,
{
    if items.is_empty() {
        return Vec::new();
    }
    let worker_count = max_workers.max(1).min(items.len());
    if worker_count == 1 {
        return items.iter().map(work).collect();
    }

    let next_index = AtomicUsize::new(0);
    let slots: Vec<Mutex<Option<R>>> = (0..items.len()).map(|_| Mutex::new(None)).collect();

    std::thread::scope(|scope| {
        for _ in 0..worker_count {
            let next_index = &next_index;
            let slots = &slots;
            let work = &work;
            scope.spawn(move || {
                loop {
                    let idx = next_index.fetch_add(1, Ordering::Relaxed);
                    if idx >= items.len() {
                        break;
                    }
                    let result = work(&items[idx]);
                    if let Ok(mut guard) = slots[idx].lock() {
                        *guard = Some(result);
                    }
                }
            });
        }
    });

    slots
        .into_iter()
        .map(|slot| {
            slot.into_inner()
                .expect("worker mutex should not be poisoned")
                .expect("every work item should have a result")
        })
        .collect()
}
