//! A count of places that the config in force sizes and a swap resizes (`App::put_in_force`):
//! a client's long calls (`long_calls_max`) and its uploads' bodies (`upload_places`). A
//! smaller size cuts no call that holds a place: the places over it are forgotten as their
//! holders give them back, so the count reaches the new size as those calls end.

use std::sync::{Arc, Mutex};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

pub(crate) struct Places {
    sem: Arc<Semaphore>,
    /// Under this lock: every resize, and every place given back. The semaphore's available
    /// permits plus the places held, less `owed`, is `size`.
    state: Mutex<State>,
}

struct State {
    size: usize,
    /// Places held past a shrink, forgotten as they are given back.
    owed: usize,
}

/// A place held: given back, or forgotten if a shrink is owed one, when dropped.
pub(crate) struct Place {
    permit: Option<OwnedSemaphorePermit>,
    places: Arc<Places>,
}

impl Drop for Place {
    fn drop(&mut self) {
        let mut s = self.places.state.lock().unwrap_or_else(|e| e.into_inner());
        let permit = self.permit.take();
        if s.owed > 0 {
            s.owed -= 1;
            if let Some(p) = permit {
                p.forget();
            }
        } else {
            // Given back under the lock, so a resize never counts it as both held and free.
            drop(permit);
        }
    }
}

impl Places {
    pub(crate) fn new(size: usize) -> Arc<Places> {
        Arc::new(Places { sem: Arc::new(Semaphore::new(size)), state: Mutex::new(State { size, owed: 0 }) })
    }

    /// A place now, or the size the places were full at: one reading, so a refusal and the
    /// number it gives are of the same size.
    pub(crate) fn try_take(self: &Arc<Self>) -> Result<Place, usize> {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        match self.sem.clone().try_acquire_owned() {
            Ok(p) => Ok(Place { permit: Some(p), places: Arc::clone(self) }),
            Err(_) => Err(s.size),
        }
    }

    /// A place, waited for in turn. A wait is not cut by a shrink: it waits on, for a place
    /// under the new size.
    pub(crate) async fn take(self: &Arc<Self>) -> Place {
        let p = self.sem.clone().acquire_owned().await.expect("never closed");
        Place { permit: Some(p), places: Arc::clone(self) }
    }

    /// The places held now.
    pub(crate) fn held(&self) -> usize {
        let s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        (s.size + s.owed).saturating_sub(self.sem.available_permits())
    }

    /// The size from now on. Larger: the new places are free at once (less what a shrink is
    /// still owed). Smaller: free places go at once, and held ones as they are given back.
    pub(crate) fn resize(&self, size: usize) {
        let mut s = self.state.lock().unwrap_or_else(|e| e.into_inner());
        if size >= s.size {
            let grow = size - s.size;
            let cancel = grow.min(s.owed);
            s.owed -= cancel;
            self.sem.add_permits(grow - cancel);
        } else {
            let shrink = s.size - size;
            let gone = self.sem.forget_permits(shrink);
            s.owed += shrink - gone;
        }
        s.size = size;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_shrink_waits_for_the_places_held() {
        let p = Places::new(3);
        let a = p.try_take().unwrap();
        let b = p.try_take().unwrap();
        p.resize(1);
        assert_eq!(p.held(), 2);
        assert_eq!(p.try_take().err(), Some(1));
        drop(a);
        assert_eq!(p.try_take().err(), Some(1), "one is still held, the size");
        drop(b);
        let c = p.try_take().unwrap();
        assert_eq!(p.try_take().err(), Some(1));
        drop(c);
        p.resize(2);
        let _d = p.try_take().unwrap();
        let _e = p.try_take().unwrap();
        assert_eq!(p.try_take().err(), Some(2));
    }

    #[test]
    fn a_growth_cancels_what_a_shrink_is_owed() {
        let p = Places::new(2);
        let a = p.try_take().unwrap();
        let b = p.try_take().unwrap();
        p.resize(0);
        p.resize(3);
        assert_eq!(p.held(), 2);
        let _c = p.try_take().unwrap();
        assert!(p.try_take().is_err());
        drop(a);
        drop(b);
        let _d = p.try_take().unwrap();
        let _e = p.try_take().unwrap();
        assert_eq!(p.try_take().err(), Some(3));
    }
}
