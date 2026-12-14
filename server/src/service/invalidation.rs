use std::sync::{Arc, RwLock};

/// Tells listeners that credentials of a user stopped working: the user was disabled,
/// deleted or renamed, or one app password was revoked. The JMAP server closes the
/// user's EventSource connections and drops cached sessions; clients holding a
/// still-valid app password reconnect and authenticate again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserInvalidation {
    pub user_public_id: String,
    /// The revoked app password's public id; empty when every credential of the user is
    /// affected.
    pub app_password_id: String,
    /// "disabled", "deleted", "email_changed", "app_password_revoked".
    pub reason: String,
}

type RevokedFn = Arc<dyn Fn(&UserInvalidation) + Send + Sync>;
type ChangedFn = Arc<dyn Fn(&str) + Send + Sync>;

/// Fans out user changes. Listeners run synchronously after the change is committed
/// and must not block.
#[derive(Default)]
pub struct Invalidations {
    revoked: RwLock<Vec<RevokedFn>>,
    changed: RwLock<Vec<ChangedFn>>,
}

impl Invalidations {
    /// A hub without listeners.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers `f` for every [`UserInvalidation`].
    pub fn subscribe(&self, f: impl Fn(&UserInvalidation) + Send + Sync + 'static) {
        write(&self.revoked).push(Arc::new(f));
    }

    /// Registers `f` for any change to a user row, including ones that make credentials
    /// valid again (re-enabling); the Basic cache uses it to forget failures.
    pub fn on_user_changed(&self, f: impl Fn(&str) + Send + Sync + 'static) {
        write(&self.changed).push(Arc::new(f));
    }

    pub fn publish(&self, ev: &UserInvalidation) {
        // Listeners run outside the lock so they may subscribe themselves.
        let fns = read(&self.revoked).clone();
        for f in fns {
            f(ev);
        }
    }

    pub fn user_changed(&self, user_public_id: &str) {
        let fns = read(&self.changed).clone();
        for f in fns {
            f(user_public_id);
        }
    }
}

// A listener that panicked does not leave the list inconsistent, so a poisoned lock is
// still usable.
fn read<T>(l: &RwLock<T>) -> std::sync::RwLockReadGuard<'_, T> {
    l.read().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn write<T>(l: &RwLock<T>) -> std::sync::RwLockWriteGuard<'_, T> {
    l.write().unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    use super::*;

    #[test]
    fn fans_out() {
        let hub = Invalidations::new();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let s = seen.clone();
        hub.subscribe(move |ev| s.lock().unwrap().push(ev.reason.clone()));
        let s = seen.clone();
        hub.on_user_changed(move |id| s.lock().unwrap().push(format!("changed {id}")));
        hub.publish(&UserInvalidation {
            user_public_id: "u1".into(),
            app_password_id: String::new(),
            reason: "disabled".into(),
        });
        hub.user_changed("u1");
        assert_eq!(*seen.lock().unwrap(), ["disabled", "changed u1"]);
    }
}
