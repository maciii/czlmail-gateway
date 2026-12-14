use crate::pkg::crypto;

#[cfg(test)]
tokio::task_local! {
    /// Counts hash_password calls of a test task.
    pub(crate) static HASHES: std::cell::Cell<usize>;
}

pub async fn hash_password(p: &str) -> Result<String, crypto::Error> {
    #[cfg(test)]
    let _ = HASHES.try_with(|n| n.set(n.get() + 1));
    crypto::hash_password(p).await
}

pub async fn check_password(p: &str, hash: &str) -> bool {
    crypto::verify_password(p, hash).await.unwrap_or(false)
}
