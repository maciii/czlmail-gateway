use crate::pkg::crypto;

pub async fn hash_password(p: &str) -> Result<String, crypto::Error> {
    crypto::hash_password(p).await
}

pub async fn check_password(p: &str, hash: &str) -> bool {
    crypto::verify_password(p, hash).await.unwrap_or(false)
}
