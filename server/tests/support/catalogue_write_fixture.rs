//! Private integration-test helper for a harness-owned SQLite fixture.
//! No HTTP route, live database constructor, provider, key or session access.
use rusqlite::{Connection, OpenFlags, OptionalExtension, TransactionBehavior, params};
use std::{fs, path::{Path, PathBuf}, time::Duration};

#[derive(Debug, Eq, PartialEq)]
pub(super) struct DefaultChanged {
    pub(super) owner_public_id: String,
    pub(super) account_public_id: String,
}
/// App-supplied verified principal. Activity and ownership are still rechecked.
pub(super) struct CatalogueActor { public_id: String }
impl CatalogueActor {
    pub(super) fn from_verified_principal(public_id: String) -> Self { Self { public_id } }
}
/// Called after commit for a metadata/stream invalidation; not runner retirement.
pub(super) trait CatalogueLifecycle {
    fn default_changed(&mut self, event: DefaultChanged);
}
#[derive(Debug, thiserror::Error)]
pub(super) enum FixtureError {
    #[error("synthetic catalogue store required")]
    InvalidFixture,
    #[error("fixture catalogue unavailable")]
    Open,
}
pub(super) struct FixtureCatalogue<'a,L> { db: Connection, lifecycle: L, _file: &'a Path }
impl<'a,L: CatalogueLifecycle> FixtureCatalogue<'a,L> {
    pub(super) fn open(fixture: &'a OwnedFixture<'_>, lifecycle: L) -> Result<Self, FixtureError> {
        let file = fixture.db_file();
        let db = Connection::open_with_flags(file, OpenFlags::SQLITE_OPEN_READ_WRITE|OpenFlags::SQLITE_OPEN_NOFOLLOW)
            .map_err(|_| FixtureError::Open)?;
        db.busy_timeout(Duration::from_secs(5)).map_err(|_| FixtureError::Open)?;
        db.execute_batch("PRAGMA foreign_keys=ON; PRAGMA trusted_schema=OFF; PRAGMA synchronous=NORMAL;")
            .map_err(|_| FixtureError::Open)?;
        let journal = db.query_row("PRAGMA journal_mode", [], |row|row.get::<_,String>(0)).map_err(|_|FixtureError::Open)?;
        if journal != "wal" { return Err(FixtureError::InvalidFixture) }
        Ok(Self { db, lifecycle, _file:file })
    }
    pub(super) fn lifecycle(&self) -> &L { &self.lifecycle }
    pub(super) fn set_default(&mut self, actor: &CatalogueActor, target: &str, stamps: [&str;2]) -> rusqlite::Result<bool> {
        let tx = self.db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let row = tx.query_row(
            "SELECT u.id,u.user_id,owner.public_id,u.public_id FROM upstreams u
             JOIN users owner ON owner.id=u.user_id
             JOIN users actor ON actor.public_id=? AND actor.disabled=0
             WHERE u.public_id=? AND (actor.id=owner.id OR actor.role='owner'
              OR (actor.role='admin' AND owner.role='user'))",
            [actor.public_id.as_str(),target],
            |r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,String>(2)?,r.get::<_,String>(3)?)),
        ).optional()?;
        let Some((id,owner,owner_public_id,account_public_id))=row else {return Ok(false)};
        tx.execute("UPDATE upstreams SET is_default=0,updated_at=? WHERE user_id=? AND id<>?",params![stamps[0],owner,id])?;
        let n=tx.execute("UPDATE upstreams SET is_default=1,updated_at=? WHERE user_id=? AND id=?",params![stamps[1],owner,id])?;
        if n!=1{return Err(rusqlite::Error::QueryReturnedNoRows)}
        tx.commit()?;
        self.lifecycle.default_changed(DefaultChanged{owner_public_id,account_public_id});
        Ok(true)
    }
}

/// Harness-owned parent created exclusively for this test run. No caller may
/// supply its path, and the Go helper inherits it as its temp root.
pub(super) struct FixtureOwner { dir: PathBuf }
pub(super) struct OwnedFixture<'a> { _owner: &'a FixtureOwner, db_file: PathBuf }

impl FixtureOwner {
    pub(super) fn new() -> std::io::Result<Self> {
        let unique = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)
            .map_err(std::io::Error::other)?.as_nanos();
        let dir = std::env::temp_dir().join(format!("czl-gateway-default-test-{}-{unique}",std::process::id()));
        fs::create_dir(&dir)?;
        Ok(Self{dir:dir.canonicalize()?})
    }
    pub(super) fn dir(&self)->&Path { &self.dir }
    pub(super) fn claim_child(&self,path:&Path)->Result<OwnedFixture<'_>,FixtureError>{
        let invalid=||FixtureError::InvalidFixture;
        if !fs::symlink_metadata(path).map_err(|_|invalid())?.file_type().is_dir(){return Err(invalid())}
        let root=path.canonicalize().map_err(|_|invalid())?;
        if root.parent()!=Some(self.dir.as_path())
            || !root.file_name().and_then(|name|name.to_str()).is_some_and(|name|name.starts_with("gateway-fixture-")){
            return Err(invalid())
        }
        let subject=root.join("rust-subject");
        if !fs::symlink_metadata(&subject).map_err(|_|invalid())?.file_type().is_dir() || subject.canonicalize().map_err(|_|invalid())? != subject {
            return Err(invalid())
        }
        let db_file=subject.join("gateway.sqlite");
        if !fs::symlink_metadata(&db_file).map_err(|_|invalid())?.file_type().is_file() || db_file.canonicalize().map_err(|_|invalid())? != db_file {
            return Err(invalid())
        }
        Ok(OwnedFixture{_owner:self,db_file})
    }
}
impl OwnedFixture<'_>{
    pub(super) fn db_file(&self)->&Path { &self.db_file }
}
impl Drop for FixtureOwner{
    fn drop(&mut self){
        // The Go harness removes its own child. Never recursively delete.
        let _=fs::remove_dir(&self.dir);
    }
}
