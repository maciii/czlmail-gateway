//! Read-only admin profile/device routes over the same legacy main DB.
//! Admin session validation is a separate trusted port, not JMAP Basic.
use super::registry::canonical;
use http::{HeaderValue, Method, Request, Response, StatusCode, header};
use rusqlite::{Connection, OptionalExtension};
use serde_json::{Value, json};

pub enum AdminSession {
    Denied,
    StoreFailure,
    VerifiedUser(String),
}

pub trait AdminSessionPort {
    fn resolve(&self, request: &Request<Vec<u8>>) -> AdminSession;
    /// Optional freshly-issued CSRF cookie for a verified GET /me request.
    /// Only trusted session code generates this header; the read handler does
    /// not implement a token generator or copy any incoming header.
    fn refresh_csrf_cookie(&self, _: &Request<Vec<u8>>) -> Option<HeaderValue> {
        None
    }
}

pub(super) fn envelope(status: StatusCode, code: u32, msg: &str, data: Value) -> Response<Value> {
    let mut result = Response::new(json!({"code":code,"data":data,"msg":msg}));
    *result.status_mut() = status;
    result.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    result
}
pub(super) fn rejected() -> Response<Value> {
    envelope(
        StatusCode::UNAUTHORIZED,
        40100,
        "unauthenticated",
        json!({}),
    )
}
pub(super) fn failed() -> Response<Value> {
    envelope(
        StatusCode::INTERNAL_SERVER_ERROR,
        50000,
        "internal_error",
        json!({}),
    )
}
pub(super) fn fmt_time(s: Option<&str>) -> Result<String, ()> {
    let timestamp = canonical(s).ok_or(())?;
    Ok(match timestamp.split_once('.') {
        Some((seconds, _)) => format!("{seconds}Z"),
        None => timestamp,
    })
}
pub(super) fn optional_time(s: Option<String>) -> Result<Option<String>, ()> {
    s.as_deref().map(|s| fmt_time(Some(s))).transpose()
}

pub(super) fn route(
    db: &Connection,
    port: &dyn AdminSessionPort,
    req: &Request<Vec<u8>>,
    tasks: Option<&crate::maintenance::DetachedMaintenance>,
    registry: &std::cell::RefCell<super::registry::Registry>,
) -> Option<Response<Value>> {
    if let Some(target)=super::admin_directory::target(req) {
        let user=match port.resolve(req) {
            AdminSession::VerifiedUser(user) if !user.is_empty()=>user,
            AdminSession::StoreFailure=>return Some(failed()),
            _=>return Some(rejected()),
        };
        let Ok(registry)=registry.try_borrow() else {return Some(failed());};
        return Some(super::admin_directory::read(db,&registry,&user,target));
    }
    let me = match (req.method(), req.uri().path()) {
        (&Method::GET, "/api/admin/setup") => {
            return Some(match super::admin_settings::setup(db) {
                Ok(value) => envelope(StatusCode::OK, 200, "success", value),
                Err(_) => failed(),
            });
        }
        (&Method::GET, "/api/admin/settings") => None,
        (&Method::GET, "/api/admin/system/tasks") if tasks.is_some() => None,
        (&Method::GET, "/api/admin/me") => Some(true),
        (&Method::GET, "/api/admin/app-passwords") => Some(false),
        _ => return None,
    };
    let user = match port.resolve(req) {
        AdminSession::VerifiedUser(user) if !user.is_empty() => user,
        AdminSession::StoreFailure => return Some(failed()),
        _ => return Some(rejected()),
    };
    let Some(me) = me else {
        let tasks = tasks.filter(|_| req.uri().path() == "/api/admin/system/tasks");
        return Some(settings(db, &user, tasks));
    };
    let value = match read(db, &user, me) {
        Ok(Some(data)) => data,
        Ok(None) => return Some(rejected()),
        Err(()) => return Some(failed()),
    };
    let mut result = envelope(StatusCode::OK, 200, "success", value);
    if me {
        if let Some(cookie) = port.refresh_csrf_cookie(req) {
            result.headers_mut().append(header::SET_COOKIE, cookie);
        }
    }
    Some(result)
}

fn settings(db: &Connection, user: &str, tasks: Option<&crate::maintenance::DetachedMaintenance>) -> Response<Value> {
    let result: rusqlite::Result<Response<Value>> = (|| {
        let tx = db.unchecked_transaction()?;
        let role: Option<String> = tx.query_row(
            "SELECT role FROM users WHERE public_id=? AND disabled=0",
            [user], |row| row.get(0),
        ).optional()?;
        let response = match role.as_deref() {
            Some("admin" | "owner") if tasks.is_some() =>
                envelope(StatusCode::OK, 200, "success", tasks.unwrap().status()
                    .map_err(|_| rusqlite::Error::InvalidQuery)?),
            Some("admin" | "owner") =>
                envelope(StatusCode::OK, 200, "success", super::admin_settings::settings(&tx)?),
            Some(_) => envelope(StatusCode::FORBIDDEN, 40301, "forbidden", json!({})),
            None => rejected(),
        };
        tx.commit()?;
        Ok(response)
    })();
    result.unwrap_or_else(|_| failed())
}

fn read(db: &Connection, user: &str, me: bool) -> Result<Option<Value>, ()> {
    let tx = db.unchecked_transaction().map_err(|_| ())?;
    let row = tx
        .query_row(
            "SELECT id,public_id,email,name,role,last_login_at,created_at FROM users
        WHERE public_id=? AND disabled=0",
            [user],
            |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<String>>(6)?,
                ))
            },
        )
        .optional()
        .map_err(|_| ())?;
    let Some((id, key, email, name, role, last, created)) = row else {
        return Ok(None);
    };
    let data = if me {
        json!({"id":key,"email":email,"name":name,"role":role,"disabled":false,
            "lastLoginAt":optional_time(last)?,"createdAt":fmt_time(created.as_deref())?})
    } else {
        let mut query = tx
            .prepare(
                "SELECT public_id,name,prefix,created_at,last_used_at,last_used_ip
             FROM app_passwords WHERE user_id=? ORDER BY id DESC",
            )
            .map_err(|_| ())?;
        let mut rows = query.query([id]).map_err(|_| ())?;
        let mut devices = Vec::new();
        while let Some(row) = rows.next().map_err(|_| ())? {
            let id: String = row.get(0).map_err(|_| ())?;
            let name: String = row.get(1).map_err(|_| ())?;
            let prefix: String = row.get(2).map_err(|_| ())?;
            let created: Option<String> = row.get(3).map_err(|_| ())?;
            let last: Option<String> = row.get(4).map_err(|_| ())?;
            let peer: Option<String> = row.get(5).map_err(|_| ())?;
            devices.push(
                json!({"id":id,"name":name,"prefix":format!("czl_{prefix}_"),
                "createdAt":fmt_time(created.as_deref())?,"lastUsedAt":optional_time(last)?,
                "lastUsedIp":peer.unwrap_or_default()}),
            );
        }
        json!(devices)
    };
    tx.commit().map_err(|_| ())?;
    Ok(Some(data))
}
