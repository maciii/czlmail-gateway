//! Serve an already-audited, immutable Next static export for the legacy
//! /admin path. Lookup is against preowned bytes; requests cannot resolve
//! a filesystem path or activate a proxy/API. Keeps the Web source unchanged.
use http::{Method, Request, Response, StatusCode, header};
use std::collections::BTreeMap;

const PREFIX: &str = "/admin";
const NOT_INSTALLED: &[u8] = b"The admin web is not installed in this build (GATEWAY_WEB_DIR). The admin API is under /api/admin/.\n";

#[derive(Debug, thiserror::Error)]
#[error("admin export is missing or outside the supported immutable bundle layout")]
pub struct InvalidExport;

pub struct AdminWeb {
    assets: Option<BTreeMap<String, Vec<u8>>>,
}

impl AdminWeb {
    /// Load only the configured site's own static Next export. Requests
    /// never select paths. Reject symlink, reparse, oversized, and partial
    /// trees rather than reading outside the selected trusted build.
    #[cfg(feature="candidate-cli")]
    pub fn from_owned_static_tree(path:&std::path::Path)->Result<Self,InvalidExport>{
        use std::{fs,io::Read,path::PathBuf};
        let absolute=if path.is_absolute(){path.to_owned()}else{
            std::env::current_dir().map_err(|_|InvalidExport)?.join(path)
        };
        if absolute.components().any(|c|matches!(c,std::path::Component::ParentDir)){
            return Err(InvalidExport);
        }
        let plain=|m:&fs::Metadata|{
            if m.file_type().is_symlink(){return false;}
            #[cfg(windows)]{
                use std::os::windows::fs::MetadataExt;
                if m.file_attributes()&0x400!=0{return false;}
            }
            true
        };
        for dir in absolute.ancestors(){
            let m=fs::symlink_metadata(dir).map_err(|_|InvalidExport)?;
            if !plain(&m)||!m.is_dir(){return Err(InvalidExport);}
        }
        let root=absolute.canonicalize().map_err(|_|InvalidExport)?;
        let mut todo:Vec<(PathBuf,String)>=vec![(root,String::new())];
        let mut files=BTreeMap::new();
        let mut count=0usize;
        let mut bytes=0usize;
        while let Some((current,prefix))=todo.pop(){
            for entry in fs::read_dir(&current).map_err(|_|InvalidExport)?{
                count+=1;
                if count>16_384{return Err(InvalidExport);}
                let entry=entry.map_err(|_|InvalidExport)?;
                let name=entry.file_name();
                let name=name.to_str().ok_or(InvalidExport)?;
                let leaf=if prefix.is_empty(){name.to_owned()}else{format!("{prefix}/{name}")};
                if !safe_path(&leaf)||leaf.len()>512{return Err(InvalidExport);}
                let path=entry.path();
                let m=fs::symlink_metadata(&path).map_err(|_|InvalidExport)?;
                if !plain(&m){return Err(InvalidExport);}
                if m.is_dir(){todo.push((path,leaf));continue;}
                if !m.is_file()||m.len()>32*1024*1024{return Err(InvalidExport);}
                bytes=bytes.checked_add(m.len() as usize).filter(|n|*n<=256*1024*1024).ok_or(InvalidExport)?;
                let f=fs::File::open(path).map_err(|_|InvalidExport)?;
                let mut content=Vec::with_capacity(m.len() as usize);
                f.take(m.len()+1).read_to_end(&mut content).map_err(|_|InvalidExport)?;
                if content.len()!=m.len() as usize{return Err(InvalidExport);}
                files.insert(leaf,content);
            }
        }
        Self::from_audited_export(files)
    }

    pub(crate) fn installed(&self)->bool{self.assets.is_some()}

    pub fn not_installed() -> Self { Self { assets: None } }

    /// Files come from a trusted static build process, never a request path,
    /// another website or an externally supplied zip.
    pub fn from_audited_export(assets: BTreeMap<String, Vec<u8>>) -> Result<Self, InvalidExport> {
        if assets.len() > 16_384 || !assets.contains_key("index.html") ||
            assets.keys().any(|p| !safe_path(p)) ||
            assets.values().try_fold(0usize, |n, asset| n.checked_add(asset.len()))
                .is_none_or(|total| total > 256 * 1024 * 1024)
        {
            return Err(InvalidExport);
        }
        Ok(Self { assets: Some(assets) })
    }

    pub fn route(&self, req: &Request<Vec<u8>>) -> Option<Response<Vec<u8>>> {
        let path = req.uri().path();
        let head = req.method() == Method::HEAD;
        let get = req.method() == Method::GET || head;
        if get && path == "/" {
            return Some(redirect(StatusCode::FOUND, "/admin/", None, head));
        }
        if get && path == "/setup" {
            // Legacy client URLs carry the existing query to the local setup
            // page only. Never put it in logs or an external redirect.
            return Some(redirect(StatusCode::FOUND, "/admin/setup/", req.uri().query(), head));
        }
        if path != PREFIX && !path.starts_with("/admin/") { return None; }
        let Some(assets) = &self.assets else {
            return Some(body(StatusCode::SERVICE_UNAVAILABLE, "text/plain; charset=utf-8", NOT_INSTALLED, head));
        };
        if !get {
            let mut response = body(StatusCode::METHOD_NOT_ALLOWED, "text/plain; charset=utf-8", b"Method Not Allowed\n", head);
            response.headers_mut().insert(header::ALLOW, header::HeaderValue::from_static("GET, HEAD"));
            return Some(response);
        }
        let short = path.strip_prefix(PREFIX).unwrap_or_default().strip_prefix('/').unwrap_or_default();
        let relative = short.trim_end_matches('/');
        if !relative.is_empty() && !safe_path(relative) || short.ends_with("//") {
            return Some(not_found(head));
        }
        let is_leaf = relative.rsplit('/').next().is_some_and(|v| v.contains('.'));
        if !path.ends_with('/') && !is_leaf {
            return Some(redirect(StatusCode::PERMANENT_REDIRECT, &format!("{path}/"), req.uri().query(), head));
        }
        let key = if relative.is_empty() { "index.html".into() }
            else if path.ends_with('/') { format!("{relative}/index.html") }
            else { relative.into() };
        let Some(bytes) = assets.get(&key) else {
            return Some(assets.get("404.html").map_or_else(|| not_found(head), |page| {
                body(StatusCode::NOT_FOUND, "text/html; charset=utf-8", page, head)
            }));
        };
        let mut response = body(StatusCode::OK, mime(&key), bytes, head);
        if key.starts_with("_next/static/") {
            response.headers_mut().insert(header::CACHE_CONTROL,
                header::HeaderValue::from_static("public, max-age=31536000, immutable"));
        }
        Some(response)
    }
}

fn safe_path(path: &str) -> bool {
    !path.is_empty() && path.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b'/')
    }) && path.split('/').all(|part| !part.is_empty() && part != "." && part != "..")
}

fn redirect(status: StatusCode, path: &str, query: Option<&str>, head: bool) -> Response<Vec<u8>> {
    let mut location = path.to_owned();
    if let Some(query) = query.filter(|q| !q.is_empty()) {
        location.push('?');
        location.push_str(query);
    }
    let Ok(value) = header::HeaderValue::from_str(&location) else { return not_found(head); };
    let safe = location.replace('&', "&amp;").replace('<', "&lt;")
        .replace('>', "&gt;").replace('"', "&quot;").replace('\'', "&#39;");
    let html = format!("<a href=\"{safe}\">{}</a>.\n\n", status.canonical_reason().unwrap_or_default());
    let mut res = body(status, "text/html; charset=utf-8", html.as_bytes(), head);
    res.headers_mut().insert(header::LOCATION, value);
    res
}

fn not_found(head: bool) -> Response<Vec<u8>> {
    body(StatusCode::NOT_FOUND, "text/plain; charset=utf-8", b"404 page not found\n", head)
}

fn body(status: StatusCode, mime: &'static str, bytes: &[u8], head: bool) -> Response<Vec<u8>> {
    let mut res = Response::new(if head { Vec::new() } else { bytes.to_vec() });
    *res.status_mut() = status;
    res.headers_mut().insert(header::CONTENT_TYPE, header::HeaderValue::from_static(mime));
    res.headers_mut().insert(header::CONTENT_LENGTH,
        header::HeaderValue::from_str(&bytes.len().to_string()).expect("length digits"));
    res.headers_mut().insert(header::X_CONTENT_TYPE_OPTIONS, header::HeaderValue::from_static("nosniff"));
    res
}

fn mime(path: &str) -> &'static str {
    match path.rsplit_once('.').map(|(_, ext)| ext) {
        Some("html") => "text/html; charset=utf-8",
        Some("css") => "text/css; charset=utf-8",
        Some("js" | "mjs") => "text/javascript; charset=utf-8",
        Some("json" | "map") => "application/json",
        Some("txt") => "text/plain; charset=utf-8",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("jpeg" | "jpg") => "image/jpeg",
        Some("webp") => "image/webp",
        Some("ico") => "image/x-icon",
        Some("woff2") => "font/woff2",
        Some("woff") => "font/woff",
        _ => "application/octet-stream",
    }
}


#[cfg(test)]
mod tests {
    use super::*;

    fn request(method: Method, uri: &str) -> Request<Vec<u8>> {
        Request::builder().method(method).uri(uri).body(Vec::new()).unwrap()
    }

    #[test]
    fn trusted_admin_assets_resolve_beneath_legacy_prefix() {
        let web = AdminWeb::from_audited_export(BTreeMap::from([
            ("index.html".into(), b"admin home".to_vec()),
            ("setup/index.html".into(), b"setup".to_vec()),
            ("_next/static/v.js".into(), b"console.log(0)".to_vec()),
        ])).unwrap();
        let setup = web.route(&request(Method::GET, "/setup?token=synthetic")).unwrap();
        assert_eq!(setup.status(), StatusCode::FOUND);
        assert_eq!(setup.headers()[header::LOCATION], "/admin/setup/?token=synthetic");
        let canonical = web.route(&request(Method::GET, "/admin/setup?q=1")).unwrap();
        assert_eq!(canonical.status(), StatusCode::PERMANENT_REDIRECT);
        assert_eq!(canonical.headers()[header::LOCATION], "/admin/setup/?q=1");
        assert_eq!(web.route(&request(Method::GET, "/admin/setup/")).unwrap().body().as_slice(), b"setup");
        let head = web.route(&request(Method::HEAD, "/admin/_next/static/v.js")).unwrap();
        assert_eq!(head.status(), StatusCode::OK);
        assert!(head.body().is_empty());
        assert_eq!(head.headers()[header::CONTENT_TYPE], "text/javascript; charset=utf-8");
        assert_eq!(head.headers()[header::CONTENT_LENGTH], "14");
        assert_eq!(web.route(&request(Method::GET, "/admin/%2E%2E/gateway.sqlite")).unwrap().status(),
            StatusCode::NOT_FOUND);
        assert!(web.route(&request(Method::GET, "/api/admin/settings")).is_none());
        assert_eq!(AdminWeb::not_installed().route(&request(Method::GET, "/admin/")).unwrap().status(),
            StatusCode::SERVICE_UNAVAILABLE);
    }
}
