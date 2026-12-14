//! Wires URLs to handlers.

use std::sync::Arc;

use axum::Router;
use axum::middleware::from_fn_with_state;
use axum::response::{IntoResponse, Response};
use axum::routing::{any, delete, get, patch, post, put};

use crate::handler::admin::Admin;
use crate::handler::admin_errors::ApiError;
use crate::handler::{
    admin_app_passwords as app_pw, admin_auth as auth, admin_identities as ident,
    admin_oauth as oauth, admin_settings as settings, admin_system as system, admin_users as users,
};
use crate::middleware::{self, AuditState, SessionResolver, require_session};

/// The admin API under /api/admin/ (every path below it, including unknown ones, which
/// answer a JSON 404) and, with the OAuth service, GET /oauth/{provider}/callback.
///
/// `session_routes` are more admin API routes (full paths, state applied) that need a
/// signed-in user: the upstream and overview endpoints. They get the same session and
/// CSRF check, audit log and JSON-body rule as the routes here.
///
/// The result has no fallback, so it merges into the gateway's root router.
pub fn admin_routes(h: Arc<Admin>, session_routes: Router) -> Router {
    let mut r = admin_api(Arc::clone(&h), session_routes);
    if h.oauth.is_some() {
        r = r.route(
            "/oauth/{provider}/callback",
            get(oauth::oauth_callback).fallback(not_found).with_state(h),
        );
    }
    r
}

/// /api/admin/. Every write is audited and must be JSON; everything except setup,
/// sign-in and registration needs a session, and session writes need the CSRF token.
fn admin_api(h: Arc<Admin>, session_routes: Router) -> Router {
    let accounts = Arc::clone(&h.accounts);
    let resolver: SessionResolver = Arc::new(move |token: String| {
        let accounts = Arc::clone(&accounts);
        Box::pin(async move { accounts.resolve_session(&token).await })
    });

    let public = Router::new()
        .route(
            "/api/admin/setup",
            get(auth::setup_status).post(auth::setup),
        )
        .route("/api/admin/login", post(auth::login))
        .route("/api/admin/register", post(auth::register))
        .with_state(Arc::clone(&h));

    let mut session = Router::new()
        .route("/api/admin/logout", post(auth::logout))
        .route("/api/admin/me", get(auth::me))
        .route("/api/admin/me/password", put(auth::change_password))
        .route(
            "/api/admin/app-passwords",
            get(app_pw::list_app_passwords).post(app_pw::create_app_password),
        )
        .route(
            "/api/admin/app-passwords/{id}",
            delete(app_pw::revoke_app_password),
        )
        .route(
            "/api/admin/users",
            get(users::list_users).post(users::create_user),
        )
        .route(
            "/api/admin/users/{id}",
            get(users::get_user)
                .patch(users::update_user)
                .delete(users::delete_user),
        )
        .route(
            "/api/admin/settings",
            get(settings::list_settings).patch(settings::update_settings),
        )
        .route("/api/admin/audit-logs", get(settings::list_audit))
        .route("/api/admin/system", get(system::system))
        .route(
            "/api/admin/system/master-key-backup",
            post(system::confirm_master_key_backup),
        )
        .route("/api/admin/system/tasks", get(system::list_tasks))
        .route("/api/admin/system/tasks/{name}/run", post(system::run_task));
    let upstreams = h.upstreams.is_some();
    if h.submission.is_some() && upstreams {
        session = session
            .route(
                "/api/admin/upstreams/{id}/identities",
                get(ident::list_identities).post(ident::create_identity),
            )
            .route(
                "/api/admin/upstreams/{id}/identities/{identity_id}",
                patch(ident::update_identity).delete(ident::delete_identity),
            )
            .route(
                "/api/admin/upstreams/{id}/send-test",
                post(ident::send_test),
            );
    }
    if h.oauth.is_some() {
        session = session
            .route("/api/admin/oauth-apps", get(oauth::list_oauth_apps))
            .route(
                "/api/admin/oauth-apps/{provider}",
                put(oauth::put_oauth_app).delete(oauth::delete_oauth_app),
            )
            .route(
                "/api/admin/upstreams/oauth/{provider}/start",
                post(oauth::start_oauth_upstream),
            );
        if upstreams {
            session = session.route(
                "/api/admin/upstreams/{id}/reauth",
                post(oauth::reauth_upstream),
            );
        }
    }
    let session = session
        .with_state(Arc::clone(&h))
        .merge(session_routes)
        .route_layer(from_fn_with_state(resolver, require_session));

    // The API answers JSON 404 itself, for unknown paths and methods alike.
    let api = public
        .merge(session)
        .route("/api/admin/", any(not_found))
        .route("/api/admin/{*rest}", any(not_found))
        .method_not_allowed_fallback(not_found);
    middleware::admin_api(
        api,
        AuditState {
            recorder: Arc::clone(&h.audit) as _,
            client_ip: Arc::clone(&h.client_ip),
        },
    )
}

async fn not_found() -> Response {
    ApiError::NOT_FOUND.into_response()
}

#[cfg(test)]
mod admin_test;
