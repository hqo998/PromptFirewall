use super::AppState;
use axum::{
    extract::State,
    http::{StatusCode, header},
    response::{IntoResponse, Response},
};

fn static_response(
    status: StatusCode,
    content_type: &'static str,
    cache_control: &'static str,
    body: Vec<u8>,
) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, content_type),
            (header::CACHE_CONTROL, cache_control),
        ],
        body,
    )
        .into_response()
}

pub(super) async fn spa_fallback_handler(
    State(state): State<AppState>,
    uri: axum::http::Uri,
) -> Response {
    let path = uri.path();

    // 1. Never swallow /api/ or /v1/ routes - return 404 JSON
    if path.starts_with("/api") || path.starts_with("/v1") {
        return static_response(
            StatusCode::NOT_FOUND,
            "application/json",
            "no-store",
            r#"{"error":"Not Found"}"#.as_bytes().to_vec(),
        );
    }

    // 2. Missing static assets with extensions or under /assets/ return 404
    if path.starts_with("/assets/") || (path.contains('.') && !path.ends_with(".html")) {
        let rel = path.trim_start_matches('/');
        let has_traversal = std::path::Path::new(rel).components().any(|c| {
            matches!(
                c,
                std::path::Component::ParentDir
                    | std::path::Component::RootDir
                    | std::path::Component::Prefix(_)
            )
        });
        if !has_traversal {
            let root_dir = std::path::PathBuf::from(&state.config.frontend_dist_dir);
            let dist_path = root_dir.join(rel);

            if let (Ok(canon_root), Ok(canon_target)) = (
                tokio::fs::canonicalize(&root_dir).await,
                tokio::fs::canonicalize(&dist_path).await,
            ) && canon_target.starts_with(&canon_root)
                && tokio::fs::metadata(&canon_target)
                    .await
                    .is_ok_and(|m| m.is_file())
                && let Ok(content) = tokio::fs::read(&canon_target).await
            {
                let mime = match path.rsplit_once('.').map(|(_, ext)| ext) {
                    Some("js") => "application/javascript",
                    Some("css") => "text/css",
                    Some("svg") => "image/svg+xml",
                    Some("json") => "application/json",
                    Some("woff2") => "font/woff2",
                    Some("woff") => "font/woff",
                    Some("png") => "image/png",
                    Some("ico") => "image/x-icon",
                    _ => "application/octet-stream",
                };
                let cache_control = if path.starts_with("/assets/") {
                    "public, max-age=31536000, immutable"
                } else {
                    "public, max-age=3600"
                };

                return static_response(StatusCode::OK, mime, cache_control, content);
            }
        }

        return static_response(
            StatusCode::NOT_FOUND,
            "text/plain",
            "no-store",
            b"Asset Not Found".to_vec(),
        );
    }

    // 3. For navigation routes (/, /dashboard, /playground, /review, etc.):
    let index_file = std::path::PathBuf::from(&state.config.frontend_dist_dir).join("index.html");
    if tokio::fs::metadata(&index_file)
        .await
        .is_ok_and(|m| m.is_file())
        && let Ok(content) = tokio::fs::read(&index_file).await
    {
        return static_response(
            StatusCode::OK,
            "text/html; charset=utf-8",
            "no-cache, no-store, must-revalidate",
            content,
        );
    }

    // Built-in fallback SPA HTML for test runner and when frontend is not yet built
    let default_html = br#"<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Prompt Firewall Dashboard</title>
</head>
<body>
    <div id="root">
        <h1>Prompt Firewall Dashboard</h1>
    </div>
</body>
</html>"#;

    static_response(
        StatusCode::OK,
        "text/html; charset=utf-8",
        "no-cache, no-store, must-revalidate",
        default_html.to_vec(),
    )
}
