//! Explicit HTTP redirect policy for the transport's control and data clients.
//!
//! reqwest's default policy follows up to 10 redirects and, on a cross-origin hop, strips
//! only `Authorization`, `Cookie`, `Proxy-Authorization` and `WWW-Authenticate`. rship
//! also sends credentials in other headers (`x-amz-security-token`, SSE-C keys, SAS-bearing
//! `x-ms-copy-source`, metadata-service tokens), and reqwest's default `Referer` carries
//! the previous URL's query (an Azure SAS, for example) to the next host. Its policy hook
//! sees only URLs, not headers, so it cannot strip those itself.
//!
//! The policy here is:
//!
//! - **Same-origin** hops (same scheme, host and port) are followed by reqwest with the
//!   request unchanged, at most [`MAX_REDIRECTS`] hops in one chain.
//! - **`https` → `http` downgrades** are never followed; the request fails with a
//!   permanent protocol error.
//! - **Cross-origin** hops stop inside reqwest with a [`CrossOriginRedirect`] marker error.
//!   [`super::HttpTransport`] then re-issues the request to the new location itself, after
//!   removing every credential-bearing header (see [`strip_credential_headers`]). This keeps
//!   providers that legitimately redirect a download to a pre-signed URL on another host
//!   working (OneDrive `/content`, OneDrive copy monitors), while a signed request for one
//!   service never hands its session token or encryption key to another host. At most
//!   [`MAX_REDIRECTS`] cross-origin hops are re-issued per request.
//! - **A request body is never sent to another origin.** Credentials also travel in bodies
//!   (OAuth refresh and STS forms, service-account assertions), so a cross-origin
//!   `307`/`308`, which must resend the body, fails with a protocol error. `301`/`302` on a
//!   `POST` and `303` become a bodiless `GET` and are followed. A streamed body cannot be
//!   resent at all: reqwest hands a `307`/`308` back to the caller as the response.
//! - **No `Referer`** header is ever added (the clients are built with `referer(false)`).
//!
//! Clients that a backend builds itself (WebDAV's no-redirect clients) keep their own
//! policy: the transport only re-issues a request after a [`CrossOriginRedirect`] marker,
//! which only its own clients produce.

use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use http::{HeaderMap, Method, StatusCode};
use reqwest::redirect::{Attempt, Policy};
use url::Url;

/// Maximum number of same-origin hops reqwest follows in one chain, and of cross-origin
/// hops the transport re-issues for one request.
pub const MAX_REDIRECTS: usize = 10;

/// Marker error a transport client's redirect policy raises at a cross-origin hop so that
/// [`super::HttpTransport`] can re-issue the request without credential headers.
#[derive(Debug, Clone)]
pub(super) struct CrossOriginRedirect {
    pub(super) status: StatusCode,
    pub(super) location: Url,
}

impl std::fmt::Display for CrossOriginRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "HTTP {} cross-origin redirect to {}",
            self.status.as_u16(),
            self.location.origin().ascii_serialization()
        )
    }
}

impl std::error::Error for CrossOriginRedirect {}

#[derive(Debug)]
struct RedirectRefused(String);

impl std::fmt::Display for RedirectRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for RedirectRefused {}

/// What to do with one redirect hop.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum RedirectDecision {
    /// Same-origin hop: let reqwest follow it unchanged.
    Follow,
    /// Cross-origin hop: stop and let the transport re-issue it without credentials.
    CrossOrigin,
    /// Never follow (downgrade, too many hops).
    Refuse(String),
}

/// Decide one redirect hop from `previous` (every URL requested so far in this chain, the
/// last one being the URL that answered with the redirect) to `next`.
pub(super) fn redirect_decision(next: &Url, previous: &[Url]) -> RedirectDecision {
    let Some(from) = previous.last() else {
        return RedirectDecision::Follow;
    };
    if previous.len() > MAX_REDIRECTS {
        return RedirectDecision::Refuse(format!("more than {MAX_REDIRECTS} redirects"));
    }
    if from.scheme() == "https" && next.scheme() != "https" {
        return RedirectDecision::Refuse(format!(
            "refusing redirect from https to {} ({})",
            next.scheme(),
            next.origin().ascii_serialization()
        ));
    }
    if is_same_origin(from, next) {
        RedirectDecision::Follow
    } else {
        RedirectDecision::CrossOrigin
    }
}

fn is_same_origin(a: &Url, b: &Url) -> bool {
    a.scheme() == b.scheme()
        && a.host_str() == b.host_str()
        && a.port_or_known_default() == b.port_or_known_default()
}

/// Build the redirect policy for the transport's own control and data clients.
pub(super) fn transport_redirect_policy() -> Policy {
    Policy::custom(|attempt: Attempt<'_>| {
        match redirect_decision(attempt.url(), attempt.previous()) {
            RedirectDecision::Follow => attempt.follow(),
            RedirectDecision::CrossOrigin => {
                let marker = CrossOriginRedirect {
                    status: attempt.status(),
                    location: attempt.url().clone(),
                };
                attempt.error(marker)
            }
            RedirectDecision::Refuse(why) => attempt.error(RedirectRefused(why)),
        }
    })
}

/// Return the cross-origin redirect marker carried by `err`, if any.
pub(super) fn cross_origin_marker(err: &reqwest::Error) -> Option<CrossOriginRedirect> {
    if !err.is_redirect() {
        return None;
    }
    let mut source = std::error::Error::source(err);
    while let Some(e) = source {
        if let Some(marker) = e.downcast_ref::<CrossOriginRedirect>() {
            return Some(marker.clone());
        }
        source = e.source();
    }
    None
}

/// Turn `prev` (a replayable copy of the request that was redirected) into the request for
/// the cross-origin `location`, following the usual method rules: `303` becomes `GET`
/// (except `HEAD`), `301`/`302` turn a `POST` into a `GET`, and `307`/`308` keep the method
/// and body. Credential headers are always removed.
pub(super) fn cross_origin_follow_up(
    mut prev: reqwest::Request,
    status: StatusCode,
    location: Url,
) -> reqwest::Request {
    let method = prev.method().clone();
    let to_get = match status.as_u16() {
        303 => method != Method::HEAD,
        301 | 302 => method == Method::POST,
        _ => false,
    };
    if to_get {
        *prev.method_mut() = Method::GET;
        *prev.body_mut() = None;
        for name in [
            CONTENT_TYPE,
            CONTENT_LENGTH,
            CONTENT_ENCODING,
            TRANSFER_ENCODING,
        ] {
            prev.headers_mut().remove(name);
        }
    }
    *prev.url_mut() = location;
    strip_credential_headers(prev.headers_mut());
    prev
}

/// Whether `req` carries a non-empty body (which must not be sent to another origin).
pub(super) fn has_body(req: &reqwest::Request) -> bool {
    req.body()
        .is_some_and(|body| body.as_bytes().is_none_or(|bytes| !bytes.is_empty()))
}

/// Remove every header that may carry a credential before a request is sent to another
/// origin: any value marked sensitive (all rship credential headers are built with
/// `HeaderValue::set_sensitive(true)`), anything the `--dump` redaction treats as a secret
/// (authorization, cookies, tokens, keys, signatures), copy-source headers that may embed
/// a SAS, and an explicit `Host` (which would name the old origin).
pub(super) fn strip_credential_headers(headers: &mut HeaderMap) {
    let doomed: Vec<http::HeaderName> = headers
        .iter()
        .filter(|(name, value)| {
            value.is_sensitive()
                || *name == HOST
                || super::redact::is_secret_header_name(name.as_str())
                || matches!(
                    name.as_str(),
                    "www-authenticate" | "x-amz-copy-source" | "x-ms-copy-source"
                )
        })
        .map(|(name, _)| name.clone())
        .collect();
    for name in doomed {
        headers.remove(name);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn u(s: &str) -> Url {
        Url::parse(s).unwrap()
    }

    #[test]
    fn redirect_decisions_cover_same_origin_cross_origin_downgrade_and_hop_limit() {
        let from = vec![u("https://graph.example.com/items/1/content")];
        assert_eq!(
            redirect_decision(&u("https://graph.example.com/other"), &from),
            RedirectDecision::Follow
        );
        assert_eq!(
            redirect_decision(&u("https://cdn.example.net/presigned?sig=x"), &from),
            RedirectDecision::CrossOrigin
        );
        // Same host, other port or scheme: a different origin.
        assert_eq!(
            redirect_decision(&u("https://graph.example.com:8443/x"), &from),
            RedirectDecision::CrossOrigin
        );
        // https -> http is never followed, same host or not.
        for next in [
            "http://graph.example.com/items/1",
            "http://cdn.example.net/x",
        ] {
            assert!(matches!(
                redirect_decision(&u(next), &from),
                RedirectDecision::Refuse(why) if why.contains("https to http")
            ));
        }
        // http -> https upgrade on the same host counts as cross-origin (credentials are
        // stripped, the request is still followed).
        assert_eq!(
            redirect_decision(
                &u("https://plain.example.com/x"),
                &[u("http://plain.example.com/x")]
            ),
            RedirectDecision::CrossOrigin
        );
        // At most MAX_REDIRECTS hops in one chain.
        let mut chain: Vec<Url> = (0..MAX_REDIRECTS)
            .map(|i| u(&format!("https://a.example.com/{i}")))
            .collect();
        assert_eq!(
            redirect_decision(&u("https://a.example.com/x"), &chain),
            RedirectDecision::Follow
        );
        chain.push(u("https://a.example.com/last"));
        assert!(matches!(
            redirect_decision(&u("https://a.example.com/x"), &chain),
            RedirectDecision::Refuse(_)
        ));
    }

    #[test]
    fn cross_origin_follow_up_strips_credentials_and_applies_method_rules() {
        let mut secret = HeaderValue::from_static("custom-secret");
        secret.set_sensitive(true);
        let mut req = reqwest::Request::new(Method::POST, u("https://a.example.com/x"));
        let h = req.headers_mut();
        h.insert(http::header::AUTHORIZATION, "Bearer t".parse().unwrap());
        h.insert("x-amz-security-token", "tok".parse().unwrap());
        h.insert(
            "x-amz-server-side-encryption-customer-key",
            "key".parse().unwrap(),
        );
        h.insert(
            "x-ms-copy-source",
            "https://acct/c/b?sig=s".parse().unwrap(),
        );
        h.insert("x-custom-header", secret);
        h.insert(http::header::HOST, "a.example.com".parse().unwrap());
        h.insert(
            http::header::CONTENT_TYPE,
            "application/json".parse().unwrap(),
        );
        h.insert(http::header::RANGE, "bytes=0-9".parse().unwrap());
        h.insert("x-request-id", "abc".parse().unwrap());
        *req.body_mut() = Some(reqwest::Body::from("{}"));

        let next = cross_origin_follow_up(
            req.try_clone().unwrap(),
            StatusCode::SEE_OTHER,
            u("https://b.example.net/y"),
        );
        assert_eq!(next.method(), Method::GET);
        assert!(next.body().is_none());
        assert_eq!(next.url().as_str(), "https://b.example.net/y");
        let kept: Vec<&str> = next.headers().keys().map(|k| k.as_str()).collect();
        assert_eq!(kept, vec!["range", "x-request-id"], "{kept:?}");

        // 307 keeps the method and the (replayable) body.
        let next = cross_origin_follow_up(
            req.try_clone().unwrap(),
            StatusCode::TEMPORARY_REDIRECT,
            u("https://b.example.net/y"),
        );
        assert_eq!(next.method(), Method::POST);
        assert!(next.body().is_some());
        assert!(next.headers().get(http::header::CONTENT_TYPE).is_some());
        assert!(next.headers().get(http::header::AUTHORIZATION).is_none());

        // 302 on a HEAD stays HEAD.
        let head = reqwest::Request::new(Method::HEAD, u("https://a.example.com/x"));
        let next = cross_origin_follow_up(head, StatusCode::FOUND, u("https://b.example.net/"));
        assert_eq!(next.method(), Method::HEAD);
    }
}
