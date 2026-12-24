//! The look of the pages and mail that people outside the admin UI see:
//! quarantine digests and links, click warnings and the secure message
//! portal. Each carries its tenant's name, colour and logo.
use axum::{
    http::{header, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{engine::general_purpose::STANDARD, Engine};
use currawong_store::{Branding, BrandingStore};
use rand::Rng;

/// Branding by tenant. Without a store, everything looks like Currawong.
#[derive(Clone, Default)]
pub struct Brands(Option<BrandingStore>);

impl Brands {
    pub fn new(store: BrandingStore) -> Self {
        Self(Some(store))
    }

    /// Reads the database: call it off the async threads where it matters.
    pub fn look(&self, tenant: Option<&str>) -> Branding {
        let Some(store) = &self.0 else {
            return Branding::default();
        };
        store.resolve(tenant).unwrap_or_else(|err| {
            tracing::error!(%err, "branding not read, using the default");
            Branding::default()
        })
    }
}

/// A page with a title and one panel. `body` is HTML: the caller escapes
/// anything that came from a message or a person.
///
/// Never cached or framed, and the token in its address is not sent on.
pub fn page(status: StatusCode, look: &Branding, title: &str, body: &str) -> Response {
    let nonce = hex::encode(rand::thread_rng().gen::<[u8; 16]>());
    let name = escape(&look.display_name);
    let logo = look.logo.as_ref().map_or_else(String::new, |logo| {
        let (kind, data) = (&logo.media_type, STANDARD.encode(&logo.bytes));
        format!("<img src=\"data:{kind};base64,{data}\" alt=\"\">")
    });
    let help = match look.support_email.as_str() {
        "" => String::new(),
        address => {
            let address = escape(address);
            format!(
                "<footer>Questions? Contact <a href=\"mailto:{address}\">{address}</a>.</footer>"
            )
        }
    };
    let (colour, ink) = (escape(&look.primary_colour), look.text_colour());
    let title = escape(title);
    let html = format!(
        "<!doctype html>\n<html lang=\"en-AU\"><head><meta charset=\"utf-8\">\
         <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\
         <meta name=\"robots\" content=\"noindex\"><title>{title} · {name}</title>\
         <style nonce=\"{nonce}\">{STYLE}:root{{--brand:{colour};--ink:{ink}}}</style></head>\n\
         <body><header>{logo}<span>{name}</span></header><main><h1>{title}</h1>\n{body}</main>{help}</body></html>\n"
    );
    let policy = format!(
        "default-src 'none'; style-src 'nonce-{nonce}'; img-src data:; form-action 'self'; \
         base-uri 'none'; frame-ancestors 'none'"
    );
    let policy = HeaderValue::from_str(&policy)
        .unwrap_or_else(|_| HeaderValue::from_static("default-src 'none'"));
    let headers = [
        (
            header::CONTENT_TYPE,
            HeaderValue::from_static("text/html; charset=utf-8"),
        ),
        (header::CONTENT_SECURITY_POLICY, policy),
        (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
        (
            header::REFERRER_POLICY,
            HeaderValue::from_static("no-referrer"),
        ),
        (
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        ),
        (header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY")),
    ];
    (status, headers, html).into_response()
}

const STYLE: &str = "\
:root{color-scheme:light}*{box-sizing:border-box}\
body{margin:0;background:#f7f7f4;color:#15191b;font:16px/1.55 system-ui,-apple-system,\"Segoe UI\",Roboto,Arial,sans-serif}\
header{background:var(--brand);color:var(--ink);padding:.9rem max(1.25rem,calc(50vw - 15.75rem));display:flex;gap:.75rem;align-items:center;font-weight:650}\
header img{max-height:40px;max-width:180px}\
main{max-width:34rem;margin:2.5rem auto 1rem;padding:0 1.25rem}\
h1{font-size:1.5rem;line-height:1.25;margin:0 0 1rem}\
p{margin:0 0 1rem}code{overflow-wrap:anywhere;background:#ebebe5;padding:.1rem .35rem;border-radius:4px}\
form{margin:0 0 1.25rem}label{display:block;font-weight:600;margin-bottom:.75rem}\
input{display:block;font:inherit;width:12rem;max-width:100%;padding:.5rem .65rem;margin-top:.25rem;border:1px solid #6d777c;border-radius:6px}\
button,.button{display:inline-block;font:inherit;font-weight:600;padding:.6rem 1.1rem;border-radius:6px;border:1px solid #6d777c;background:#fff;color:#15191b;text-decoration:none;cursor:pointer}\
.main{background:var(--brand);color:var(--ink);border-color:var(--brand)}\
:focus-visible{outline:3px solid #15191b;outline-offset:2px}\
footer{max-width:34rem;margin:0 auto;padding:1rem 1.25rem;color:#565f63}a{color:inherit}";

pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn a_page_carries_the_brand_and_runs_nothing() {
        let look = Branding {
            display_name: "Smith & <Co>".into(),
            primary_colour: "#ffd700".into(),
            support_email: "help@smith.example".into(),
            logo: Some(currawong_store::branding::Logo {
                media_type: "image/png".into(),
                bytes: b"png".to_vec(),
            }),
        };
        let reply = page(StatusCode::OK, &look, "Hello", "<p>Body</p>");
        let policy = reply.headers()[header::CONTENT_SECURITY_POLICY]
            .to_str()
            .unwrap()
            .to_string();
        assert!(!policy.contains("script-src") && !policy.contains("unsafe"));
        let body = axum::body::to_bytes(reply.into_body(), 1 << 20)
            .await
            .unwrap();
        let html = String::from_utf8(body.to_vec()).unwrap();
        let nonce = html.split("nonce=\"").nth(1).unwrap();
        let nonce = nonce.split('"').next().unwrap();
        assert!(policy.contains(nonce));
        assert!(html.contains("Smith &amp; &lt;Co&gt;"));
        // Dark text on a light colour.
        assert!(html.contains("--brand:#ffd700;--ink:#14201d"));
        assert!(html.contains("data:image/png;base64,cG5n"));
        assert!(html.contains("mailto:help@smith.example"));
        let plain = Brands::default().look(Some("anyone"));
        assert_eq!(plain, Branding::default());
    }
}
