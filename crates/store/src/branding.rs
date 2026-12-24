//! How a tenant's digests, warning pages and portal look. A customer with
//! no branding of its own gets its MSP's.
use crate::{Migrations, Result, StateDb, StoreError};
use rusqlite::{params, OptionalExtension};
use serde::Serialize;
use utoipa::ToSchema;

const MIGRATIONS: Migrations = &[(
    "branding/1",
    "CREATE TABLE tenant_branding (
        tenant_id TEXT PRIMARY KEY REFERENCES tenants (id) ON DELETE CASCADE,
        display_name TEXT NOT NULL,
        logo_blob BLOB,
        logo_type TEXT,
        primary_colour TEXT NOT NULL,
        support_email TEXT NOT NULL,
        updated_at INTEGER NOT NULL
    );",
)];

pub const DEFAULT_COLOUR: &str = "#0f5c4d";
pub const MAX_LOGO_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Logo {
    /// `image/png` or `image/jpeg`.
    pub media_type: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, ToSchema)]
pub struct Branding {
    pub display_name: String,
    /// `#rrggbb`.
    pub primary_colour: String,
    /// Empty when the tenant has not set one.
    pub support_email: String,
    pub logo: Option<Logo>,
}

impl Default for Branding {
    fn default() -> Self {
        Self {
            display_name: "Currawong".into(),
            primary_colour: DEFAULT_COLOUR.into(),
            support_email: String::new(),
            logo: None,
        }
    }
}

impl Branding {
    /// White or near-black, whichever is readable on the tenant's colour.
    pub fn text_colour(&self) -> &'static str {
        let channel = |at: usize| {
            let value = self
                .primary_colour
                .get(at..at + 2)
                .and_then(|hex| u8::from_str_radix(hex, 16).ok())
                .unwrap_or(0);
            let c = f64::from(value) / 255.0;
            if c <= 0.04045 {
                c / 12.92
            } else {
                ((c + 0.055) / 1.055).powf(2.4)
            }
        };
        let luminance = 0.2126 * channel(1) + 0.7152 * channel(3) + 0.0722 * channel(5);
        // Contrast ratios against white and against #14201d (luminance 0.012).
        if 1.05 / (luminance + 0.05) >= (luminance + 0.05) / 0.062 {
            "#ffffff"
        } else {
            "#14201d"
        }
    }

    pub fn validate(&self) -> std::result::Result<(), String> {
        let name = self.display_name.trim();
        if name.is_empty() || name.chars().count() > 80 || name.chars().any(char::is_control) {
            return Err("the display name is 1 to 80 characters".into());
        }
        let colour = self.primary_colour.strip_prefix('#').unwrap_or_default();
        if colour.len() != 6 || !colour.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("the colour must look like #0f5c4d".into());
        }
        let email = &self.support_email;
        let bad = |c: char| c.is_whitespace() || c.is_control() || "<>\"'&".contains(c);
        if !email.is_empty() && (!email.contains('@') || email.contains(bad) || email.len() > 254) {
            return Err("the support address is not an email address".into());
        }
        Ok(())
    }
}

/// PNG or JPEG only, told by content. SVG can carry script, so it is refused.
pub fn check_logo(bytes: Vec<u8>) -> std::result::Result<Logo, String> {
    if bytes.len() > MAX_LOGO_BYTES {
        return Err(format!("the logo is over {} KB", MAX_LOGO_BYTES / 1024));
    }
    let media_type = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
        "image/png"
    } else if bytes.starts_with(b"\xff\xd8\xff") {
        "image/jpeg"
    } else {
        return Err("the logo must be a PNG or JPEG image".into());
    };
    Ok(Logo {
        media_type: media_type.into(),
        bytes,
    })
}

#[derive(Clone)]
pub struct BrandingStore {
    db: StateDb,
}

impl BrandingStore {
    /// The tenants table must exist first.
    pub fn new(db: StateDb) -> Result<Self> {
        db.migrate(MIGRATIONS)?;
        Ok(Self { db })
    }

    pub fn set(&self, tenant: &str, branding: &Branding) -> Result<()> {
        branding.validate().map_err(StoreError::Other)?;
        self.db.with(|conn| {
            conn.execute(
                "INSERT OR REPLACE INTO tenant_branding (tenant_id, display_name, logo_blob,
                    logo_type, primary_colour, support_email, updated_at)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
                params![
                    tenant,
                    branding.display_name.trim(),
                    branding.logo.as_ref().map(|logo| &logo.bytes),
                    branding.logo.as_ref().map(|logo| &logo.media_type),
                    branding.primary_colour.to_ascii_lowercase(),
                    branding.support_email,
                    crate::now()
                ],
            )?;
            Ok(())
        })
    }

    /// The tenant's own branding, not its parent's.
    pub fn own(&self, tenant: &str) -> Result<Option<Branding>> {
        self.db.with(|conn| {
            Ok(conn
                .query_row(
                    &format!("SELECT {COLUMNS} FROM tenant_branding b WHERE b.tenant_id = ?1"),
                    [tenant],
                    from_row,
                )
                .optional()?)
        })
    }

    /// The tenant's branding, else its MSP's, else Currawong's.
    pub fn resolve(&self, tenant: Option<&str>) -> Result<Branding> {
        let Some(tenant) = tenant else {
            return Ok(Branding::default());
        };
        let found = self.db.with(|conn| {
            Ok(conn
                .query_row(
                    &format!(
                        "SELECT {COLUMNS} FROM tenant_branding b
                         WHERE b.tenant_id = ?1
                            OR b.tenant_id = (SELECT parent_id FROM tenants WHERE id = ?1)
                         ORDER BY b.tenant_id = ?1 DESC LIMIT 1"
                    ),
                    [tenant],
                    from_row,
                )
                .optional()?)
        })?;
        Ok(found.unwrap_or_default())
    }

    pub fn clear(&self, tenant: &str) -> Result<()> {
        self.db.with(|conn| {
            conn.execute("DELETE FROM tenant_branding WHERE tenant_id = ?1", [tenant])?;
            Ok(())
        })
    }
}

const COLUMNS: &str = "b.display_name, b.primary_colour, b.support_email, b.logo_blob, b.logo_type";

fn from_row(row: &rusqlite::Row) -> rusqlite::Result<Branding> {
    let logo = row
        .get::<_, Option<Vec<u8>>>(3)?
        .zip(row.get::<_, Option<String>>(4)?);
    Ok(Branding {
        display_name: row.get(0)?,
        primary_colour: row.get(1)?,
        support_email: row.get(2)?,
        logo: logo.map(|(bytes, media_type)| Logo { media_type, bytes }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tenants::{NewTenant, TenantKind, TenantStore};

    #[test]
    fn a_customer_inherits_its_msps_branding_until_it_sets_its_own() {
        let db = StateDb::in_memory().unwrap();
        let tenants = TenantStore::new(db.clone()).unwrap();
        for (id, kind, parent) in [
            ("msp", TenantKind::Msp, None),
            ("acme", TenantKind::Customer, Some("msp".to_string())),
        ] {
            let new = NewTenant {
                id: id.into(),
                parent_id: parent,
                kind,
                name: id.into(),
                trusted_cidrs: Vec::new(),
            };
            tenants.create(&new).unwrap();
        }
        let store = BrandingStore::new(db).unwrap();
        let named = |name: &str| Branding {
            display_name: name.into(),
            ..Branding::default()
        };
        assert_eq!(store.resolve(Some("acme")).unwrap(), Branding::default());
        store.set("msp", &named("Example MSP")).unwrap();
        assert_eq!(
            store.resolve(Some("acme")).unwrap().display_name,
            "Example MSP"
        );
        assert!(store.own("acme").unwrap().is_none());
        store.set("acme", &named("Acme")).unwrap();
        assert_eq!(store.resolve(Some("acme")).unwrap().display_name, "Acme");
        assert_eq!(
            store.resolve(Some("msp")).unwrap().display_name,
            "Example MSP"
        );
        assert_eq!(store.resolve(None).unwrap().display_name, "Currawong");
        // Branding of a removed tenant goes with it.
        tenants.delete("acme").unwrap();
        assert!(store.own("acme").unwrap().is_none());
    }

    #[test]
    fn unsafe_values_are_refused() {
        let with = |colour: &str, email: &str| Branding {
            primary_colour: colour.into(),
            support_email: email.into(),
            ..Branding::default()
        };
        assert!(with("#0f5c4d", "it@acme.example").validate().is_ok());
        for colour in ["red", "#fff", "#12345g", "#0f5c4d;background:url(x)"] {
            assert!(with(colour, "").validate().is_err(), "{colour}");
        }
        assert!(with("#0f5c4d", "it@acme.example\"><script>")
            .validate()
            .is_err());
        assert!(check_logo(b"<svg onload=alert(1)>".to_vec()).is_err());
        assert!(check_logo(vec![0; MAX_LOGO_BYTES + 1]).is_err());
        assert!(check_logo(b"\x89PNG\r\n\x1a\nrest".to_vec()).is_ok());
    }

    #[test]
    fn text_stays_readable_on_any_colour() {
        let on = |colour: &str| {
            Branding {
                primary_colour: colour.into(),
                ..Branding::default()
            }
            .text_colour()
        };
        assert_eq!((on("#0f5c4d"), on("#000000")), ("#ffffff", "#ffffff"));
        assert_eq!((on("#ffd400"), on("#ffffff")), ("#14201d", "#14201d"));
    }
}
