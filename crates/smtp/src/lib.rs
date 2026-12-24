//! SMTP server, connection checks and outbound delivery.
pub mod acme;
pub mod auth_sasl;
pub mod checks;
pub mod command;
pub mod data;
pub mod delivery;
pub mod dns;
pub mod exchange_health;
pub mod exchange_probe;
pub mod fuzz;
pub mod hops;
pub mod journal;
pub mod limits;
pub mod line;
pub mod relay;
pub mod server;
pub mod session;
pub mod stream;
pub mod tls;
pub mod tlsrpt;
mod tlsrpt_schema;

pub use currawong_core::Error;
pub use server::SmtpServer;
pub use session::{run_session, SessionContext};
