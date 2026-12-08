//! BreviKey: almacén de textos cifrados con descripción, pensado para
//! humanos (GUI) y agentes de IA (CLI + MCP).

pub mod backup;
pub mod crypto;
pub mod error;
pub mod model;
pub mod paths;
pub mod vault;

pub use error::{Error, Result};
pub use model::*;
pub use vault::{Vault, TOKEN_PREFIX};
