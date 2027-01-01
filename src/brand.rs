//! Product identity and environment/schema constants isolated in one module.

pub const APP_NAME: &str = "contributoor";
pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const SCHEMA_PREFIX: &str = "contributoor";
pub const CONTRACT_SCHEMA: &str = "contributoor.contract/1";
pub const CONTRACT_SCHEMA_URL: &str = "https://raw.githubusercontent.com/Fibrated/contributoor/main/schemas/contributoor.contract.schema.json";

pub const ENV_CACHE_DIR: &str = "CONTRIBUTOOR_CACHE_DIR";
pub const ENV_CONFIG_DIR: &str = "CONTRIBUTOOR_CONFIG_DIR";
pub const ENV_STATE_DIR: &str = "CONTRIBUTOOR_STATE_DIR";
pub const ENV_TRANSPORT: &str = "CONTRIBUTOOR_TRANSPORT";
pub const ENV_GITHUB_API_URL: &str = "CONTRIBUTOOR_GITHUB_API_URL";

pub const CONFIG_FILENAME: &str = "targets.toml";
pub const LEDGER_FILENAME: &str = "ledger.json";
pub const DEFAULT_BRIEF_DIR: &str = ".contributoor";
pub const REPO_CONTRACT_PATHS: &[&str] = &[".github/contributoor.toml", ".contributoor.toml"];

pub const USER_AGENT: &str = concat!("contributoor/", env!("CARGO_PKG_VERSION"));

pub fn schema_id(command: &str) -> String {
    format!("{SCHEMA_PREFIX}.{command}/1")
}
