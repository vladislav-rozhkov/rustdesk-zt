pub use anyhow::{self, bail};
pub use log;
pub type ResultType<T> = anyhow::Result<T>;

pub mod config {
    use std::path::{Path, PathBuf};

    pub struct Config;

    impl Config {
        /// `$ZT_CHECK_DIR` (default /var/root/zt-check) stands in for the daemon's config dir.
        pub fn path<P: AsRef<Path>>(p: P) -> PathBuf {
            let base = std::env::var("ZT_CHECK_DIR").unwrap_or_else(|_| "/var/root/zt-check".into());
            PathBuf::from(base).join(p)
        }
    }
}
