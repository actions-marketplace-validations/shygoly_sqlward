//! Version-isolated offline interop adapters (Apache Ossie `0.2.x` profile).

pub mod ossie;

pub use ossie::{
    import_apache_ossie, OssieImportResult, OssieImportStatus, APACHE_OSSIE_SUPPORTED_PROFILE,
};
