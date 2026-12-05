#[cfg(not(feature = "usermode-edition"))]
include!("lib.rs");

#[cfg(all(feature = "usermode-edition", not(target_os = "macos")))]
compile_error!("usermode-edition requires macOS");

#[cfg(all(feature = "usermode-edition", feature = "release-service-identity"))]
compile_error!("usermode-edition cannot pin or use the legacy service");

#[cfg(all(feature = "usermode-edition", target_os = "macos"))]
mod usermode;

#[cfg(target_os = "macos")]
mod entry_observation;

#[cfg(all(feature = "usermode-edition", target_os = "macos"))]
pub use usermode::run;
