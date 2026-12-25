pub mod harness;
pub mod hooks;
pub mod index;
pub mod model;
pub mod paths;
pub mod sanitizer;
pub mod vault;

/// Embedded universal Agent Skills document (`skills/memolatch/SKILL.md`).
pub const UNIVERSAL_SKILL_MD: &str = include_str!("../skills/memolatch/SKILL.md");
