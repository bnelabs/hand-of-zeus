use crate::arch::RawOptions;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Mapping {
    Image,
    Native {
        offset: usize,
        length: usize,
    },
    Raw {
        offset: usize,
        length: usize,
        options: RawOptions,
        code_start: usize,
        entry: usize,
    },
}

impl Mapping {
    pub fn is_image(self) -> bool {
        matches!(self, Self::Image)
    }
}
