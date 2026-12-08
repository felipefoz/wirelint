//! Decoding of LabVIEW's packed version word.

use crate::{Error, Result};

/// The five components encoded in a LabVIEW version word.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Version {
    pub major: u8,
    pub minor: u8,
    pub bugfix: u8,
    pub stage: u8,
    pub build: u16,
}

impl Version {
    /// Decodes the BCD digits and binary stage/build fields in a saved version word.
    pub fn from_word(word: u32) -> Result<Self> {
        let major_tens = ((word >> 28) & 0xf) as u8;
        let major_ones = ((word >> 24) & 0xf) as u8;
        let minor = ((word >> 20) & 0xf) as u8;
        let bugfix = ((word >> 16) & 0xf) as u8;
        let hundreds = ((word >> 8) & 0xf) as u8;
        let tens = ((word >> 4) & 0xf) as u8;
        let ones = (word & 0xf) as u8;
        if [major_tens, major_ones, minor, bugfix, hundreds, tens, ones]
            .into_iter()
            .any(|digit| digit > 9)
        {
            return Err(Error::malformed("invalid LabVIEW version digits"));
        }

        Ok(Self {
            major: major_tens * 10 + major_ones,
            minor,
            bugfix,
            stage: ((word >> 13) & 0x7) as u8,
            build: (((word >> 12) & 1) * 1000
                + ((word >> 8) & 0xf) * 100
                + ((word >> 4) & 0xf) * 10
                + (word & 0xf)) as u16,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_all_version_components() {
        assert_eq!(
            Version::from_word(0x2100_8000).unwrap(),
            Version {
                major: 21,
                minor: 0,
                bugfix: 0,
                stage: 4,
                build: 0
            }
        );
        assert_eq!(
            Version::from_word(0x2101_9234).unwrap(),
            Version {
                major: 21,
                minor: 0,
                bugfix: 1,
                stage: 4,
                build: 1234
            }
        );
    }

    #[test]
    fn rejects_non_bcd_version_digits() {
        assert_eq!(
            Version::from_word(0x2a00_8000),
            Err(Error::malformed("invalid LabVIEW version digits"))
        );
    }
}
