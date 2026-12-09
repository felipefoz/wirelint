//! Bounded byte readers and writers for big-endian LabVIEW records.

use crate::{Error, Result};

/// A checked cursor for big-endian LabVIEW records.
pub struct Reader<'a> {
    bytes: &'a [u8],
    position: usize,
}

impl<'a> Reader<'a> {
    /// Creates a reader positioned at the start of the supplied record.
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, position: 0 }
    }

    /// Returns the current position in the record.
    pub fn position(&self) -> usize {
        self.position
    }

    /// Returns the number of unread bytes in the record.
    pub fn remaining(&self) -> usize {
        self.bytes.len() - self.position
    }

    /// Reads a bounded byte range and advances only when the range is present.
    pub fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self
            .position
            .checked_add(length)
            .ok_or_else(|| Error::malformed("record range overflow"))?;
        let bytes = self
            .bytes
            .get(self.position..end)
            .ok_or_else(|| Error::malformed("truncated record"))?;
        self.position = end;
        Ok(bytes)
    }

    /// Reads one unsigned byte.
    pub fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    /// Reads a big-endian unsigned 16-bit integer.
    pub fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(
            self.take(2)?.try_into().expect("two-byte slice"),
        ))
    }

    /// Reads a big-endian unsigned 32-bit integer.
    pub fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(
            self.take(4)?.try_into().expect("four-byte slice"),
        ))
    }

    /// Reads a u32 count after checking it against the caller's allocation limit.
    pub fn count(&mut self, maximum: usize) -> Result<usize> {
        let count = usize::try_from(self.u32()?)
            .map_err(|_| Error::limit("record count exceeds platform limit"))?;
        if count > maximum {
            return Err(Error::limit("record count exceeds configured limit"));
        }
        Ok(count)
    }

    /// Reads a one-byte-length Pascal string.
    pub fn pascal_u8(&mut self) -> Result<&'a [u8]> {
        let length = usize::from(self.u8()?);
        self.take(length)
    }

    /// Reads a two-byte-length Pascal string.
    pub fn pascal_u16(&mut self) -> Result<&'a [u8]> {
        let length = usize::from(self.u16()?);
        self.take(length)
    }

    /// Advances to the next alignment boundary relative to this record.
    pub fn align(&mut self, alignment: usize) -> Result<()> {
        if alignment == 0 {
            return Err(Error::malformed("invalid record alignment"));
        }
        let padding = (alignment - self.position % alignment) % alignment;
        self.take(padding).map(|_| ())
    }
}

/// A small big-endian record writer with LabVIEW alignment and Pascal strings.
#[derive(Default)]
pub struct Writer {
    bytes: Vec<u8>,
}

impl Writer {
    /// Creates an empty record writer.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the number of bytes written so far, which is the current offset
    /// that alignment is measured from.
    pub fn position(&self) -> usize {
        self.bytes.len()
    }

    /// Appends bytes verbatim.
    pub fn bytes(&mut self, bytes: &[u8]) {
        self.bytes.extend_from_slice(bytes);
    }

    /// Appends one unsigned byte.
    pub fn u8(&mut self, value: u8) {
        self.bytes.push(value);
    }

    /// Appends a big-endian unsigned 16-bit integer.
    pub fn u16(&mut self, value: u16) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Appends a big-endian unsigned 32-bit integer.
    pub fn u32(&mut self, value: u32) {
        self.bytes.extend_from_slice(&value.to_be_bytes());
    }

    /// Writes a one-byte-length Pascal string.
    pub fn pascal_u8(&mut self, value: &[u8]) -> Result<()> {
        let length = u8::try_from(value.len())
            .map_err(|_| Error::limit("Pascal string exceeds one-byte length"))?;
        self.u8(length);
        self.bytes(value);
        Ok(())
    }

    /// Writes a two-byte-length Pascal string.
    pub fn pascal_u16(&mut self, value: &[u8]) -> Result<()> {
        let length = u16::try_from(value.len())
            .map_err(|_| Error::limit("Pascal string exceeds two-byte length"))?;
        self.u16(length);
        self.bytes(value);
        Ok(())
    }

    /// Pads the record with zero bytes to the next alignment boundary.
    pub fn align(&mut self, alignment: usize) -> Result<()> {
        if alignment == 0 {
            return Err(Error::malformed("invalid record alignment"));
        }
        let padding = (alignment - self.bytes.len() % alignment) % alignment;
        self.bytes.resize(self.bytes.len() + padding, 0);
        Ok(())
    }

    /// Returns the completed record.
    pub fn finish(self) -> Vec<u8> {
        self.bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_and_writes_bounded_primitives_and_alignment() {
        let mut writer = Writer::new();
        writer.u16(0x1234);
        writer.pascal_u8(b"abc").unwrap();
        writer.align(4).unwrap();
        let bytes = writer.finish();

        let mut reader = Reader::new(&bytes);
        assert_eq!(reader.u16().unwrap(), 0x1234);
        assert_eq!(reader.pascal_u8().unwrap(), b"abc");
        reader.align(4).unwrap();
        assert_eq!(reader.position(), bytes.len());
        assert!(Reader::new(&bytes[..1]).u16().is_err());
    }

    #[test]
    fn rejects_counts_and_pascal_strings_above_their_limits() {
        assert_eq!(
            Reader::new(&0x0000_0002_u32.to_be_bytes()).count(1),
            Err(Error::limit("record count exceeds configured limit"))
        );
        assert!(Writer::new().pascal_u8(&[0; 256]).is_err());
        assert!(Writer::new().pascal_u16(&[0; 65_536]).is_err());
    }
}
