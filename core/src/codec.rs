//! Strict, deterministic encoding (docs/CONNECT.md §6): big-endian integers,
//! length-prefixed UTF-8, no trailing bytes.

use crate::Error;

/// An append-only buffer. It grows by copying into a larger buffer and
/// wiping the old one before it is freed, so what it held leaves no copy on
/// the heap.
#[derive(Default)]
pub struct Writer(pub Vec<u8>);

impl Writer {
    fn room(&mut self, n: usize) {
        use zeroize::Zeroize;
        let need = self.0.len() + n;
        if need > self.0.capacity() {
            let mut grown = Vec::with_capacity(need.max(2 * self.0.capacity()).max(64));
            grown.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = grown;
        }
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.room(1);
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.room(2);
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.room(4);
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.room(8);
        self.0.extend_from_slice(&v.to_be_bytes());
        self
    }
    pub fn bytes(&mut self, v: &[u8]) -> &mut Self {
        self.room(v.len());
        self.0.extend_from_slice(v);
        self
    }
    /// u8 length prefix; `min..=max` bytes.
    pub fn str8(&mut self, s: &str, min: usize, max: usize) -> Result<&mut Self, Error> {
        check_len(s.len(), min, max.min(255))?;
        self.room(1 + s.len());
        self.0.push(s.len() as u8);
        self.0.extend_from_slice(s.as_bytes());
        Ok(self)
    }
    /// u16 length prefix; `min..=max` bytes.
    pub fn str16(&mut self, s: &str, min: usize, max: usize) -> Result<&mut Self, Error> {
        check_len(s.len(), min, max.min(u16::MAX as usize))?;
        self.room(2 + s.len());
        self.0.extend_from_slice(&(s.len() as u16).to_be_bytes());
        self.0.extend_from_slice(s.as_bytes());
        Ok(self)
    }
}

fn check_len(len: usize, min: usize, max: usize) -> Result<(), Error> {
    if len < min || len > max {
        Err(Error::Malformed("string length"))
    } else {
        Ok(())
    }
}

pub struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Reader { buf, pos: 0 }
    }
    pub fn take(&mut self, n: usize) -> Result<&'a [u8], Error> {
        let end = self.pos.checked_add(n).ok_or(Error::Malformed("length"))?;
        let s = self.buf.get(self.pos..end).ok_or(Error::Malformed("truncated"))?;
        self.pos = end;
        Ok(s)
    }
    pub fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        Ok(self.take(N)?.try_into().expect("take returns N bytes"))
    }
    pub fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    pub fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    pub fn u64(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    pub fn str8(&mut self, min: usize, max: usize) -> Result<String, Error> {
        let n = self.u8()? as usize;
        self.utf8(n, min, max)
    }
    pub fn str16(&mut self, min: usize, max: usize) -> Result<String, Error> {
        let n = self.u16()? as usize;
        self.utf8(n, min, max)
    }
    fn utf8(&mut self, n: usize, min: usize, max: usize) -> Result<String, Error> {
        check_len(n, min, max)?;
        let b = self.take(n)?;
        String::from_utf8(b.to_vec()).map_err(|_| Error::Malformed("utf-8"))
    }
    pub fn is_empty(&self) -> bool {
        self.pos == self.buf.len()
    }
    pub fn finish(self) -> Result<(), Error> {
        if self.pos == self.buf.len() {
            Ok(())
        } else {
            Err(Error::Malformed("trailing bytes"))
        }
    }
}

/// `u16(len) || body || zeros` filling exactly `n` bytes (§4.2 `block`).
pub fn block(n: usize, body: &[u8]) -> Result<Vec<u8>, Error> {
    if body.len() > n - 2 {
        return Err(Error::TooLarge);
    }
    let mut out = Vec::with_capacity(n);
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out.resize(n, 0);
    Ok(out)
}

/// Inverse of [`block`]; refuses non-zero padding.
pub fn unblock(b: &[u8]) -> Result<&[u8], Error> {
    if b.len() < 2 {
        return Err(Error::Malformed("block"));
    }
    let len = u16::from_be_bytes([b[0], b[1]]) as usize;
    if len > b.len() - 2 {
        return Err(Error::Malformed("block length"));
    }
    if b[2 + len..].iter().any(|&x| x != 0) {
        return Err(Error::Malformed("block padding"));
    }
    Ok(&b[2..2 + len])
}
