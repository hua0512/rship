//! Incremental MD5 for all users of this module and SHA-1 for local and WebDAV.
//!
//! With the `aws-lc` feature both run on AWS-LC's assembly (about 1.4× the `md-5` crate for MD5
//! on x86-64). Without it they use the pure-Rust `md-5` and `sha1` crates, so the build needs no
//! C compiler. Both give the same API: `new`, `update_bytes`, `finalize_bytes` and
//! `finalize_hex`.

pub use imp::StreamingMd5;
#[cfg(any(feature = "local", feature = "webdav"))]
pub use imp::StreamingSha1;

/// MD5 of `data` in one call.
pub fn md5(data: &[u8]) -> [u8; 16] {
    let mut h = StreamingMd5::new();
    h.update_bytes(data);
    h.finalize_bytes()
}

#[cfg(feature = "aws-lc")]
mod imp {
    use std::alloc::{Layout, handle_alloc_error};
    use std::ptr::NonNull;

    /// Incremental MD5 returning the 16-byte digest.
    pub type StreamingMd5 = EvpHasher<16>;
    /// Incremental SHA-1 returning the 20-byte digest.
    #[cfg(any(feature = "local", feature = "webdav"))]
    pub type StreamingSha1 = EvpHasher<20>;

    /// Incremental digest over AWS-LC's EVP interface, producing `N` bytes.
    ///
    /// AWS-LC runs assembly for both on x86, x86-64 and AArch64 (SHA-1 with the CPU's SHA
    /// extensions where present). On x86-64 that is about 1.4× the portable `md-5` crate for MD5
    /// and over 5× a plain Rust SHA-1. It uses only the EVP functions of `aws-lc-sys`'s
    /// universal bindings, so it builds on every target `aws-lc-rs` builds on.
    pub struct EvpHasher<const N: usize> {
        ctx: NonNull<aws_lc_sys::EVP_MD_CTX>,
    }

    // SAFETY: the context is owned by this value alone and is only used through `&mut self` or
    // by value, and AWS-LC digest contexts are not tied to the thread that created them.
    unsafe impl<const N: usize> Send for EvpHasher<N> {}
    // SAFETY: no method takes `&self`, so a shared reference gives no access to the context.
    unsafe impl<const N: usize> Sync for EvpHasher<N> {}

    impl StreamingMd5 {
        /// Start a new MD5 digest.
        pub fn new() -> Self {
            // SAFETY: returns a pointer to a static descriptor; MD5 digests are 16 bytes.
            Self::init(unsafe { aws_lc_sys::EVP_md5() })
        }
    }

    impl Default for StreamingMd5 {
        fn default() -> Self {
            Self::new()
        }
    }

    #[cfg(any(feature = "local", feature = "webdav"))]
    impl StreamingSha1 {
        /// Start a new SHA-1 digest.
        pub fn new() -> Self {
            // SAFETY: returns a pointer to a static descriptor; SHA-1 digests are 20 bytes.
            Self::init(unsafe { aws_lc_sys::EVP_sha1() })
        }
    }

    #[cfg(any(feature = "local", feature = "webdav"))]
    impl Default for StreamingSha1 {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<const N: usize> EvpHasher<N> {
        /// Start a digest of `md`, whose output must be `N` bytes.
        ///
        /// AWS-LC fails here only when it cannot allocate, which is handled like a Rust
        /// allocation failure.
        fn init(md: *const aws_lc_sys::EVP_MD) -> Self {
            let alloc_failed = || handle_alloc_error(Layout::new::<aws_lc_sys::EVP_MD_CTX>());
            // SAFETY: plain constructor; a null return means the allocation failed.
            let ctx =
                NonNull::new(unsafe { aws_lc_sys::EVP_MD_CTX_new() }).unwrap_or_else(alloc_failed);
            let this = Self { ctx };
            // SAFETY: `ctx` is a live context from `EVP_MD_CTX_new`, `md` is a static descriptor,
            // and a null engine selects the built-in implementation.
            let rc = unsafe {
                aws_lc_sys::EVP_DigestInit_ex(this.ctx.as_ptr(), md, std::ptr::null_mut())
            };
            if rc != 1 {
                // On a fresh context the only failure is allocating the digest state.
                alloc_failed();
            }
            this
        }

        /// Feed `data` into the digest.
        pub fn update_bytes(&mut self, data: &[u8]) {
            if data.is_empty() {
                return;
            }
            // SAFETY: the context was initialised in `init`; `data` is valid for reads of
            // `data.len()` bytes for the duration of the call.
            let rc = unsafe {
                aws_lc_sys::EVP_DigestUpdate(self.ctx.as_ptr(), data.as_ptr().cast(), data.len())
            };
            debug_assert_eq!(
                rc, 1,
                "EVP_DigestUpdate cannot fail on an initialised context"
            );
        }

        /// Finish the digest and return its `N` bytes.
        pub fn finalize_bytes(self) -> [u8; N] {
            let mut out = [0u8; N];
            let mut len: std::os::raw::c_uint = 0;
            // SAFETY: the context was initialised in `init` with a digest whose output is `N`
            // bytes, which `out` holds. `self` is dropped afterwards, freeing the context.
            let rc = unsafe {
                aws_lc_sys::EVP_DigestFinal_ex(self.ctx.as_ptr(), out.as_mut_ptr(), &mut len)
            };
            debug_assert!(
                rc == 1 && len as usize == N,
                "EVP_DigestFinal_ex cannot fail on an initialised context"
            );
            out
        }

        /// Finish the digest and return it as `2 * N` lowercase hex characters.
        pub fn finalize_hex(self) -> String {
            super::super::encode_hex_lower(&self.finalize_bytes())
        }
    }

    impl<const N: usize> Drop for EvpHasher<N> {
        fn drop(&mut self) {
            // SAFETY: `ctx` came from `EVP_MD_CTX_new` and is freed exactly once, here.
            unsafe { aws_lc_sys::EVP_MD_CTX_free(self.ctx.as_ptr()) };
        }
    }
}

#[cfg(not(feature = "aws-lc"))]
mod imp {
    use ::md5::Digest;

    /// Incremental MD5 returning the 16-byte digest.
    pub type StreamingMd5 = RustHasher<::md5::Md5, 16>;
    /// Incremental SHA-1 returning the 20-byte digest.
    #[cfg(any(feature = "local", feature = "webdav"))]
    pub type StreamingSha1 = RustHasher<::sha1::Sha1, 20>;

    /// Incremental digest from a RustCrypto hasher `D` whose output is `N` bytes.
    pub struct RustHasher<D, const N: usize>(D);

    impl<D: Digest, const N: usize> Default for RustHasher<D, N> {
        fn default() -> Self {
            Self::new()
        }
    }

    impl<D: Digest, const N: usize> RustHasher<D, N> {
        /// Start a new digest.
        pub fn new() -> Self {
            Self(D::new())
        }

        /// Feed `data` into the digest.
        pub fn update_bytes(&mut self, data: &[u8]) {
            self.0.update(data);
        }

        /// Finish the digest and return its `N` bytes.
        pub fn finalize_bytes(self) -> [u8; N] {
            let mut out = [0u8; N];
            out.copy_from_slice(&self.0.finalize());
            out
        }

        /// Finish the digest and return it as `2 * N` lowercase hex characters.
        pub fn finalize_hex(self) -> String {
            super::super::encode_hex_lower(&self.finalize_bytes())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::StreamingMd5;
    #[cfg(any(feature = "local", feature = "webdav"))]
    use super::StreamingSha1;

    fn md5_hex(data: &[u8]) -> String {
        hex::encode(super::md5(data))
    }

    #[cfg(any(feature = "local", feature = "webdav"))]
    fn sha1_hex(data: &[u8]) -> String {
        let mut h = StreamingSha1::new();
        h.update_bytes(data);
        h.finalize_hex()
    }

    /// Bytes 0..len of a fixed pseudo-random pattern, longer than 1 MiB.
    fn pattern() -> Vec<u8> {
        (0usize..(1 << 20) + 77)
            .map(|i| ((i * 73 + 19) ^ (i >> 9)) as u8)
            .collect()
    }

    const SPLIT_LENS: [usize; 13] = [0, 1, 55, 56, 57, 63, 64, 65, 119, 120, 128, 256, 512];
    const STEPS: [usize; 7] = [1, 7, 31, 64, 100, 4096, 65_537];

    #[test]
    fn md5_matches_rfc1321_test_suite() {
        let vectors = [
            (b"" as &[u8], "d41d8cd98f00b204e9800998ecf8427e"),
            (b"a", "0cc175b9c0f1b6a831c399e269772661"),
            (b"abc", "900150983cd24fb0d6963f7d28e17f72"),
            (b"message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
            (
                b"abcdefghijklmnopqrstuvwxyz",
                "c3fcd3d76192e4007dfb496cca67e13b",
            ),
            (
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                "d174ab98d277d9f5a5611c2c9f419d9f",
            ),
            (
                b"12345678901234567890123456789012345678901234567890123456789012345678901234567890",
                "57edf4a22be3c955ac49da2e2107b67a",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(md5_hex(input), expected);
        }
        assert_eq!(StreamingMd5::new().finalize_hex(), vectors[0].1);
    }

    #[cfg(any(feature = "local", feature = "webdav"))]
    #[test]
    fn sha1_matches_rfc3174_test_suite() {
        let vectors = [
            (b"" as &[u8], "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
            (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
            (
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
                "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
            ),
        ];
        for (input, expected) in vectors {
            assert_eq!(sha1_hex(input), expected);
        }
        assert_eq!(
            sha1_hex(&vec![b'a'; 1_000_000]),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );
        assert_eq!(StreamingSha1::default().finalize_hex(), vectors[0].1);
    }

    #[test]
    fn md5_incremental_splits_match_md5_crate() {
        use ::md5::{Digest as _, Md5};
        let data = pattern();
        for len in SPLIT_LENS.into_iter().chain([data.len()]) {
            let slice = &data[..len];
            let expected: [u8; 16] = Md5::digest(slice).into();
            for step in STEPS {
                if len > 4096 && step < 64 {
                    continue;
                }
                let mut h = StreamingMd5::new();
                for chunk in slice.chunks(step) {
                    h.update_bytes(chunk);
                }
                assert_eq!(h.finalize_bytes(), expected, "len={len}, step={step}");
            }
        }
    }

    #[cfg(any(feature = "local", feature = "webdav"))]
    #[test]
    fn sha1_incremental_splits_match_sha1_crate() {
        use ::sha1::{Digest as _, Sha1};
        let data = pattern();
        for len in SPLIT_LENS.into_iter().chain([data.len()]) {
            let slice = &data[..len];
            let expected: [u8; 20] = Sha1::digest(slice).into();
            for step in STEPS {
                if len > 4096 && step < 64 {
                    continue;
                }
                let mut h = StreamingSha1::new();
                for chunk in slice.chunks(step) {
                    h.update_bytes(chunk);
                }
                assert_eq!(h.finalize_bytes(), expected, "len={len}, step={step}");
            }
        }
    }

    #[test]
    fn dropping_an_unfinished_digest_is_fine() {
        let mut h = StreamingMd5::default();
        h.update_bytes(b"never finalized");
        drop(h);
        #[cfg(any(feature = "local", feature = "webdav"))]
        {
            let mut h = StreamingSha1::new();
            h.update_bytes(b"never finalized");
            drop(h);
        }
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn is_send_and_sync() {
        fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<StreamingMd5>();
        #[cfg(any(feature = "local", feature = "webdav"))]
        assert_send_sync::<StreamingSha1>();
    }
}
