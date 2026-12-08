//! Primitivas criptográficas.
//!
//! * La contraseña maestra se deriva con Argon2id para obtener una clave de
//!   envoltura (KEK).
//! * Una clave de datos (DEK) aleatoria de 256 bits cifra el contenido de la
//!   bóveda; la DEK se guarda cifrada con la KEK. Cambiar la contraseña solo
//!   re-envuelve la DEK.
//! * El cifrado simétrico es XChaCha20-Poly1305 (nonce de 192 bits aleatorio).

use argon2::{Algorithm, Argon2, Params, Version};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    XChaCha20Poly1305, XNonce,
};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::{Error, Result};

pub type Key = Zeroizing<[u8; 32]>;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct KdfParams {
    pub alg: String,
    pub salt: String,
    /// Memoria en KiB.
    pub m_cost: u32,
    pub t_cost: u32,
    pub p_cost: u32,
}

impl KdfParams {
    pub fn new_default() -> Self {
        let mut salt = [0u8; 16];
        OsRng.fill_bytes(&mut salt);
        Self {
            alg: "argon2id".into(),
            salt: B64.encode(salt),
            m_cost: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }

    /// Parámetros débiles, solo para pruebas.
    #[doc(hidden)]
    pub fn new_insecure_for_tests() -> Self {
        Self {
            m_cost: 8,
            t_cost: 1,
            ..Self::new_default()
        }
    }

    pub fn derive(&self, password: &str) -> Result<Key> {
        if self.alg != "argon2id" {
            return Err(Error::Format(format!("kdf {}", self.alg)));
        }
        let salt = B64
            .decode(&self.salt)
            .map_err(|e| Error::Format(format!("salt: {e}")))?;
        let params = Params::new(self.m_cost, self.t_cost, self.p_cost, Some(32))
            .map_err(|e| Error::Format(format!("argon2: {e}")))?;
        let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
        let mut out = Zeroizing::new([0u8; 32]);
        argon
            .hash_password_into(password.as_bytes(), &salt, out.as_mut())
            .map_err(|e| Error::Format(format!("argon2: {e}")))?;
        Ok(out)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Sealed {
    pub nonce: String,
    pub ct: String,
}

pub fn random_key() -> Key {
    let mut k = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(k.as_mut());
    k
}

pub fn seal(key: &Key, plaintext: &[u8], aad: &[u8]) -> Result<Sealed> {
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut nonce);
    let ct = cipher
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| Error::Format("fallo al cifrar".into()))?;
    Ok(Sealed {
        nonce: B64.encode(nonce),
        ct: B64.encode(ct),
    })
}

pub fn open(key: &Key, sealed: &Sealed, aad: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let nonce = B64.decode(&sealed.nonce).map_err(|_| Error::BadPassword)?;
    let ct = B64.decode(&sealed.ct).map_err(|_| Error::BadPassword)?;
    if nonce.len() != 24 {
        return Err(Error::BadPassword);
    }
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    cipher
        .decrypt(XNonce::from_slice(&nonce), Payload { msg: &ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| Error::BadPassword)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_and_tamper() {
        let k = random_key();
        let s = seal(&k, b"hola", b"aad").unwrap();
        assert_eq!(&open(&k, &s, b"aad").unwrap()[..], b"hola");
        assert!(open(&k, &s, b"otro").is_err());
        assert!(open(&random_key(), &s, b"aad").is_err());
    }

    #[test]
    fn kdf_deterministic() {
        let p = KdfParams::new_insecure_for_tests();
        assert_eq!(*p.derive("x").unwrap(), *p.derive("x").unwrap());
        assert_ne!(*p.derive("x").unwrap(), *p.derive("y").unwrap());
    }
}
