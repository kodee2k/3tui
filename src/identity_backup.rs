use anyhow::{Context, Result, anyhow, bail};
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{AeadInPlace, ChaCha20Poly1305, KeyInit, aead::generic_array::GenericArray};
use data_encoding::BASE32;
use pbkdf2::pbkdf2_hmac_array;
use salsa20::{
    XSalsa20,
    cipher::{KeyIvInit, StreamCipher},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use x25519_dalek::{PublicKey, StaticSecret};

const THREEMA_ID_LENGTH: usize = 8;
const CLIENT_KEY_LENGTH: usize = 32;
const BACKUP_DATA_LENGTH: usize = THREEMA_ID_LENGTH + CLIENT_KEY_LENGTH;
const SALT_LENGTH: usize = 8;

const LEGACY_HASH_LENGTH: usize = 2;
const LEGACY_ENCRYPTED_LENGTH: usize = SALT_LENGTH + BACKUP_DATA_LENGTH + LEGACY_HASH_LENGTH;
const LEGACY_PBKDF_ITERATIONS: u32 = 100_000;
const LEGACY_NONCE: [u8; 24] = [0; 24];

const ARGON_VERSION: u8 = 0x01;
const ARGON_TAG_LENGTH: usize = 16;
const ARGON_ASSOCIATED_DATA_LENGTH: usize = 1 + SALT_LENGTH;
const ARGON_ENCRYPTED_LENGTH: usize =
    ARGON_ASSOCIATED_DATA_LENGTH + BACKUP_DATA_LENGTH + ARGON_TAG_LENGTH;
const ARGON_NONCE: [u8; 12] = [0; 12];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportedIdentity {
    pub threema_id: String,
    pub client_key_hex: String,
    pub public_key_hex: String,
    pub backup_version: BackupVersion,
    #[serde(default)]
    pub csp_server_group: Option<String>,
    #[serde(default)]
    pub csp_device_cookie_hex: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BackupVersion {
    Legacy,
    ArgonChachaPolyV1,
}

pub fn import_identity_backup(password: &str, encrypted_backup: &str) -> Result<ImportedIdentity> {
    let encrypted_backup = decode_chunked_base32(encrypted_backup)?;
    let backup_data = if encrypted_backup.len() == LEGACY_ENCRYPTED_LENGTH {
        let data = decrypt_legacy(password, encrypted_backup)?;
        (BackupVersion::Legacy, data)
    } else {
        let version = encrypted_backup
            .first()
            .copied()
            .context("Encrypted backup is empty")?;
        match version {
            ARGON_VERSION => (
                BackupVersion::ArgonChachaPolyV1,
                decrypt_argon_chacha_poly(password, encrypted_backup)?,
            ),
            0x00 => bail!("Unexpected explicit legacy version in backup"),
            other => bail!("Unknown ID backup version: 0x{other:02x}"),
        }
    };

    decode_backup_data(backup_data.0, &backup_data.1)
}

fn decode_chunked_base32(encrypted_backup: &str) -> Result<Vec<u8>> {
    let compact = encrypted_backup
        .chars()
        .filter(|ch| *ch != '-' && !ch.is_whitespace())
        .collect::<String>()
        .to_ascii_uppercase();
    BASE32
        .decode(compact.as_bytes())
        .context("ID export is not valid Base32")
}

fn decrypt_legacy(password: &str, mut encrypted_backup: Vec<u8>) -> Result<Vec<u8>> {
    if encrypted_backup.len() != LEGACY_ENCRYPTED_LENGTH {
        bail!("Invalid legacy ID export length");
    }

    let salt: [u8; SALT_LENGTH] = encrypted_backup[..SALT_LENGTH]
        .try_into()
        .expect("slice length checked");
    let encrypted_data = &mut encrypted_backup[SALT_LENGTH..];
    let key = pbkdf2_hmac_array::<Sha256, CLIENT_KEY_LENGTH>(
        password.as_bytes(),
        &salt,
        LEGACY_PBKDF_ITERATIONS,
    );
    XSalsa20::new((&key).into(), (&LEGACY_NONCE).into()).apply_keystream(encrypted_data);

    let backup_data = encrypted_data[..BACKUP_DATA_LENGTH].to_vec();
    let extracted_hash = &encrypted_data[BACKUP_DATA_LENGTH..];
    let computed_hash = Sha256::digest(&backup_data);
    if computed_hash[..LEGACY_HASH_LENGTH]
        .ct_eq(extracted_hash)
        .unwrap_u8()
        != 1
    {
        bail!("Could not decrypt ID export; password may be wrong");
    }

    Ok(backup_data)
}

fn decrypt_argon_chacha_poly(password: &str, mut encrypted_backup: Vec<u8>) -> Result<Vec<u8>> {
    if encrypted_backup.len() != ARGON_ENCRYPTED_LENGTH {
        bail!("Invalid Argon/ChaChaPoly ID export length");
    }

    let associated_data = encrypted_backup
        .drain(..ARGON_ASSOCIATED_DATA_LENGTH)
        .collect::<Vec<_>>();
    let salt = &associated_data[1..];
    let mut key = [0_u8; CLIENT_KEY_LENGTH];
    Argon2::new(
        Algorithm::Argon2id,
        Version::V0x13,
        Params::new(128 * 1024, 8, 1, Some(CLIENT_KEY_LENGTH))
            .map_err(|_| anyhow!("Could not configure Argon2 parameters"))?,
    )
    .hash_password_into(password.as_bytes(), salt, &mut key)
    .map_err(|_| anyhow!("Could not derive ID export key"))?;

    let cipher = ChaCha20Poly1305::new((&key).into());
    cipher
        .decrypt_in_place(
            GenericArray::from_slice(&ARGON_NONCE),
            &associated_data,
            &mut encrypted_backup,
        )
        .map_err(|_| anyhow!("Could not decrypt ID export; password may be wrong"))?;

    Ok(encrypted_backup)
}

fn decode_backup_data(version: BackupVersion, backup_data: &[u8]) -> Result<ImportedIdentity> {
    if backup_data.len() != BACKUP_DATA_LENGTH {
        bail!("Invalid decrypted ID export length");
    }

    let id_bytes: [u8; THREEMA_ID_LENGTH] = backup_data[..THREEMA_ID_LENGTH]
        .try_into()
        .expect("slice length checked");
    validate_threema_id(&id_bytes)?;
    let threema_id = String::from_utf8(id_bytes.to_vec()).expect("validated as ASCII");

    let client_key: [u8; CLIENT_KEY_LENGTH] = backup_data[THREEMA_ID_LENGTH..]
        .try_into()
        .expect("slice length checked");
    let secret = StaticSecret::from(client_key);
    let public_key = PublicKey::from(&secret);

    Ok(ImportedIdentity {
        threema_id,
        client_key_hex: hex::encode(client_key),
        public_key_hex: hex::encode(public_key.as_bytes()),
        backup_version: version,
        csp_server_group: None,
        csp_device_cookie_hex: None,
    })
}

fn validate_threema_id(id: &[u8; THREEMA_ID_LENGTH]) -> Result<()> {
    let first = id[0];
    let valid_first = first == b'*' || first.is_ascii_digit() || first.is_ascii_uppercase();
    let valid_rest = id[1..]
        .iter()
        .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase());
    if valid_first && valid_rest {
        Ok(())
    } else {
        bail!("Decrypted ID export contains an invalid Threema ID")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decrypts_legacy_static_vector_from_libthreema() {
        let identity = import_identity_backup(
            "testpassword",
            "4K4M-5Q6T-KFUH-KHL5-2VCJ-ZM57-NL7R-WJTA-V45L-NJAM-\
            WLEU-5DS4-XF7S-OPH4-CTCL-N2CF-3C4C-HPB7-YZWW-U3S6",
        )
        .unwrap();

        assert_eq!(identity.backup_version, BackupVersion::Legacy);
        assert_eq!(identity.threema_id, "0ZAHXXHB");
        assert_eq!(
            identity.client_key_hex,
            "255d619ebec82341a5abe0b3ff736f900faa3eda1cb86b34f102394f86a41b2c"
        );
    }

    #[test]
    fn decrypts_argon_static_vector_from_libthreema() {
        let identity = import_identity_backup(
            "ThisIsABadPassword",
            "AHCV-YVN5-MZF6-H47E-BFDA-XPQ4-523T-QEJ7-Q7TB-5O2G-U3LM-IPAY-PMO3-\
            RWYJ-FZ5F-VRAH-5MHT-IP2E-ODYI-GXW4-4NAF-EOCO-OZPR-NZK4-CHVE-LYVL",
        )
        .unwrap();

        assert_eq!(identity.backup_version, BackupVersion::ArgonChachaPolyV1);
        assert_eq!(identity.threema_id, "0ZAHXXHB");
        assert_eq!(
            identity.client_key_hex,
            "255d619ebec82341a5abe0b3ff736f900faa3eda1cb86b34f102394f86a41b2c"
        );
    }
}
