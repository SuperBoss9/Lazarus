//! Sealed configuration container. AES-256-GCM + Argon2id. No custom primitives.
use aes_gcm::{
    Aes256Gcm, Nonce,
    aead::{Aead, KeyInit, Payload},
};
use argon2::{Algorithm, Argon2, Params, Version};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop};

pub const SEALED_FORMAT: &str = "lazarus-sealed";
pub const SEALED_VERSION: u32 = 1;
pub const PAYLOAD_FORMAT: &str = "lazarus-payload";
pub const PAYLOAD_VERSION: u32 = 1;
pub const KDF_NAME: &str = "argon2id";
/// RFC 9106 second recommended Argon2id profile for memory-constrained use.
pub const DEFAULT_MEMORY_KIB: u32 = 65_536;
pub const DEFAULT_ITERATIONS: u32 = 3;
pub const DEFAULT_PARALLELISM: u32 = 4;
pub const MIN_MEMORY_KIB: u32 = 8_192;
pub const MAX_MEMORY_KIB: u32 = 262_144;
pub const MAX_ITERATIONS: u32 = 10;
pub const MAX_PARALLELISM: u32 = 8;
pub const MAX_PLAINTEXT_BYTES: usize = 8 * 1024 * 1024;
/// Base64 expands by 4/3 and the JSON header adds overhead; keep a matching reader budget.
pub const MAX_CONTAINER_BYTES: usize = 12 * 1024 * 1024;
pub const MAX_OPEN_CONFIG_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_SCAN_CANDIDATES: usize = 256;
pub const MAX_PASSWORD_BYTES: usize = 1_024;
pub const MIN_PASSWORD_CHARS: usize = 8;
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CryptoError {
    WrongPassword,
    Corrupt(String),
    Limit(String),
    Unsupported(String),
    Rng,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WrongPassword => write!(f, "wrong master password"),
            Self::Corrupt(message) => write!(f, "corrupt sealed configuration: {message}"),
            Self::Limit(message) => write!(f, "sealed configuration rejected: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported sealed configuration: {message}"),
            Self::Rng => write!(f, "operating system random generator failed"),
        }
    }
}

impl std::error::Error for CryptoError {}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SecretBytes(pub Vec<u8>);

impl std::fmt::Debug for SecretBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretBytes(..)")
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretRecord {
    pub id: String,
    pub kind: String,
    pub username: String,
    #[serde(default)]
    pub domain: String,
    pub secret: String,
}

impl Drop for SecretRecord {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl std::fmt::Debug for SecretRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SecretRecord")
            .field("id", &self.id)
            .field("kind", &self.kind)
            .field("username", &self.username)
            .field("domain", &self.domain)
            .field("secret", &"..")
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PayloadDocument {
    pub format: String,
    pub payload_version: u32,
    pub config: serde_json::Value,
    #[serde(default)]
    pub secrets: Vec<SecretRecord>,
}

impl std::fmt::Debug for PayloadDocument {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayloadDocument")
            .field("format", &self.format)
            .field("payload_version", &self.payload_version)
            .field("secrets", &self.secrets.len())
            .finish()
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedHeader {
    pub format: String,
    pub format_version: u32,
    pub kdf: String,
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
    pub salt_b64: String,
    pub nonce_b64: String,
    pub workspace_id: String,
    pub origin_id: String,
    pub origin_name: String,
    pub revision_id: String,
    pub parent_ids: Vec<String>,
    pub revision_counter: u64,
    pub saved_at_unix: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct SealedContainer {
    #[serde(flatten)]
    header: SealedHeader,
    ciphertext_b64: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealMeta {
    pub workspace_id: String,
    pub origin_id: String,
    pub origin_name: String,
    pub revision_id: String,
    pub parent_ids: Vec<String>,
    pub revision_counter: u64,
    pub saved_at_unix: u64,
}

pub fn is_sealed_text(text: &str) -> bool {
    text.contains("\"format\"") && text.contains(SEALED_FORMAT)
}

pub fn inspect_header(text: &str) -> Result<SealedHeader, CryptoError> {
    let container = parse_container(text)?;
    validate_header(&container.header)?;
    Ok(container.header)
}

pub fn encode_payload(
    config_json: &str,
    secrets: Vec<SecretRecord>,
) -> Result<String, CryptoError> {
    let config: serde_json::Value = serde_json::from_str(config_json)
        .map_err(|error| CryptoError::Corrupt(error.to_string()))?;
    let payload = PayloadDocument {
        format: PAYLOAD_FORMAT.into(),
        payload_version: PAYLOAD_VERSION,
        config,
        secrets,
    };
    serde_json::to_string(&payload).map_err(|error| CryptoError::Corrupt(error.to_string()))
}

pub fn decode_payload(text: &str) -> Result<PayloadDocument, CryptoError> {
    let payload: PayloadDocument =
        serde_json::from_str(text).map_err(|error| CryptoError::Corrupt(error.to_string()))?;
    if payload.format != PAYLOAD_FORMAT {
        return Err(CryptoError::Corrupt("unknown payload format".into()));
    }
    if payload.payload_version != PAYLOAD_VERSION {
        return Err(CryptoError::Unsupported(format!(
            "payload version {}",
            payload.payload_version
        )));
    }
    Ok(payload)
}

pub fn seal(password: &str, plaintext: &str, meta: &SealMeta) -> Result<String, CryptoError> {
    seal_with_params(
        password,
        plaintext,
        meta,
        DEFAULT_MEMORY_KIB,
        DEFAULT_ITERATIONS,
        DEFAULT_PARALLELISM,
    )
}

pub fn seal_with_params(
    password: &str,
    plaintext: &str,
    meta: &SealMeta,
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<String, CryptoError> {
    validate_password(password, true)?;
    validate_kdf(memory_kib, iterations, parallelism)?;
    if plaintext.len() > MAX_PLAINTEXT_BYTES {
        return Err(CryptoError::Limit("payload is too large".into()));
    }
    let mut salt = [0u8; SALT_LEN];
    let mut nonce_bytes = [0u8; NONCE_LEN];
    fill_random(&mut salt)?;
    fill_random(&mut nonce_bytes)?;
    let mut key = derive_key(password, &salt, memory_kib, iterations, parallelism)?;
    let header = SealedHeader {
        format: SEALED_FORMAT.into(),
        format_version: SEALED_VERSION,
        kdf: KDF_NAME.into(),
        memory_kib,
        iterations,
        parallelism,
        salt_b64: STANDARD.encode(salt),
        nonce_b64: STANDARD.encode(nonce_bytes),
        workspace_id: meta.workspace_id.clone(),
        origin_id: meta.origin_id.clone(),
        origin_name: meta.origin_name.clone(),
        revision_id: meta.revision_id.clone(),
        parent_ids: meta.parent_ids.clone(),
        revision_counter: meta.revision_counter,
        saved_at_unix: meta.saved_at_unix,
    };
    let aad = header_aad(&header)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| CryptoError::Corrupt("invalid key length".into()))?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| CryptoError::Corrupt("invalid nonce length".into()))?;
    let ciphertext = cipher
        .encrypt(
            &nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| CryptoError::Corrupt("encryption failed".into()))?;
    key.zeroize();
    let container = SealedContainer {
        header,
        ciphertext_b64: STANDARD.encode(ciphertext),
    };
    serde_json::to_string_pretty(&container)
        .map_err(|error| CryptoError::Corrupt(error.to_string()))
}

pub fn open(password: &str, text: &str) -> Result<SecretBytes, CryptoError> {
    validate_password(password, false)?;
    let container = parse_container(text)?;
    validate_header(&container.header)?;
    let salt = decode_fixed::<SALT_LEN>(&container.header.salt_b64, "salt")?;
    let nonce_bytes = decode_fixed::<NONCE_LEN>(&container.header.nonce_b64, "nonce")?;
    let ciphertext = STANDARD
        .decode(container.ciphertext_b64.as_bytes())
        .map_err(|_| CryptoError::Corrupt("ciphertext is not valid base64".into()))?;
    if ciphertext.len() > MAX_PLAINTEXT_BYTES + 16 {
        return Err(CryptoError::Limit("ciphertext is too large".into()));
    }
    let mut key = derive_key(
        password,
        &salt,
        container.header.memory_kib,
        container.header.iterations,
        container.header.parallelism,
    )?;
    let aad = header_aad(&container.header)?;
    let cipher = Aes256Gcm::new_from_slice(&key)
        .map_err(|_| CryptoError::Corrupt("invalid key length".into()))?;
    let nonce = Nonce::try_from(nonce_bytes.as_slice())
        .map_err(|_| CryptoError::Corrupt("invalid nonce length".into()))?;
    let opened = cipher.decrypt(
        &nonce,
        Payload {
            msg: &ciphertext,
            aad: &aad,
        },
    );
    key.zeroize();
    match opened {
        Ok(plain) => Ok(SecretBytes(plain)),
        Err(_) => Err(CryptoError::WrongPassword),
    }
}

fn parse_container(text: &str) -> Result<SealedContainer, CryptoError> {
    if text.len() > MAX_CONTAINER_BYTES {
        return Err(CryptoError::Limit("container is too large".into()));
    }
    serde_json::from_str(text).map_err(|error| CryptoError::Corrupt(error.to_string()))
}

fn validate_header(header: &SealedHeader) -> Result<(), CryptoError> {
    if header.format != SEALED_FORMAT {
        return Err(CryptoError::Corrupt("unknown sealed format".into()));
    }
    if header.format_version != SEALED_VERSION {
        return Err(CryptoError::Unsupported(format!(
            "format version {}",
            header.format_version
        )));
    }
    if header.kdf != KDF_NAME {
        return Err(CryptoError::Unsupported(header.kdf.clone()));
    }
    validate_kdf(header.memory_kib, header.iterations, header.parallelism)
}

fn validate_kdf(memory_kib: u32, iterations: u32, parallelism: u32) -> Result<(), CryptoError> {
    if !(MIN_MEMORY_KIB..=MAX_MEMORY_KIB).contains(&memory_kib) {
        return Err(CryptoError::Limit(
            "KDF memory is outside allowed limits".into(),
        ));
    }
    if iterations == 0 || iterations > MAX_ITERATIONS {
        return Err(CryptoError::Limit(
            "KDF iterations are outside allowed limits".into(),
        ));
    }
    if parallelism == 0 || parallelism > MAX_PARALLELISM {
        return Err(CryptoError::Limit(
            "KDF parallelism is outside allowed limits".into(),
        ));
    }
    Ok(())
}

fn validate_password(password: &str, creating: bool) -> Result<(), CryptoError> {
    if password.len() > MAX_PASSWORD_BYTES {
        return Err(CryptoError::Limit("master password is too long".into()));
    }
    if creating && password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(CryptoError::Limit(
            "master password must contain at least 8 characters".into(),
        ));
    }
    if password.is_empty() {
        return Err(CryptoError::WrongPassword);
    }
    Ok(())
}

fn derive_key(
    password: &str,
    salt: &[u8],
    memory_kib: u32,
    iterations: u32,
    parallelism: u32,
) -> Result<[u8; KEY_LEN], CryptoError> {
    let params = Params::new(memory_kib, iterations, parallelism, Some(KEY_LEN))
        .map_err(|error| CryptoError::Limit(error.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut key = [0u8; KEY_LEN];
    argon
        .hash_password_into(password.as_bytes(), salt, &mut key)
        .map_err(|error| CryptoError::Limit(error.to_string()))?;
    Ok(key)
}

fn header_aad(header: &SealedHeader) -> Result<Vec<u8>, CryptoError> {
    serde_json::to_vec(header).map_err(|error| CryptoError::Corrupt(error.to_string()))
}

fn fill_random(dest: &mut [u8]) -> Result<(), CryptoError> {
    getrandom::fill(dest).map_err(|_| CryptoError::Rng)
}

fn decode_fixed<const N: usize>(value: &str, label: &str) -> Result<[u8; N], CryptoError> {
    let bytes = STANDARD
        .decode(value.as_bytes())
        .map_err(|_| CryptoError::Corrupt(format!("{label} is not valid base64")))?;
    bytes
        .try_into()
        .map_err(|_| CryptoError::Corrupt(format!("{label} has an unexpected length")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn meta() -> SealMeta {
        SealMeta {
            workspace_id: "11111111-1111-4111-8111-111111111111".into(),
            origin_id: "22222222-2222-4222-8222-222222222222".into(),
            origin_name: "TEST-PC".into(),
            revision_id: "33333333-3333-4333-8333-333333333333".into(),
            parent_ids: Vec::new(),
            revision_counter: 1,
            saved_at_unix: 1,
        }
    }

    fn seal_fast(password: &str, plaintext: &str) -> String {
        seal_with_params(password, plaintext, &meta(), MIN_MEMORY_KIB, 1, 1).unwrap()
    }

    #[test]
    fn roundtrip_and_fresh_nonce() {
        let first = seal_fast("correct-horse", "{\"ok\":true}");
        let second = seal_fast("correct-horse", "{\"ok\":true}");
        let header_a = inspect_header(&first).unwrap();
        let header_b = inspect_header(&second).unwrap();
        assert_ne!(header_a.nonce_b64, header_b.nonce_b64);
        assert_ne!(header_a.salt_b64, header_b.salt_b64);
        let opened = open("correct-horse", &first).unwrap();
        assert_eq!(opened.0, b"{\"ok\":true}");
        let production = seal("correct-horse", "{\"rfc\":true}", &meta()).unwrap();
        let header = inspect_header(&production).unwrap();
        assert_eq!(header.memory_kib, DEFAULT_MEMORY_KIB);
        assert_eq!(header.iterations, DEFAULT_ITERATIONS);
        assert_eq!(header.parallelism, DEFAULT_PARALLELISM);
        assert_eq!(
            open("correct-horse", &production).unwrap().0,
            b"{\"rfc\":true}"
        );
    }

    #[test]
    fn wrong_password_is_not_corruption() {
        let sealed = seal_fast("correct-horse", "secret-bytes");
        assert_eq!(
            open("wrong-password", &sealed).unwrap_err(),
            CryptoError::WrongPassword
        );
        assert!(inspect_header(&sealed).is_ok());
    }

    #[test]
    fn tamper_and_limits_are_rejected() {
        let sealed = seal_fast("correct-horse", "secret-bytes");
        let mut value: serde_json::Value = serde_json::from_str(&sealed).unwrap();
        value["origin_name"] = serde_json::Value::String("TAMPER".into());
        let tampered = serde_json::to_string(&value).unwrap();
        assert_eq!(
            open("correct-horse", &tampered).unwrap_err(),
            CryptoError::WrongPassword
        );
        let mut huge = value.clone();
        huge["memory_kib"] = serde_json::Value::from(MAX_MEMORY_KIB + 1);
        assert!(matches!(
            inspect_header(&serde_json::to_string(&huge).unwrap()),
            Err(CryptoError::Limit(_))
        ));
        assert!(matches!(
            seal_with_params("correct-horse", "x", &meta(), 1024, 1, 1),
            Err(CryptoError::Limit(_))
        ));
        let oversized = "x".repeat(MAX_CONTAINER_BYTES + 1);
        assert!(matches!(
            open("correct-horse", &oversized),
            Err(CryptoError::Limit(_))
        ));
    }

    #[test]
    fn password_change_reencrypts() {
        let sealed = seal_fast("correct-horse", "payload");
        let plain = open("correct-horse", &sealed).unwrap();
        let rotated = seal_fast("new-horse-1", std::str::from_utf8(&plain.0).unwrap());
        assert_eq!(
            open("correct-horse", &rotated).unwrap_err(),
            CryptoError::WrongPassword
        );
        assert_eq!(open("new-horse-1", &rotated).unwrap().0, b"payload");
    }
}
