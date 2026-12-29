use std::fmt;
use std::time::{Duration, SystemTime};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::{CoreError, expiry_expired, month_duration};

const MAX_CREDENTIAL_BYTES: usize = 4096;

#[derive(Debug, Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Read,
    Write,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Expiry {
    Permanent,
    After(SystemTime),
}

#[derive(Clone, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CredentialConfig {
    pub password: String,
    pub role: Role,
    pub expires_in: String,
}

impl fmt::Debug for CredentialConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("CredentialConfig")
            .field("password", &"[redacted]")
            .field("role", &self.role)
            .field("expires_in", &self.expires_in)
            .finish()
    }
}

#[derive(Clone)]
struct StoredCredential {
    digest: [u8; 32],
    role: Role,
    expiry: Expiry,
}

#[derive(Clone)]
pub struct AuthTable {
    credentials: Vec<StoredCredential>,
    open: bool,
}

impl AuthTable {
    pub(crate) fn build(
        token: &str,
        credentials: &[CredentialConfig],
        allow_open_access: bool,
    ) -> Result<Self, CoreError> {
        validate_secret(token)?;

        let mut table = Self {
            credentials: Vec::with_capacity(credentials.len() + 1),
            open: allow_open_access,
        };
        table.push(token, Role::Write, Expiry::Permanent);

        let now = SystemTime::now();
        for credential in credentials {
            validate_secret(&credential.password)?;
            let expiry = parse_expiry(&credential.expires_in, now)?;
            table.push(&credential.password, credential.role, expiry);
        }
        Ok(table)
    }

    fn push(&mut self, password: &str, role: Role, expiry: Expiry) {
        let digest = digest_secret(password);
        // Match the TypeScript fallback: the startup token wins collisions.
        if self
            .credentials
            .iter()
            .any(|existing| bool::from(existing.digest.ct_eq(&digest)))
        {
            return;
        }
        self.credentials.push(StoredCredential {
            digest,
            role,
            expiry,
        });
    }

    #[must_use]
    pub fn authorize(&self, candidate: Option<&str>, now: SystemTime) -> Option<Role> {
        if self.open {
            return Some(Role::Write);
        }

        let candidate = candidate?;
        let digest = digest_secret(candidate);
        let mut role = None;
        // Visit every entry so a matching credential does not create an early exit.
        for credential in &self.credentials {
            let matches = bool::from(credential.digest.ct_eq(&digest));
            if matches && !expiry_expired(credential.expiry, now) {
                role = Some(credential.role);
            }
        }
        role
    }
}

fn validate_secret(secret: &str) -> Result<(), CoreError> {
    if secret.is_empty() || secret.len() > MAX_CREDENTIAL_BYTES {
        return Err(CoreError::Config(
            "tokens and passwords must contain 1 to 4096 bytes".to_owned(),
        ));
    }
    Ok(())
}

fn digest_secret(secret: &str) -> [u8; 32] {
    Sha256::digest(secret.as_bytes()).into()
}

pub(crate) fn random_token() -> Result<String, CoreError> {
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| CoreError::Config("operating-system randomness is unavailable".to_owned()))?;
    Ok(bytes.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Parse `8h`, `3d`, `2mo`, or an explicit permanent-access spelling.
pub fn parse_expiry(value: &str, now: SystemTime) -> Result<Expiry, CoreError> {
    let normalized = value.trim().to_ascii_lowercase();
    if matches!(normalized.as_str(), "long" | "permanent" | "forever") {
        return Ok(Expiry::Permanent);
    }
    if normalized.is_empty() {
        return Err(CoreError::InvalidExpiry);
    }

    let digit_count = normalized
        .as_bytes()
        .iter()
        .take_while(|byte| byte.is_ascii_digit())
        .count();
    if digit_count == 0 || digit_count == normalized.len() {
        return Err(CoreError::InvalidExpiry);
    }

    let amount = normalized[..digit_count]
        .parse::<u64>()
        .map_err(|_| CoreError::InvalidExpiry)?;
    if amount == 0 {
        return Err(CoreError::InvalidExpiry);
    }

    let unit = normalized[digit_count..].trim();
    let multiplier = match unit {
        "h" | "hour" | "hours" => Duration::from_secs(60 * 60),
        "d" | "day" | "days" => Duration::from_secs(24 * 60 * 60),
        "mo" | "month" | "months" => month_duration(),
        _ => return Err(CoreError::InvalidExpiry),
    };
    let duration = multiplier
        .checked_mul(u32::try_from(amount).map_err(|_| CoreError::InvalidExpiry)?)
        .ok_or(CoreError::InvalidExpiry)?;
    let deadline = now.checked_add(duration).ok_or(CoreError::InvalidExpiry)?;
    Ok(Expiry::After(deadline))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn duplicate_passwords_keep_the_startup_token() {
        let token = "same";
        let table = AuthTable::build(
            token,
            &[CredentialConfig {
                password: token.to_owned(),
                role: Role::Read,
                expires_in: "8h".to_owned(),
            }],
            false,
        )
        .unwrap();
        assert_eq!(
            table.authorize(Some(token), SystemTime::now()),
            Some(Role::Write)
        );
    }

    #[test]
    fn authentication_scans_every_credential() {
        let table = AuthTable::build(
            "primary-token",
            &[
                CredentialConfig {
                    password: "reader".to_owned(),
                    role: Role::Read,
                    expires_in: "long".to_owned(),
                },
                CredentialConfig {
                    password: "reader".to_owned(),
                    role: Role::Write,
                    expires_in: "long".to_owned(),
                },
            ],
            false,
        )
        .unwrap();
        assert_eq!(
            table.authorize(Some("reader"), SystemTime::now()),
            Some(Role::Read)
        );
    }
}
