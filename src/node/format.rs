//! Text formats shared by genesis files, the RPC API and the CLI.

use crate::crypto::{Address, Hash, PrivateKey, PublicKey, Signature, VrfPublicKey};
use crate::types::account::Account;

fn strip_0x(s: &str) -> &str {
    s.strip_prefix("0x").unwrap_or(s)
}

fn decode_fixed<const N: usize>(s: &str, what: &str) -> Result<[u8; N], String> {
    let bytes = hex::decode(strip_0x(s.trim())).map_err(|e| format!("invalid {what} hex: {e}"))?;
    bytes
        .try_into()
        .map_err(|b: Vec<u8>| format!("{what} must be {N} bytes, got {}", b.len()))
}

pub fn hex0x(bytes: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(bytes))
}

pub fn parse_hex_bytes(s: &str) -> Result<Vec<u8>, String> {
    hex::decode(strip_0x(s.trim())).map_err(|e| format!("invalid hex: {e}"))
}

pub fn parse_address(s: &str) -> Result<Address, String> {
    Ok(Address(decode_fixed(s, "address")?))
}

pub fn parse_hash(s: &str) -> Result<Hash, String> {
    Ok(Hash(decode_fixed(s, "hash")?))
}

pub fn parse_public_key(s: &str) -> Result<PublicKey, String> {
    PublicKey::from_bytes(&decode_fixed(s, "public key")?).map_err(|e| e.to_string())
}

pub fn parse_vrf_public_key(s: &str) -> Result<VrfPublicKey, String> {
    VrfPublicKey::from_bytes(&decode_fixed(s, "VRF public key")?)
}

pub fn parse_signature(s: &str) -> Result<Signature, String> {
    Ok(Signature::from_bytes(&decode_fixed(s, "signature")?))
}

/// A private key given as a 32-byte hex seed.
pub fn parse_private_key(s: &str) -> Result<PrivateKey, String> {
    Ok(PrivateKey::from_bytes(&decode_fixed(s, "private key")?))
}

/// Load a private key from a file containing a 32-byte hex seed.
pub fn load_private_key(path: &std::path::Path) -> Result<PrivateKey, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read key file {}: {e}", path.display()))?;
    parse_private_key(&text)
}

/// Parse a base-unit amount written as a decimal string.
pub fn parse_base_units(s: &str) -> Result<u128, String> {
    s.trim()
        .parse::<u128>()
        .map_err(|e| format!("invalid amount '{s}': {e}"))
}

/// Parse an NXR amount such as `"12"` or `"0.5"` into base units
/// (9 decimals).
pub fn parse_nxr(s: &str) -> Result<u128, String> {
    let s = s.trim();
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() && frac.is_empty() {
        return Err("empty amount".to_string());
    }
    if frac.len() > Account::DECIMALS as usize {
        return Err(format!("at most {} decimal places", Account::DECIMALS));
    }
    let digits = |part: &str| {
        if part.chars().all(|c| c.is_ascii_digit()) {
            Ok(())
        } else {
            Err(format!("invalid NXR amount '{s}'"))
        }
    };
    digits(whole)?;
    digits(frac)?;
    let whole: u128 = if whole.is_empty() {
        0
    } else {
        whole
            .parse()
            .map_err(|_| format!("invalid NXR amount '{s}'"))?
    };
    let frac_padded = format!("{frac:0<width$}", width = Account::DECIMALS as usize);
    let frac: u128 = frac_padded.parse().unwrap_or(0);
    whole
        .checked_mul(10u128.pow(Account::DECIMALS))
        .and_then(|w| w.checked_add(frac))
        .ok_or_else(|| "amount overflows".to_string())
}

/// Format base units as an NXR decimal string, trimming trailing zeros.
pub fn format_nxr(base: u128) -> String {
    let unit = 10u128.pow(Account::DECIMALS);
    let whole = base / unit;
    let frac = base % unit;
    if frac == 0 {
        return whole.to_string();
    }
    let frac = format!("{frac:0width$}", width = Account::DECIMALS as usize);
    format!("{whole}.{}", frac.trim_end_matches('0'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_nxr() {
        assert_eq!(parse_nxr("1").unwrap(), 1_000_000_000);
        assert_eq!(parse_nxr("0.5").unwrap(), 500_000_000);
        assert_eq!(parse_nxr(".000000001").unwrap(), 1);
        assert_eq!(parse_nxr("12.25").unwrap(), 12_250_000_000);
        assert!(parse_nxr("1.0000000001").is_err());
        assert!(parse_nxr("-1").is_err());
        assert!(parse_nxr("1e3").is_err());
        assert!(parse_nxr("").is_err());
    }

    #[test]
    fn test_format_nxr_roundtrip() {
        for s in ["0", "1", "0.5", "12.25", "1000000"] {
            assert_eq!(format_nxr(parse_nxr(s).unwrap()), s);
        }
    }

    #[test]
    fn test_hex_parsing() {
        let addr = parse_address("0x00000000000000000000000000000000000000ff").unwrap();
        assert_eq!(addr.0[19], 0xff);
        assert!(parse_address("0x00ff").unwrap_err().contains("20 bytes"));
        assert!(parse_hash("zz").is_err());
    }
}
