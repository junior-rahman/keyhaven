use crate::item::Secret;
use zeroize::Zeroizing;

const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
const DIGITS: &[u8] = b"23456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{}";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GeneratorOptions {
    pub length: usize,
    pub uppercase: bool,
    pub lowercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self { length: 24, uppercase: true, lowercase: true, digits: true, symbols: true }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GeneratorError {
    #[error("password length must be between 8 and 128 characters")]
    InvalidLength,
    #[error("at least one character class must be enabled")]
    NoCharsetSelected,
}

/// Generates a random password using OS CSPRNG without modulo bias.
pub fn generate_password(opts: &GeneratorOptions) -> Result<Secret, GeneratorError> {
    if !(8..=128).contains(&opts.length) {
        return Err(GeneratorError::InvalidLength);
    }
    let mut classes: Vec<&[u8]> = Vec::new();
    if opts.uppercase {
        classes.push(UPPER);
    }
    if opts.lowercase {
        classes.push(LOWER);
    }
    if opts.digits {
        classes.push(DIGITS);
    }
    if opts.symbols {
        classes.push(SYMBOLS);
    }
    if classes.is_empty() {
        return Err(GeneratorError::NoCharsetSelected);
    }

    let mut pool = Vec::new();
    for class in &classes {
        pool.extend_from_slice(class);
    }

    let mut out = Zeroizing::new(Vec::with_capacity(opts.length));
    for class in &classes {
        out.push(class[rand_index(class.len())]);
    }
    while out.len() < opts.length {
        out.push(pool[rand_index(pool.len())]);
    }
    // Fisher-Yates shuffle so guaranteed-class positions are unpredictable.
    for i in (1..out.len()).rev() {
        let j = rand_index(i + 1);
        out.swap(i, j);
    }

    let s = String::from_utf8(std::mem::take(&mut *out)).expect("ASCII character sets");
    Ok(Secret::new(s))
}

fn rand_index(bound: usize) -> usize {
    debug_assert!(bound > 0 && bound <= 256);
    let limit = (256 / bound) * bound;
    let mut buf = [0u8; 16];
    loop {
        getrandom::fill(&mut buf).expect("operating system randomness");
        for b in buf {
            let v = usize::from(b);
            if v < limit {
                return v % bound;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_requested_length_and_classes() {
        let opts = GeneratorOptions::default();
        let s = generate_password(&opts).unwrap();
        assert_eq!(s.expose().len(), 24);
        assert!(s.expose().bytes().any(|b| UPPER.contains(&b)));
        assert!(s.expose().bytes().any(|b| LOWER.contains(&b)));
        assert!(s.expose().bytes().any(|b| DIGITS.contains(&b)));
        assert!(s.expose().bytes().any(|b| SYMBOLS.contains(&b)));
        assert_eq!(format!("{s}"), "[hidden]");
    }

    #[test]
    fn validates_options_and_produces_distinct_outputs() {
        let too_short = GeneratorOptions { length: 7, ..GeneratorOptions::default() };
        assert_eq!(generate_password(&too_short).unwrap_err(), GeneratorError::InvalidLength);

        let none = GeneratorOptions { length: 16, uppercase: false, lowercase: false, digits: false, symbols: false };
        assert_eq!(generate_password(&none).unwrap_err(), GeneratorError::NoCharsetSelected);

        let a = generate_password(&GeneratorOptions::default()).unwrap();
        let b = generate_password(&GeneratorOptions::default()).unwrap();
        assert_ne!(a.expose(), b.expose());
    }
}
