//! Mask saved secrets in editors without revealing length or value.
use uuid::Uuid;

pub fn random_mask() -> String {
    let span = 8 + (Uuid::new_v4().as_bytes()[0] % 7);
    "*".repeat(span as usize)
}

pub fn unchanged(field: &str, mask: &str) -> bool {
    field.is_empty() || (!mask.is_empty() && field == mask)
}

pub fn typed_secret<'a>(field: &'a str, mask: &str) -> Option<&'a str> {
    if unchanged(field, mask) {
        None
    } else {
        Some(field)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mask_hides_length_and_treats_mask_as_unchanged() {
        let mask = random_mask();
        assert!((8..=14).contains(&mask.len()));
        assert!(mask.chars().all(|ch| ch == '*'));
        assert!(unchanged("", &mask));
        assert!(unchanged(&mask, &mask));
        assert!(!unchanged("new-secret", &mask));
        assert_eq!(typed_secret(&mask, &mask), None);
        assert_eq!(typed_secret("new-secret", &mask), Some("new-secret"));
    }
}
