//! A form's text, percent-encoded.

use std::fmt::Write as _;

use zeroize::Zeroizing;

/// `fields` as a form (`application/x-www-form-urlencoded`), erased when dropped. The names are
/// written as they are.
pub fn form(fields: &[(&str, &str)]) -> Zeroizing<String> {
    // Room for every byte encoded: a buffer that grows leaves copies behind.
    let room = fields.iter().map(|(k, v)| 3 * (k.len() + v.len()) + 2);
    let mut form = Zeroizing::new(String::with_capacity(room.sum()));
    for (name, value) in fields {
        if !form.is_empty() {
            form.push('&');
        }
        form.push_str(name);
        form.push('=');
        encode_to(&mut form, value);
    }
    form
}

/// `text` percent-encoded, all but the unreserved characters (RFC 3986, 2.3), added to `out`.
pub fn encode_to(out: &mut String, text: &str) {
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// No value can add a field, end the form or be read as another.
    #[test]
    fn a_form_s_values_are_encoded() {
        let made = form(&[("a", "x&b=1 +%\u{e9}\r\n"), ("b", ""), ("c", "a-Z_0.9~")]);
        assert_eq!(
            *made,
            "a=x%26b%3D1%20%2B%25%C3%A9%0D%0A&b=&c=a-Z_0.9~".to_owned()
        );
    }
}
