//! JSON as the binding needs it: checked in full once, then read in place.
//!
//! Nothing here builds a tree of values. [`check`] walks a whole text once
//! and says whether it is acceptable. The readers after it are given text
//! that has passed and hand out pieces of that same text, so the arguments
//! of a method call reach the application as the bytes the client sent.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

/// The deepest nesting the JSON parser underneath reads at all.
pub(crate) const DEPTH_CEILING: usize = 127;

/// The deepest nesting of the arguments of a method call or response. The
/// envelope around them is three levels: the object, its array of calls or
/// responses, and the call or response itself. So whatever the binding
/// writes, the parser underneath could read.
pub(crate) const ARGUMENTS_CEILING: usize = DEPTH_CEILING - 3;

/// What [`check`] says about text that nests deeper than allowed.
pub(crate) const TOO_DEEP: &str = "arrays and objects are nested too deeply";

/// What [`check`] says about an object that has a member name twice.
pub(crate) const DUPLICATE: &str = "an object has two members with the same name";

/// Checks that `text` is one JSON value and nothing else, with arrays and
/// objects nested no deeper than `depth`. With `unique`, an object that has
/// two members with the same name is turned down too, as I-JSON asks.
pub(crate) fn check(text: &str, depth: usize, unique: bool) -> Result<(), serde_json::Error> {
    let mut reader = serde_json::Deserializer::from_str(text);
    Checker {
        left: depth,
        unique,
    }
    .deserialize(&mut reader)?;
    reader.end()
}

/// Walks a JSON value without keeping any of it.
#[derive(Copy, Clone)]
struct Checker {
    /// How many more levels of arrays and objects may open.
    left: usize,
    unique: bool,
}

impl Checker {
    /// The checker for what an array or object holds.
    fn inside<E: de::Error>(self) -> Result<Checker, E> {
        match self.left.checked_sub(1) {
            Some(left) => Ok(Checker { left, ..self }),
            None => Err(E::custom(TOO_DEEP)),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Checker {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Checker {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }

    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }

    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }

    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }

    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }

    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        let inside = self.inside()?;
        while seq.next_element_seed(inside)?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        let inside = self.inside()?;
        let mut seen = BTreeSet::new();
        while let Some(Str(name)) = map.next_key()? {
            if self.unique && !seen.insert(name) {
                return Err(de::Error::custom(DUPLICATE));
            }
            map.next_value_seed(inside)?;
        }
        Ok(())
    }
}

/// A string out of JSON text: a piece of the text itself unless the string
/// was written with escapes.
pub(crate) struct Str<'a>(pub(crate) Cow<'a, str>);

impl<'de> de::Deserialize<'de> for Str<'de> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Str<'de>, D::Error> {
        struct Read;

        impl<'de> Visitor<'de> for Read {
            type Value = Str<'de>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a string")
            }

            fn visit_borrowed_str<E>(self, text: &'de str) -> Result<Str<'de>, E> {
                Ok(Str(Cow::Borrowed(text)))
            }

            fn visit_str<E>(self, text: &str) -> Result<Str<'de>, E> {
                Ok(Str(Cow::Owned(text.to_owned())))
            }
        }

        deserializer.deserialize_str(Read)
    }
}

/// Whether the text of a JSON value is that of an object.
pub(crate) fn is_object(value: &str) -> bool {
    value.starts_with('{')
}

/// Whether the text of a JSON value is that of an array.
pub(crate) fn is_array(value: &str) -> bool {
    value.starts_with('[')
}

/// The string that the text of a JSON value stands for, if it is a string.
pub(crate) fn string(value: &str) -> Option<Cow<'_, str>> {
    serde_json::from_str::<Str<'_>>(value)
        .ok()
        .map(|Str(text)| text)
}

/// The text of the member called `name` of an object: of the first, if the
/// object has several. `None` if there is none or `object` is not an object.
pub(crate) fn member<'a>(object: &'a str, name: &str) -> Option<&'a str> {
    struct Find<'n>(&'n str);

    impl<'de> Visitor<'de> for Find<'_> {
        type Value = Option<&'de RawValue>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = None;
            while let Some(Str(name)) = map.next_key()? {
                if found.is_none() && name == self.0 {
                    found = Some(map.next_value()?);
                } else {
                    map.next_value::<IgnoredAny>()?;
                }
            }
            Ok(found)
        }
    }

    let mut reader = serde_json::Deserializer::from_str(object);
    reader
        .deserialize_map(Find(name))
        .ok()
        .flatten()
        .map(RawValue::get)
}

/// The text of the item at `index` of an array. `None` if the array is
/// shorter or `array` is not an array.
pub(crate) fn item(array: &str, index: usize) -> Option<&str> {
    struct Find(usize);

    impl<'de> Visitor<'de> for Find {
        type Value = Option<&'de RawValue>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
            let mut left = self.0;
            while left > 0 {
                if seq.next_element::<IgnoredAny>()?.is_none() {
                    return Ok(None);
                }
                left -= 1;
            }
            let found = seq.next_element()?;
            while seq.next_element::<IgnoredAny>()?.is_some() {}
            Ok(found)
        }
    }

    let mut reader = serde_json::Deserializer::from_str(array);
    reader
        .deserialize_seq(Find(index))
        .ok()
        .flatten()
        .map(RawValue::get)
}

/// Appends `text` as a JSON string.
pub(crate) fn quote(out: &mut Vec<u8>, text: &str) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(b'"');
    for &byte in text.as_bytes() {
        match byte {
            b'"' => out.extend_from_slice(b"\\\""),
            b'\\' => out.extend_from_slice(b"\\\\"),
            b'\n' => out.extend_from_slice(b"\\n"),
            b'\r' => out.extend_from_slice(b"\\r"),
            b'\t' => out.extend_from_slice(b"\\t"),
            0x00..=0x1f => {
                out.extend_from_slice(b"\\u00");
                out.push(HEX[usize::from(byte >> 4)]);
                out.push(HEX[usize::from(byte & 0x0f)]);
            }
            _ => out.push(byte),
        }
    }
    out.push(b'"');
}

/// The length of `text` as [`quote`] writes it.
pub(crate) fn quoted_len(text: &str) -> usize {
    text.bytes().fold(2, |len, byte| {
        len + match byte {
            b'"' | b'\\' | b'\n' | b'\r' | b'\t' => 2,
            0x00..=0x1f => 6,
            _ => 1,
        }
    })
}

/// `part` as bytes that share the memory of `whole` when `part` lies inside
/// it, and as a copy when it does not.
pub(crate) fn share(whole: &Bytes, part: &str) -> Bytes {
    let from = (part.as_ptr() as usize).wrapping_sub(whole.as_ptr() as usize);
    match from.checked_add(part.len()) {
        Some(to) if to <= whole.len() && !part.is_empty() => whole.slice(from..to),
        _ => Bytes::copy_from_slice(part.as_bytes()),
    }
}

/// The start of `text`, cut at a character boundary to at most `max` bytes.
pub(crate) fn clip(text: &str, max: usize) -> &str {
    let mut end = max.min(text.len());
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(text: &str) -> bool {
        check(text, 64, true).is_ok()
    }

    fn nested(open: &str, close: &str, depth: usize) -> String {
        format!("{}{}", open.repeat(depth), close.repeat(depth))
    }

    #[test]
    fn the_length_of_a_quoted_string_is_known_before_it_is_written() {
        let every: String = (0u8..=0x7f).map(char::from).collect();
        for text in [
            "",
            "plain",
            "a\"b\\c",
            "\n\r\t",
            "\u{0}\u{1f}",
            "é→😀",
            every.as_str(),
        ] {
            let mut out = Vec::new();
            quote(&mut out, text);
            assert_eq!(quoted_len(text), out.len(), "{text:?}");
        }
    }

    #[test]
    fn one_json_value_passes() {
        for text in [
            "null",
            "true",
            "false",
            "0",
            "-12.5e3",
            "18446744073709551616",
            "\"text\"",
            "[]",
            "{}",
            " [1, \"two\", [3], {\"four\": null}] ",
            "{\"a\": {\"b\": [{}, []]}, \"c\": \"\\u00e9\\ud83d\\ude00\\n\"}",
            "\t\r\n {\"a\":1}\n",
        ] {
            assert!(ok(text), "{text}");
        }
    }

    #[test]
    fn what_is_not_json_does_not_pass() {
        for text in [
            "",
            " ",
            "nul",
            "True",
            "01",
            "1.",
            "+1",
            ".5",
            "0x10",
            "NaN",
            "1e999",
            "'text'",
            "\"text",
            "\"a\tb\"",
            "\"\\x41\"",
            "\"\\u12\"",
            "\"\\ud800\"",
            "\"\\udc00\"",
            "[",
            "]",
            "[1,]",
            "[1 2]",
            "[,1]",
            "{",
            "{\"a\"}",
            "{\"a\":}",
            "{\"a\":1,}",
            "{a:1}",
            "{1:1}",
            "{\"a\":1 \"b\":2}",
            "[1]]",
            "{} {}",
            "1 2",
            "null,",
            "\u{feff}{}",
            "// a comment\n{}",
        ] {
            assert!(!ok(text), "{text}");
        }
    }

    #[test]
    fn a_member_name_may_appear_once() {
        assert!(ok("{\"a\":1,\"b\":2,\"A\":3}"));
        assert!(!ok("{\"a\":1,\"a\":2}"));
        assert!(!ok("{\"a\":1,\"b\":2,\"a\":1}"));
        // The same name however it is written.
        assert!(!ok("{\"a\":1,\"\\u0061\":2}"));
        assert!(!ok("{\"\":1,\"\":2}"));
        // At any depth.
        assert!(!ok("[{\"x\":[{\"k\":1,\"k\":1}]}]"));
        assert!(!ok("{\"x\":{\"y\":{\"z\":0,\"z\":0}}}"));
        // The same name in two objects is no repeat.
        assert!(ok("[{\"k\":1},{\"k\":1}]"));
        assert!(ok("{\"k\":{\"k\":{\"k\":1}}}"));

        let error = check("{\"a\":1,\"a\":2}", 64, true).unwrap_err();
        assert!(error.to_string().starts_with(DUPLICATE), "{error}");
        // Where the application wrote the text, a repeat is let through.
        assert!(check("{\"a\":1,\"a\":2}", 64, false).is_ok());
    }

    #[test]
    fn nesting_has_a_limit() {
        for (open, close) in [("[", "]"), ("{\"a\":", "}")] {
            let scalar = if open == "[" { "" } else { "1" };
            for limit in [0, 1, 2, 5, 64, DEPTH_CEILING] {
                let within = format!("{}{scalar}{}", open.repeat(limit), close.repeat(limit));
                let beyond = format!(
                    "{}{scalar}{}",
                    open.repeat(limit + 1),
                    close.repeat(limit + 1)
                );
                if limit > 0 || !scalar.is_empty() {
                    assert!(check(&within, limit, true).is_ok(), "{limit}");
                }
                assert!(check(&beyond, limit, true).is_err(), "{limit}");
            }
        }
        assert!(check("1", 0, true).is_ok());
        let error = check("[[1]]", 1, true).unwrap_err();
        assert!(error.to_string().starts_with(TOO_DEEP), "{error}");
        // Arrays and objects count alike, and only the deepest path counts.
        assert!(check("[{\"a\":[1]},[[2]],3]", 3, true).is_ok());
        assert!(check("[{\"a\":[1]},[[[2]]],3]", 3, true).is_err());
    }

    #[test]
    fn no_setting_reads_deeper_than_the_ceiling() {
        let deepest = nested("[", "]", DEPTH_CEILING);
        assert!(check(&deepest, usize::MAX, false).is_ok());
        let deeper = nested("[", "]", DEPTH_CEILING + 1);
        assert!(check(&deeper, usize::MAX, false).is_err());
        // Far deeper is turned down just the same, without harm.
        let far = nested("[", "]", 200_000);
        assert!(check(&far, usize::MAX, false).is_err());
        let far = "{\"a\":".repeat(200_000);
        assert!(check(&far, usize::MAX, false).is_err());
    }

    #[test]
    fn the_text_of_a_value_has_no_space_around_it() {
        assert_eq!(
            member(" { \"a\" :  [ 1 , 2 ]  , \"b\":3} ", "a"),
            Some("[ 1 , 2 ]")
        );
        assert_eq!(member("{\"a\"\n:\n\"b c\"\n}", "a"), Some("\"b c\""));
        assert_eq!(item(" [ 1 ,  {\"a\" : 2}  , 3 ] ", 1), Some("{\"a\" : 2}"));
        assert_eq!(item("[\t7\r\n]", 0), Some("7"));
    }

    #[test]
    fn members_are_found_by_name() {
        let object = "{\"a\":1,\"b\":{\"a\":2},\"c\":[\"a\"],\"\":null,\"d/e\":true}";
        assert_eq!(member(object, "a"), Some("1"));
        assert_eq!(member(object, "b"), Some("{\"a\":2}"));
        assert_eq!(member(object, "c"), Some("[\"a\"]"));
        assert_eq!(member(object, ""), Some("null"));
        assert_eq!(member(object, "d/e"), Some("true"));
        assert_eq!(member(object, "e"), None);
        assert_eq!(member(object, "A"), None);
        // A name is compared as the string it stands for.
        assert_eq!(member("{\"\\u0061\\n\":5}", "a\n"), Some("5"));
        // The first of two is taken.
        assert_eq!(member("{\"a\":1,\"a\":2}", "a"), Some("1"));
        // Only objects have members.
        assert_eq!(member("[1]", "0"), None);
        assert_eq!(member("\"a\"", "a"), None);
        assert_eq!(member("{\"a\":", "a"), None);
    }

    #[test]
    fn items_are_found_by_index() {
        let array = "[10, [11], {\"a\":12}, \"13\"]";
        assert_eq!(item(array, 0), Some("10"));
        assert_eq!(item(array, 1), Some("[11]"));
        assert_eq!(item(array, 2), Some("{\"a\":12}"));
        assert_eq!(item(array, 3), Some("\"13\""));
        assert_eq!(item(array, 4), None);
        assert_eq!(item(array, usize::MAX), None);
        assert_eq!(item("[]", 0), None);
        assert_eq!(item("{\"0\":1}", 0), None);
        assert_eq!(item("[1,", 0), None);
    }

    #[test]
    fn strings_are_read_as_what_they_stand_for() {
        assert_eq!(string("\"plain\"").as_deref(), Some("plain"));
        assert!(matches!(string("\"plain\""), Some(Cow::Borrowed(_))));
        assert_eq!(
            string("\"a\\\"b\\u00e9\\n\"").as_deref(),
            Some("a\"b\u{e9}\n")
        );
        assert_eq!(string("\"\"").as_deref(), Some(""));
        assert_eq!(string("5"), None);
        assert_eq!(string("null"), None);
        assert_eq!(string("[\"a\"]"), None);
        assert_eq!(string("\"a\" \"b\""), None);
    }

    #[test]
    fn quoting_gives_json_strings() {
        let texts = [
            "",
            "plain",
            "with \"quotes\" and \\ backslashes",
            "line\nbreak\r\ttab",
            "\u{0}\u{1}\u{1f}\u{7f}",
            "caf\u{e9} \u{1f600} \u{2028}",
        ];
        for text in texts {
            let mut out = Vec::new();
            quote(&mut out, text);
            let quoted = String::from_utf8(out).unwrap();
            assert!(quoted.is_ascii() || !text.is_ascii());
            assert!(!quoted.bytes().any(|b| b < 0x20), "{quoted:?}");
            assert_eq!(serde_json::from_str::<String>(&quoted).unwrap(), text);
            assert_eq!(string(&quoted).as_deref(), Some(text));
        }
        let mut out = b"x".to_vec();
        quote(&mut out, "a\"\u{1}");
        assert_eq!(out, b"x\"a\\\"\\u0001\"");
    }

    #[test]
    fn a_piece_shares_the_memory_it_came_from() {
        let whole = Bytes::from_static(b"{\"a\": [1, 2]}");
        let text = std::str::from_utf8(&whole).unwrap();
        let part = member(text, "a").unwrap();
        let shared = share(&whole, part);
        assert_eq!(shared, "[1, 2]");
        assert_eq!(shared.as_ptr(), part.as_ptr());
        assert_eq!(share(&whole, text).as_ptr(), whole.as_ptr());

        // Text from anywhere else is copied.
        let other = String::from("[1, 2]");
        let copied = share(&whole, &other);
        assert_eq!(copied, "[1, 2]");
        assert_ne!(copied.as_ptr(), other.as_ptr());
        assert_eq!(share(&whole, ""), "");
        assert_eq!(share(&Bytes::new(), "x"), "x");
    }

    #[test]
    fn clipping_keeps_whole_characters() {
        assert_eq!(clip("abcdef", 3), "abc");
        assert_eq!(clip("abc", 3), "abc");
        assert_eq!(clip("abc", 10), "abc");
        assert_eq!(clip("abc", 0), "");
        assert_eq!(clip("a\u{e9}b", 2), "a");
        assert_eq!(clip("a\u{e9}b", 3), "a\u{e9}");
        assert_eq!(clip("\u{1f600}", 3), "");
    }
}
