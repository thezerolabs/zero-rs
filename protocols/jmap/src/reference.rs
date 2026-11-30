//! References to the results of earlier method calls (RFC 8620 section
//! 3.7).
//!
//! An argument whose name starts with `#` holds a ResultReference: the id
//! of an earlier call, the name its response must have, and a path into the
//! arguments of that response. The path is a JSON Pointer (RFC 6901) in
//! which `*` maps the rest of the path over the items of an array.
//!
//! Resolving works on text. The value a path selects is copied out of the
//! response as it stands there, so nothing is parsed into a tree and nothing
//! is formatted again.
//!
//! A reference can make the server read far more than the client sent: one
//! short argument selects a whole response, and a request can hold many of
//! them. So every request has a budget, in bytes, that its references spend
//! as they read and copy; a call that would overdraw it fails.

use std::borrow::Cow;
use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;
use serde::de::{self, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::error::MethodError;
use crate::json::{self, ARGUMENTS_CEILING, Str, clip};

/// How much of an argument's name is shown in the description of an error.
const NAME_SHOWN: usize = 64;

/// A method response, as later calls may refer to it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Response {
    /// The name of the response: the method's, or `error`.
    pub(crate) name: String,
    /// The arguments: the text of a JSON object.
    pub(crate) arguments: Bytes,
    /// The method call id.
    pub(crate) id: String,
}

/// Why a reference did not resolve.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
enum Failure {
    /// The argument is not a ResultReference object.
    Malformed,
    /// No earlier call has the id.
    NoSuchCall,
    /// The response to that call has another name.
    OtherName,
    /// The path is not a JSON Pointer.
    BadPath,
    /// The path leads nowhere in the response.
    Nowhere,
    /// The budget of the request is spent.
    Spent,
}

impl Failure {
    /// What the client is told.
    fn text(self) -> &'static str {
        match self {
            Failure::Malformed => {
                "a result reference is an object with the strings resultOf, name and path"
            }
            Failure::NoSuchCall => "no earlier method call has the id in resultOf",
            Failure::OtherName => "the response to that method call has another name",
            Failure::BadPath => "the path is not a JSON Pointer",
            Failure::Nowhere => "the path does not lead to a value in that response",
            Failure::Spent => {
                "the result references of this request read more than the server allows"
            }
        }
    }
}

/// The arguments of a call with every result reference replaced by the
/// value it refers to. Arguments without references are returned as they
/// are, sharing their memory.
///
/// `earlier` holds the responses to the calls before this one, in order.
/// `budget` is what the references of the request may still read and copy,
/// in bytes.
pub(crate) fn resolve(
    arguments: &Bytes,
    earlier: &[Response],
    budget: &mut usize,
) -> Result<Bytes, MethodError> {
    let bad = || MethodError::new("invalidArguments", "the arguments are not a JSON object");
    let text = std::str::from_utf8(arguments).map_err(|_| bad())?;
    let referenced = referenced(text).ok_or_else(bad)?;
    if referenced.is_empty() {
        return Ok(arguments.clone());
    }
    if let Some(name) = clash(text, &referenced) {
        let name = clip(&name, NAME_SHOWN);
        let description = format!("{name} is given both as {name} and as #{name}");
        return Err(MethodError::new("invalidArguments", description));
    }
    let mut out = Vec::with_capacity(arguments.len());
    let mut failed = None;
    let rebuild = Rebuild {
        earlier,
        out: &mut out,
        budget,
        failed: &mut failed,
    };
    let mut reader = serde_json::Deserializer::from_str(text);
    let done = reader.deserialize_map(rebuild);
    if let Some((name, failure)) = failed {
        return Err(unresolved(&name, failure.text()));
    }
    if done.is_err() {
        return Err(bad());
    }
    // What was put together has to be JSON, and references must not have
    // nested it deeper than arguments may be.
    let rebuilt = std::str::from_utf8(&out).ok();
    if rebuilt.is_none_or(|text| json::check(text, ARGUMENTS_CEILING, false).is_err()) {
        let description = "the arguments nest too deeply once their references are resolved";
        return Err(MethodError::new("invalidResultReference", description));
    }
    Ok(Bytes::from(out))
}

/// The error for a reference that did not resolve.
fn unresolved(name: &str, why: &str) -> MethodError {
    let name = clip(name, NAME_SHOWN);
    MethodError::new("invalidResultReference", format!("{name}: {why}"))
}

/// The names, without the `#`, of the arguments of an object that are
/// result references. `None` if `object` is not an object.
fn referenced(object: &str) -> Option<BTreeSet<Cow<'_, str>>> {
    struct Names;

    impl<'de> Visitor<'de> for Names {
        type Value = BTreeSet<Cow<'de, str>>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut names = BTreeSet::new();
            while let Some(Str(name)) = map.next_key()? {
                map.next_value::<IgnoredAny>()?;
                match name {
                    Cow::Borrowed(name) => {
                        if let Some(real) = name.strip_prefix('#') {
                            names.insert(Cow::Borrowed(real));
                        }
                    }
                    Cow::Owned(name) => {
                        if let Some(real) = name.strip_prefix('#') {
                            names.insert(Cow::Owned(real.to_owned()));
                        }
                    }
                }
            }
            Ok(names)
        }
    }

    let mut reader = serde_json::Deserializer::from_str(object);
    reader.deserialize_map(Names).ok()
}

/// The first argument of an object whose name is also the name of one of
/// its result references.
fn clash(object: &str, referenced: &BTreeSet<Cow<'_, str>>) -> Option<String> {
    struct Find<'s, 'n>(&'s BTreeSet<Cow<'n, str>>);

    impl<'de> Visitor<'de> for Find<'_, '_> {
        type Value = Option<String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut found = None;
            while let Some(Str(name)) = map.next_key()? {
                map.next_value::<IgnoredAny>()?;
                if found.is_none() && !name.starts_with('#') && self.0.contains(name.as_ref()) {
                    found = Some(name.into_owned());
                }
            }
            Ok(found)
        }
    }

    let mut reader = serde_json::Deserializer::from_str(object);
    reader.deserialize_map(Find(referenced)).ok().flatten()
}

/// Writes an arguments object again, with each result reference replaced
/// by the value it refers to under the name without the `#`.
struct Rebuild<'s> {
    earlier: &'s [Response],
    out: &'s mut Vec<u8>,
    budget: &'s mut usize,
    /// Set when a reference does not resolve: its argument and the reason.
    failed: &'s mut Option<(String, Failure)>,
}

impl<'de> Visitor<'de> for Rebuild<'_> {
    type Value = ();

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        self.out.push(b'{');
        let mut first = true;
        while let Some(Str(name)) = map.next_key()? {
            let value: &RawValue = map.next_value()?;
            if !first {
                self.out.push(b',');
            }
            first = false;
            let Some(real) = name.strip_prefix('#') else {
                json::quote(self.out, &name);
                self.out.push(b':');
                self.out.extend_from_slice(value.get().as_bytes());
                continue;
            };
            json::quote(self.out, real);
            self.out.push(b':');
            if let Err(failure) = follow(value.get(), self.earlier, self.out, self.budget) {
                *self.failed = Some((name.into_owned(), failure));
                return Err(de::Error::custom("a result reference did not resolve"));
            }
        }
        self.out.push(b'}');
        Ok(())
    }
}

/// Appends to `out` the value a ResultReference refers to.
fn follow(
    reference: &str,
    earlier: &[Response],
    out: &mut Vec<u8>,
    budget: &mut usize,
) -> Result<(), Failure> {
    let reference = Reference::read(reference).ok_or(Failure::Malformed)?;
    // The first response with the id is the one that counts.
    let response = earlier
        .iter()
        .find(|response| response.id == reference.result_of)
        .ok_or(Failure::NoSuchCall)?;
    if response.name != reference.name {
        return Err(Failure::OtherName);
    }
    if !is_pointer(&reference.path) {
        return Err(Failure::BadPath);
    }
    let arguments = std::str::from_utf8(&response.arguments).map_err(|_| Failure::Nowhere)?;
    select(arguments, &reference.path, out, budget)
}

/// A ResultReference object.
struct Reference<'a> {
    result_of: Cow<'a, str>,
    name: Cow<'a, str>,
    path: Cow<'a, str>,
}

impl<'a> Reference<'a> {
    /// Reads a reference from the text of a JSON value. `None` unless it is
    /// an object in which `resultOf`, `name` and `path` are strings.
    fn read(value: &'a str) -> Option<Reference<'a>> {
        struct Read;

        impl<'de> Visitor<'de> for Read {
            type Value = Option<Reference<'de>>;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a ResultReference object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let (mut result_of, mut name, mut path) = (None, None, None);
                while let Some(Str(member)) = map.next_key()? {
                    let slot = match member.as_ref() {
                        "resultOf" => &mut result_of,
                        "name" => &mut name,
                        "path" => &mut path,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                            continue;
                        }
                    };
                    let Str(text) = map.next_value()?;
                    slot.get_or_insert(text);
                }
                let (Some(result_of), Some(name), Some(path)) = (result_of, name, path) else {
                    return Ok(None);
                };
                Ok(Some(Reference {
                    result_of,
                    name,
                    path,
                }))
            }
        }

        let mut reader = serde_json::Deserializer::from_str(value);
        reader.deserialize_map(Read).ok().flatten()
    }
}

/// Whether `path` is a JSON Pointer: empty, or reference tokens that each
/// follow a slash, in which a tilde is always the start of `~0` or `~1`.
fn is_pointer(path: &str) -> bool {
    if !path.is_empty() && !path.starts_with('/') {
        return false;
    }
    let mut bytes = path.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'~' && !matches!(bytes.next(), Some(b'0' | b'1')) {
            return false;
        }
    }
    true
}

/// Takes the first reference token off a JSON Pointer that is not empty.
/// Returns the token, with its escapes undone, and the rest of the pointer.
fn first_token(path: &str) -> (Cow<'_, str>, &str) {
    let path = path.strip_prefix('/').unwrap_or(path);
    let (token, rest) = path.split_at(path.find('/').unwrap_or(path.len()));
    if !token.contains('~') {
        return (Cow::Borrowed(token), rest);
    }
    // In this order, so that "~01" becomes "~1" and not a slash.
    (
        Cow::Owned(token.replace("~1", "/").replace("~0", "~")),
        rest,
    )
}

/// The array index a reference token stands for: digits without a leading
/// zero. The token `-`, the place after the last item, is no index of an
/// item that exists.
fn array_index(token: &str) -> Option<usize> {
    let plain = token == "0" || !token.starts_with('0');
    if token.is_empty() || !plain || !token.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    token.parse().ok()
}

/// Takes `amount` bytes out of the budget.
fn spend(budget: &mut usize, amount: usize) -> Result<(), Failure> {
    *budget = budget.checked_sub(amount).ok_or(Failure::Spent)?;
    Ok(())
}

/// Appends to `out` the text of the value that `path` selects in `value`,
/// the text of a JSON value.
fn select(
    mut value: &str,
    mut path: &str,
    out: &mut Vec<u8>,
    budget: &mut usize,
) -> Result<(), Failure> {
    loop {
        // Each value on the way is read once, and the last is copied.
        spend(budget, value.len())?;
        if path.is_empty() {
            out.extend_from_slice(value.as_bytes());
            return Ok(());
        }
        let (token, rest) = first_token(path);
        value = if json::is_object(value) {
            json::member(value, &token)
        } else if json::is_array(value) {
            if token == "*" {
                return map_over(value, rest, out, budget);
            }
            array_index(&token).and_then(|index| json::item(value, index))
        } else {
            None
        }
        .ok_or(Failure::Nowhere)?;
        path = rest;
    }
}

/// Appends to `out` an array of what `path` selects in each item of
/// `array`. Where that is itself an array, its items are added in its place.
fn map_over(array: &str, path: &str, out: &mut Vec<u8>, budget: &mut usize) -> Result<(), Failure> {
    struct Items<'s> {
        path: &'s str,
        out: &'s mut Vec<u8>,
        budget: &'s mut usize,
        failed: &'s mut Option<Failure>,
    }

    impl<'de> Visitor<'de> for Items<'_> {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an array")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            let mut selected = Vec::new();
            let mut first = true;
            while let Some(item) = seq.next_element::<&RawValue>()? {
                selected.clear();
                if let Err(failure) = select(item.get(), self.path, &mut selected, self.budget) {
                    *self.failed = Some(failure);
                    return Err(de::Error::custom("the path leads nowhere"));
                }
                let items = match selected.first() {
                    Some(b'[') => inside(&selected),
                    _ => &selected[..],
                };
                if items.is_empty() {
                    continue;
                }
                if !first {
                    self.out.push(b',');
                }
                first = false;
                self.out.extend_from_slice(items);
            }
            Ok(())
        }
    }

    out.push(b'[');
    let mut failed = None;
    let items = Items {
        path,
        out: &mut *out,
        budget,
        failed: &mut failed,
    };
    let mut reader = serde_json::Deserializer::from_str(array);
    let done = reader.deserialize_seq(items);
    match (done, failed) {
        (_, Some(failure)) => Err(failure),
        (Err(_), None) => Err(Failure::Nowhere),
        (Ok(()), None) => {
            out.push(b']');
            Ok(())
        }
    }
}

/// What stands between the brackets of the text of an array, without the
/// space around it: its items as they can be put into another array. Empty
/// for an empty array.
fn inside(array: &[u8]) -> &[u8] {
    let end = array.len().saturating_sub(1);
    array.get(1..end).unwrap_or_default().trim_ascii()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{Value, json};

    const PLENTY: usize = 1 << 30;

    fn response(name: &str, arguments: &str, id: &str) -> Response {
        Response {
            name: name.to_string(),
            arguments: Bytes::copy_from_slice(arguments.as_bytes()),
            id: id.to_string(),
        }
    }

    /// What `path` selects in `document`, by the code under test.
    fn selected(document: &str, path: &str) -> Option<Value> {
        if !is_pointer(path) {
            return None;
        }
        let mut out = Vec::new();
        let mut budget = PLENTY;
        select(document, path, &mut out, &mut budget).ok()?;
        Some(serde_json::from_slice(&out).expect("what is selected is JSON"))
    }

    /// What `path` selects in `document`, worked out on a tree of values by
    /// the words of RFC 6901 section 4 and RFC 8620 section 3.7.
    fn expected(document: &Value, path: &str) -> Option<Value> {
        if path.is_empty() {
            return Some(document.clone());
        }
        let rest = path.strip_prefix('/')?;
        let (token, rest) = match rest.find('/') {
            Some(at) => (&rest[..at], &rest[at..]),
            None => (rest, ""),
        };
        let mut name = String::new();
        let mut chars = token.chars();
        while let Some(c) = chars.next() {
            match c {
                '~' => match chars.next()? {
                    '0' => name.push('~'),
                    '1' => name.push('/'),
                    _ => return None,
                },
                c => name.push(c),
            }
        }
        match document {
            Value::Object(members) => expected(members.get(&name)?, rest),
            Value::Array(items) if name == "*" => {
                let mut all = Vec::new();
                for item in items {
                    match expected(item, rest)? {
                        Value::Array(found) => all.extend(found),
                        found => all.push(found),
                    }
                }
                Some(Value::Array(all))
            }
            Value::Array(items) => {
                let digits = !name.is_empty() && name.bytes().all(|b| b.is_ascii_digit());
                if !digits || (name.len() > 1 && name.starts_with('0')) {
                    return None;
                }
                expected(items.get(name.parse::<usize>().ok()?)?, rest)
            }
            _ => None,
        }
    }

    fn check(document: &str, path: &str) -> Option<Value> {
        let tree: Value = serde_json::from_str(document).unwrap();
        let found = selected(document, path);
        assert_eq!(found, expected(&tree, path), "{path:?} in {document}");
        found
    }

    #[test]
    fn the_examples_of_rfc_6901() {
        // Section 5 of RFC 6901.
        let document = r#"{
            "foo": ["bar", "baz"],
            "": 0,
            "a/b": 1,
            "c%d": 2,
            "e^f": 3,
            "g|h": 4,
            "i\\j": 5,
            "k\"l": 6,
            " ": 7,
            "m~n": 8
        }"#;
        let whole: Value = serde_json::from_str(document).unwrap();
        assert_eq!(check(document, ""), Some(whole));
        assert_eq!(check(document, "/foo"), Some(json!(["bar", "baz"])));
        assert_eq!(check(document, "/foo/0"), Some(json!("bar")));
        assert_eq!(check(document, "/"), Some(json!(0)));
        assert_eq!(check(document, "/a~1b"), Some(json!(1)));
        assert_eq!(check(document, "/c%d"), Some(json!(2)));
        assert_eq!(check(document, "/e^f"), Some(json!(3)));
        assert_eq!(check(document, "/g|h"), Some(json!(4)));
        assert_eq!(check(document, "/i\\j"), Some(json!(5)));
        assert_eq!(check(document, "/k\"l"), Some(json!(6)));
        assert_eq!(check(document, "/ "), Some(json!(7)));
        assert_eq!(check(document, "/m~0n"), Some(json!(8)));
    }

    #[test]
    fn paths_that_lead_nowhere() {
        let document = r#"{"a": [10, 20, {"b": null}], "c": "text", "~1": 1, "01": 2}"#;
        for path in [
            "/x",
            "/A",
            "/a/3",
            "/a/-",
            "/a/-1",
            "/a/+1",
            "/a/01",
            "/a/00",
            "/a/1.0",
            "/a/ 1",
            "/a/1 ",
            "/a/",
            "/a/x",
            "/a/18446744073709551616",
            "/a/99999999999999999999999999",
            "/a/0/x",
            "/a/2/b/c",
            "/c/0",
            "/c/",
            "/c/*",
            "/*",
            "/a/2/*",
            "//",
            "/a//",
        ] {
            assert_eq!(check(document, path), None, "{path}");
        }
        // What is not a pointer at all.
        for path in ["a", "a/b", " ", "#/a", "/~", "/a~", "/~2", "/a/~x", "/~~0"] {
            assert!(!is_pointer(path), "{path}");
            assert_eq!(check(document, path), None, "{path}");
        }
        // What only looks odd.
        assert_eq!(check(document, "/~01"), Some(json!(1)));
        assert_eq!(check(document, "/01"), Some(json!(2)));
        assert_eq!(check(document, "/a/2/b"), Some(json!(null)));
        assert_eq!(check(document, "/a/0"), Some(json!(10)));
    }

    #[test]
    fn a_star_maps_the_rest_of_the_path_over_an_array() {
        let document = r#"{
            "list": [
                {"id": "a", "ids": ["x", "y"], "deep": [[1], [2, 3]], "n": {"m": [1]}},
                {"id": "b", "ids": [], "deep": [], "n": {"m": [2, 3]}},
                {"id": "c", "ids": ["z"], "deep": [[]], "n": {"m": []}}
            ],
            "flat": [1, [2, 3], [[4]], [], "five"],
            "empty": [],
            "*": {"star": true}
        }"#;
        assert_eq!(check(document, "/list/*/id"), Some(json!(["a", "b", "c"])));
        // Arrays that are selected are joined into one.
        assert_eq!(check(document, "/list/*/ids"), Some(json!(["x", "y", "z"])));
        assert_eq!(check(document, "/list/*/n/m"), Some(json!([1, 2, 3])));
        // One level at a time.
        assert_eq!(
            check(document, "/list/*/deep"),
            Some(json!([[1], [2, 3], []]))
        );
        assert_eq!(check(document, "/list/*/deep/*"), Some(json!([1, 2, 3])));
        assert_eq!(
            check(document, "/flat/*"),
            Some(json!([1, 2, 3, [4], "five"]))
        );
        assert_eq!(check(document, "/empty/*"), Some(json!([])));
        assert_eq!(check(document, "/empty/*/x/y"), Some(json!([])));
        assert_eq!(check(document, "/list/*/ids/0"), None);
        assert_eq!(check(document, "/list/*/nothing"), None);
        assert_eq!(check(document, "/list/*/id/*"), None);
        assert_eq!(check(document, "/list/0/ids/*"), Some(json!(["x", "y"])));
        // In an object a star is a name like any other.
        assert_eq!(check(document, "/*"), Some(json!({"star": true})));
        assert_eq!(check(document, "/*/star"), Some(json!(true)));
        assert_eq!(check(document, "/list/0/*"), None);
        // Only a token that is a star and nothing else maps.
        assert_eq!(check(document, "/flat/**"), None);
        assert_eq!(check(document, "/flat/*0"), None);
    }

    #[test]
    fn selecting_agrees_with_the_specifications_on_random_documents() {
        struct Rng(u64);
        impl Rng {
            fn below(&mut self, n: usize) -> usize {
                self.0 ^= self.0 << 13;
                self.0 ^= self.0 >> 7;
                self.0 ^= self.0 << 17;
                (self.0 % n as u64) as usize
            }
        }
        const NAMES: [&str; 8] = ["a", "b", "list", "", "*", "a/b", "m~n", "0"];

        fn value(rng: &mut Rng, depth: usize) -> Value {
            let kinds = if depth == 0 { 4 } else { 8 };
            match rng.below(kinds) {
                0 => Value::Null,
                1 => json!(rng.below(100)),
                2 => json!(NAMES[rng.below(NAMES.len())]),
                3 => json!(rng.below(2) == 0),
                4 | 5 => {
                    let len = rng.below(4);
                    Value::Array((0..len).map(|_| value(rng, depth - 1)).collect())
                }
                _ => {
                    let len = rng.below(4);
                    let members = (0..len).map(|_| {
                        let name = NAMES[rng.below(NAMES.len())].to_string();
                        (name, value(rng, depth - 1))
                    });
                    Value::Object(members.collect())
                }
            }
        }

        fn path(rng: &mut Rng) -> String {
            const TOKENS: [&str; 14] = [
                "a", "b", "list", "", "*", "*", "*", "a~1b", "m~0n", "0", "1", "2", "-", "01",
            ];
            let mut path = String::new();
            for _ in 0..rng.below(5) {
                path.push('/');
                path.push_str(TOKENS[rng.below(TOKENS.len())]);
            }
            path
        }

        let mut rng = Rng(0x243f_6a88_85a3_08d3);
        let mut resolved = 0;
        for round in 0..4000 {
            let tree = value(&mut rng, 4);
            // Compact and spread out: the spacing of the text must not
            // matter.
            let document = if round % 2 == 0 {
                tree.to_string()
            } else {
                serde_json::to_string_pretty(&tree).unwrap()
            };
            for _ in 0..8 {
                if check(&document, &path(&mut rng)).is_some() {
                    resolved += 1;
                }
            }
        }
        assert!(resolved > 2000, "{resolved}");
    }

    #[test]
    fn tokens_come_off_a_pointer_one_at_a_time() {
        assert_eq!(first_token("/a"), (Cow::Borrowed("a"), ""));
        assert_eq!(first_token("/a/b/c"), (Cow::Borrowed("a"), "/b/c"));
        assert_eq!(first_token("/"), (Cow::Borrowed(""), ""));
        assert_eq!(first_token("//x"), (Cow::Borrowed(""), "/x"));
        assert_eq!(first_token("/a~1b~0c/d").0, "a/b~c");
        assert_eq!(first_token("/~01").0, "~1");
        assert_eq!(first_token("/~10").0, "/0");
        assert_eq!(array_index("0"), Some(0));
        assert_eq!(array_index("10"), Some(10));
        assert_eq!(array_index("007"), None);
        assert_eq!(array_index("-"), None);
        assert_eq!(array_index(""), None);
        assert_eq!(array_index("+1"), None);
    }

    fn resolved(arguments: &str, earlier: &[Response]) -> Result<Value, MethodError> {
        let mut budget = PLENTY;
        let arguments = Bytes::copy_from_slice(arguments.as_bytes());
        let out = resolve(&arguments, earlier, &mut budget)?;
        Ok(serde_json::from_slice(&out).expect("resolved arguments are JSON"))
    }

    #[test]
    fn the_first_example_of_the_specification() {
        // RFC 8620 section 3.7: Foo/changes, then Foo/get of what it made.
        let earlier = [response(
            "Foo/changes",
            r#"{
                "accountId": "A1",
                "oldState": "abcdef",
                "newState": "123456",
                "hasMoreChanges": false,
                "created": [ "f1", "f4" ],
                "updated": [],
                "destroyed": []
            }"#,
            "t0",
        )];
        let arguments = r##"{
            "accountId": "A1",
            "#ids": {
                "resultOf": "t0",
                "name": "Foo/changes",
                "path": "/created"
            }
        }"##;
        assert_eq!(
            resolved(arguments, &earlier),
            Ok(json!({"accountId": "A1", "ids": ["f1", "f4"]}))
        );
    }

    #[test]
    fn the_second_example_of_the_specification() {
        // RFC 8620 section 3.7: the threads of the first emails of a
        // mailbox, and then every email of those threads.
        let earlier = [
            response(
                "Email/query",
                r#"{
                    "accountId": "A1",
                    "queryState": "abcdefg",
                    "canCalculateChanges": true,
                    "position": 0,
                    "total": 101,
                    "ids": [ "msg1023", "msg223", "msg110", "msg93", "msg91",
                        "msg38", "msg36", "msg33", "msg11", "msg1" ]
                }"#,
                "t0",
            ),
            response(
                "Email/get",
                r#"{
                    "accountId": "A1",
                    "state": "123456",
                    "list": [{
                        "id": "msg1023",
                        "threadId": "trd194"
                    }, {
                        "id": "msg223",
                        "threadId": "trd114"
                    }],
                    "notFound": []
                }"#,
                "t1",
            ),
            response(
                "Thread/get",
                r#"{
                    "accountId": "A1",
                    "state": "123456",
                    "list": [{
                        "id": "trd194",
                        "emailIds": [ "msg1020", "msg1021", "msg1023" ]
                    }, {
                        "id": "trd114",
                        "emailIds": [ "msg201", "msg223" ]
                    }],
                    "notFound": []
                }"#,
                "t2",
            ),
        ];
        let second = r##"{
            "accountId": "A1",
            "#ids": { "resultOf": "t0", "name": "Email/query", "path": "/ids" },
            "properties": [ "threadId" ]
        }"##;
        assert_eq!(
            resolved(second, &earlier[..1]),
            Ok(json!({
                "accountId": "A1",
                "ids": ["msg1023", "msg223", "msg110", "msg93", "msg91",
                    "msg38", "msg36", "msg33", "msg11", "msg1"],
                "properties": ["threadId"],
            }))
        );
        let third = r##"{
            "accountId": "A1",
            "#ids": { "resultOf": "t1", "name": "Email/get", "path": "/list/*/threadId" }
        }"##;
        assert_eq!(
            resolved(third, &earlier[..2]),
            Ok(json!({"accountId": "A1", "ids": ["trd194", "trd114"]}))
        );
        let fourth = r##"{
            "accountId": "A1",
            "#ids": { "resultOf": "t2", "name": "Thread/get", "path": "/list/*/emailIds" },
            "properties": [ "from", "receivedAt", "subject" ]
        }"##;
        assert_eq!(
            resolved(fourth, &earlier),
            Ok(json!({
                "accountId": "A1",
                "ids": ["msg1020", "msg1021", "msg1023", "msg201", "msg223"],
                "properties": ["from", "receivedAt", "subject"],
            }))
        );
    }

    #[test]
    fn arguments_without_references_are_passed_on_untouched() {
        let arguments =
            Bytes::from_static(b"{ \"a\" : [1.0, 1e2], \"b\":\"#no\", \"c\":{\"#d\":1} }");
        let mut budget = 0;
        let out = resolve(&arguments, &[], &mut budget).unwrap();
        assert_eq!(out, arguments);
        assert_eq!(out.as_ptr(), arguments.as_ptr());
        let empty = Bytes::from_static(b"{}");
        assert_eq!(resolve(&empty, &[], &mut budget).unwrap(), empty);
    }

    #[test]
    fn the_other_arguments_keep_their_text_and_their_place() {
        let earlier = [response("m", r#"{"v": [1, 2]}"#, "c")];
        let arguments = Bytes::from_static(
            br##"{ "z" : 1.0 , "#m":{"resultOf":"c","name":"m","path":"/v"}, "a":[ 1e2 ],"\u00e9":null}"##,
        );
        let mut budget = PLENTY;
        let out = resolve(&arguments, &earlier, &mut budget).unwrap();
        assert_eq!(
            out,
            "{\"z\":1.0,\"m\":[1, 2],\"a\":[ 1e2 ],\"\u{e9}\":null}"
        );
    }

    #[test]
    fn a_reference_may_be_written_with_escapes() {
        let earlier = [response("Foo/get", r#"{"a/b": {"\u00e9": 5}}"#, "c\n1")];
        let arguments = r##"{"\u0023x": {
            "resultOf": "c\n1", "n\u0061me": "Foo\/get", "path": "/a~1b/\u00e9", "more": [1]
        }}"##;
        assert_eq!(resolved(arguments, &earlier), Ok(json!({"x": 5})));
    }

    #[test]
    fn the_first_response_with_the_id_is_the_one_referred_to() {
        let earlier = [
            response("a", r#"{"v": 1}"#, "same"),
            response("b", r#"{"v": 2}"#, "same"),
            response("error", r#"{"type": "serverFail"}"#, "bad"),
        ];
        let by = |name: &str, id: &str, path: &str| {
            let arguments = format!(
                r##"{{"#x": {{"resultOf": "{id}", "name": "{name}", "path": "{path}"}}}}"##
            );
            resolved(&arguments, &earlier)
        };
        assert_eq!(by("a", "same", "/v"), Ok(json!({"x": 1})));
        // The second response with that id cannot be reached.
        let error = by("b", "same", "/v").unwrap_err();
        assert_eq!(error.kind, "invalidResultReference");
        assert_eq!(
            error.description,
            "#x: the response to that method call has another name"
        );
        // A call that failed has an error for its response, and a reference
        // that asks for the method's own name does not resolve.
        let error = by("Foo/get", "bad", "/list").unwrap_err();
        assert_eq!(error.kind, "invalidResultReference");
        // The whole of a response is the empty path.
        assert_eq!(by("a", "same", ""), Ok(json!({"x": {"v": 1}})));
    }

    #[test]
    fn references_that_do_not_resolve() {
        let earlier = [response(
            "Foo/get",
            r#"{"list": [{"id": "a"}], "n": 5}"#,
            "c1",
        )];
        let cases = [
            ("5", Failure::Malformed),
            ("null", Failure::Malformed),
            ("\"c1\"", Failure::Malformed),
            ("[\"c1\", \"Foo/get\", \"/n\"]", Failure::Malformed),
            ("{}", Failure::Malformed),
            (
                r#"{"resultOf": "c1", "name": "Foo/get"}"#,
                Failure::Malformed,
            ),
            (r#"{"resultOf": "c1", "path": "/n"}"#, Failure::Malformed),
            (r#"{"name": "Foo/get", "path": "/n"}"#, Failure::Malformed),
            (
                r#"{"resultOf": 1, "name": "Foo/get", "path": "/n"}"#,
                Failure::Malformed,
            ),
            (
                r#"{"resultOf": "c1", "name": null, "path": "/n"}"#,
                Failure::Malformed,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": ["n"]}"#,
                Failure::Malformed,
            ),
            (
                r#"{"resultOf": "c2", "name": "Foo/get", "path": "/n"}"#,
                Failure::NoSuchCall,
            ),
            (
                r#"{"resultOf": "", "name": "Foo/get", "path": "/n"}"#,
                Failure::NoSuchCall,
            ),
            (
                r#"{"resultOf": "C1", "name": "Foo/get", "path": "/n"}"#,
                Failure::NoSuchCall,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/set", "path": "/n"}"#,
                Failure::OtherName,
            ),
            (
                r#"{"resultOf": "c1", "name": "foo/get", "path": "/n"}"#,
                Failure::OtherName,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": "n"}"#,
                Failure::BadPath,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": "/n~"}"#,
                Failure::BadPath,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": "/m"}"#,
                Failure::Nowhere,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": "/list/1"}"#,
                Failure::Nowhere,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": "/list/*/x"}"#,
                Failure::Nowhere,
            ),
            (
                r#"{"resultOf": "c1", "name": "Foo/get", "path": "/n/0"}"#,
                Failure::Nowhere,
            ),
        ];
        for (reference, failure) in cases {
            let arguments = format!(r##"{{"a": 1, "#ids": {reference}, "b": 2}}"##);
            let error = resolved(&arguments, &earlier).unwrap_err();
            assert_eq!(error.kind, "invalidResultReference", "{reference}");
            assert_eq!(
                error.description,
                format!("#ids: {}", failure.text()),
                "{reference}"
            );
        }
        // With no call before it, nothing can be referred to.
        let arguments = r##"{"#ids": {"resultOf": "c1", "name": "Foo/get", "path": "/n"}}"##;
        let error = resolved(arguments, &[]).unwrap_err();
        assert_eq!(
            error.description,
            format!("#ids: {}", Failure::NoSuchCall.text())
        );
    }

    #[test]
    fn a_name_given_both_ways_is_an_invalid_argument() {
        let earlier = [response("Foo/get", r#"{"n": 5}"#, "c1")];
        let good = r#"{"resultOf": "c1", "name": "Foo/get", "path": "/n"}"#;
        let bad = r#"{"resultOf": "nothing", "name": "x", "path": "y"}"#;
        for arguments in [
            format!(r##"{{"ids": [1], "#ids": {good}}}"##),
            format!(r##"{{"#ids": {good}, "ids": [1]}}"##),
            format!(r##"{{"#a": {good}, "x": 0, "#ids": {good}, "y": 1, "ids": null}}"##),
            // The clash is found before the reference is looked at.
            format!(r##"{{"#ids": {bad}, "ids": [1]}}"##),
            r##"{"#ids": 5, "ids": [1]}"##.to_string(),
            format!(r##"{{"\u0023ids": {good}, "i\u0064s": [1]}}"##),
        ] {
            let error = resolved(&arguments, &earlier).unwrap_err();
            assert_eq!(error.kind, "invalidArguments", "{arguments}");
            assert_eq!(
                error.description, "ids is given both as ids and as #ids",
                "{arguments}"
            );
        }
        // Two references make two different arguments, and a name that
        // starts with two octothorpes refers to one that starts with one.
        let arguments = format!(r###"{{"#a": {good}, "##a": {good}, "b": 1}}"###);
        assert_eq!(
            resolved(&arguments, &earlier),
            Ok(json!({"a": 5, "#a": 5, "b": 1}))
        );
        let arguments = format!(r##"{{"#": {good}}}"##);
        assert_eq!(resolved(&arguments, &earlier), Ok(json!({"": 5})));
        let arguments = format!(r##"{{"#": {good}, "": 1}}"##);
        assert_eq!(
            resolved(&arguments, &earlier).unwrap_err().kind,
            "invalidArguments"
        );
    }

    #[test]
    fn long_names_are_cut_in_descriptions() {
        let name = "n".repeat(10_000);
        let arguments = format!(r##"{{"#{name}": 5}}"##);
        let error = resolved(&arguments, &[]).unwrap_err();
        assert!(error.description.len() < 200, "{}", error.description.len());
        let arguments = format!(r##"{{"#{name}": 5, "{name}": 5}}"##);
        let error = resolved(&arguments, &[]).unwrap_err();
        assert_eq!(error.kind, "invalidArguments");
        assert!(error.description.len() < 300, "{}", error.description.len());
    }

    #[test]
    fn references_spend_the_budget_of_the_request() {
        let list = (0..1000).map(|n| n.to_string()).collect::<Vec<_>>();
        let document = format!(r#"{{"list": [{}]}}"#, list.join(","));
        let earlier = [response("m", &document, "c")];
        let arguments =
            Bytes::from_static(br##"{"#a": {"resultOf": "c", "name": "m", "path": "/list"}}"##);
        // Reading the response and copying the list out of it.
        let cost = document.len() + (document.len() - r#"{"list": }"#.len());
        let mut budget = cost;
        assert!(resolve(&arguments, &earlier, &mut budget).is_ok());
        assert_eq!(budget, 0);

        let mut budget = cost - 1;
        let error = resolve(&arguments, &earlier, &mut budget).unwrap_err();
        assert_eq!(error.kind, "invalidResultReference");
        assert_eq!(error.description, format!("#a: {}", Failure::Spent.text()));

        // What one call spends is gone for the calls after it.
        let mut budget = cost * 3 + cost / 2;
        for _ in 0..3 {
            assert!(resolve(&arguments, &earlier, &mut budget).is_ok());
        }
        assert!(resolve(&arguments, &earlier, &mut budget).is_err());
        // A call without references needs none.
        let plain = Bytes::from_static(b"{\"a\":1}");
        assert!(resolve(&plain, &earlier, &mut budget).is_ok());
    }

    #[test]
    fn many_references_to_much_cannot_be_made_to_cost_much() {
        // A response of a megabyte, and a call that asks for all of it ten
        // thousand times over in different ways.
        let rows = vec!["[[],[],[],[]]"; 80_000].join(",");
        let document = format!(r#"{{"rows": [{rows}]}}"#);
        assert!(document.len() > 1_000_000);
        let earlier = [response("m", &document, "c")];
        let mut arguments = String::from("{");
        for n in 0..10_000 {
            let path = ["", "/rows", "/rows/*", "/rows/*/*", "/rows/*/*/*"][n % 5];
            arguments.push_str(&format!(
                r##""#a{n}": {{"resultOf": "c", "name": "m", "path": "{path}"}},"##
            ));
        }
        arguments.push_str("\"z\": 0}");
        let arguments = Bytes::from(arguments);

        let mut budget = 10_000_000;
        let error = resolve(&arguments, &earlier, &mut budget).unwrap_err();
        assert_eq!(error.kind, "invalidResultReference");
        assert!(error.description.ends_with(Failure::Spent.text()));
        assert!(budget < document.len());
    }

    #[test]
    fn references_cannot_nest_arguments_without_end() {
        // Each round wraps the response before it in one more object. The
        // text never gets long, but it would get deep.
        let mut earlier = vec![response("Core/echo", "{\"v\":0}", "c0")];
        let mut failed = None;
        for round in 1..=ARGUMENTS_CEILING + 5 {
            let arguments = format!(
                r##"{{"#v": {{"resultOf": "c{}", "name": "Core/echo", "path": ""}}}}"##,
                round - 1
            );
            let mut budget = PLENTY;
            let arguments = Bytes::from(arguments);
            match resolve(&arguments, &earlier, &mut budget) {
                Ok(out) => {
                    assert!(json::check(text(&out), ARGUMENTS_CEILING, false).is_ok());
                    let id = format!("c{round}");
                    earlier.push(response("Core/echo", text(&out), &id));
                }
                Err(error) => {
                    failed = Some((round, error));
                    break;
                }
            }
        }
        let (round, error) = failed.expect("the nesting is stopped");
        assert_eq!(round, ARGUMENTS_CEILING);
        assert_eq!(error.kind, "invalidResultReference");
        assert_eq!(
            error.description,
            "the arguments nest too deeply once their references are resolved"
        );
    }

    fn text(bytes: &Bytes) -> &str {
        std::str::from_utf8(bytes).unwrap()
    }

    #[test]
    fn what_is_not_an_object_has_no_references() {
        let mut budget = PLENTY;
        for arguments in ["[]", "5", "null", "\"{}\"", "{", ""] {
            let arguments = Bytes::copy_from_slice(arguments.as_bytes());
            let error = resolve(&arguments, &[], &mut budget).unwrap_err();
            assert_eq!(error.kind, "invalidArguments");
        }
        let arguments = Bytes::from_static(b"{\"a\":\xff}");
        assert!(resolve(&arguments, &[], &mut budget).is_err());
    }
}
