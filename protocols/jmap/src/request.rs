//! The Request object (RFC 8620 section 3.3), read out of checked JSON.
//!
//! The reader keeps what the binding needs and nothing else: of `using`,
//! only the first capability the server does not have; of `methodCalls`, no
//! more calls than a request may hold, with the arguments of each as the
//! bytes the client sent.

use std::collections::BTreeSet;
use std::fmt;

use bytes::Bytes;
use serde::de::{self, DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use serde_json::value::RawValue;

use crate::json::{Str, clip, is_object, share};

/// How much of the name of an unknown capability is kept for the answer.
const CAPABILITY_SHOWN: usize = 255;

/// One method call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Call {
    /// The method.
    pub(crate) name: String,
    /// The arguments: the text of a JSON object.
    pub(crate) arguments: Bytes,
    /// The method call id.
    pub(crate) id: String,
}

/// What a Request object holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Request {
    /// The method calls, in order: the first `keep` of them.
    pub(crate) calls: Vec<Call>,
    /// How many method calls the request has.
    pub(crate) count: usize,
    /// The first capability in `using` that is not one of the server's.
    pub(crate) unknown: Option<String>,
    /// `createdIds`, if the request has it: the text of a JSON object.
    pub(crate) created_ids: Option<Bytes>,
}

/// Where JSON stopped matching the type of a Request object.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub(crate) struct Mismatch {
    pub(crate) line: usize,
    pub(crate) column: usize,
}

/// Reads a Request object from `text`, which is the content of `body` and
/// has been checked to be JSON. At most `keep` method calls are kept.
pub(crate) fn read(
    body: &Bytes,
    text: &str,
    known: &BTreeSet<String>,
    keep: usize,
) -> Result<Request, Mismatch> {
    let mut reader = serde_json::Deserializer::from_str(text);
    reader
        .deserialize_map(Top { body, known, keep })
        .map_err(|error| Mismatch {
            line: error.line(),
            column: error.column(),
        })
}

/// Reads the Request object itself.
struct Top<'x> {
    body: &'x Bytes,
    known: &'x BTreeSet<String>,
    keep: usize,
}

impl<'de> Visitor<'de> for Top<'_> {
    type Value = Request;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a Request object")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Request, A::Error> {
        let mut using = None;
        let mut calls = None;
        let mut created_ids = None;
        while let Some(Str(name)) = map.next_key()? {
            match name.as_ref() {
                "using" => using = Some(map.next_value_seed(Using { known: self.known })?),
                "methodCalls" => {
                    let seed = Calls {
                        body: self.body,
                        keep: self.keep,
                    };
                    calls = Some(map.next_value_seed(seed)?);
                }
                "createdIds" => {
                    let ids: &RawValue = map.next_value()?;
                    if !is_id_map(ids.get()) {
                        return Err(de::Error::custom("createdIds is not a map of ids"));
                    }
                    created_ids = Some(share(self.body, ids.get()));
                }
                _ => {
                    map.next_value::<IgnoredAny>()?;
                }
            }
        }
        let (Some(unknown), Some((calls, count))) = (using, calls) else {
            return Err(de::Error::custom("using and methodCalls are required"));
        };
        Ok(Request {
            calls,
            count,
            unknown,
            created_ids,
        })
    }
}

/// Reads `using`: an array of strings. Gives the first that is not a known
/// capability.
struct Using<'x> {
    known: &'x BTreeSet<String>,
}

impl<'de> DeserializeSeed<'de> for Using<'_> {
    type Value = Option<String>;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Using<'_> {
    type Value = Option<String>;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of capabilities")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut unknown = None;
        while let Some(Str(capability)) = seq.next_element()? {
            if unknown.is_none() && !self.known.contains(capability.as_ref()) {
                unknown = Some(clip(&capability, CAPABILITY_SHOWN).to_owned());
            }
        }
        Ok(unknown)
    }
}

/// Reads `methodCalls`: an array of invocations. Gives the first `keep` of
/// them and how many there are.
struct Calls<'x> {
    body: &'x Bytes,
    keep: usize,
}

impl<'de> DeserializeSeed<'de> for Calls<'_> {
    type Value = (Vec<Call>, usize);

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Self::Value, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Calls<'_> {
    type Value = (Vec<Call>, usize);

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of method calls")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
        let mut calls = Vec::new();
        let mut count = 0usize;
        while let Some(call) = seq.next_element_seed(Invocation { body: self.body })? {
            count = count.saturating_add(1);
            if calls.len() < self.keep {
                calls.push(call);
            }
        }
        Ok((calls, count))
    }
}

/// Reads one invocation: an array of a name, an arguments object and a
/// method call id (RFC 8620 section 3.2).
struct Invocation<'x> {
    body: &'x Bytes,
}

impl<'de> DeserializeSeed<'de> for Invocation<'_> {
    type Value = Call;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Call, D::Error> {
        deserializer.deserialize_seq(self)
    }
}

impl<'de> Visitor<'de> for Invocation<'_> {
    type Value = Call;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("an array of a method name, an arguments object and a method call id")
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Call, A::Error> {
        let Some(Str(name)) = seq.next_element()? else {
            return Err(de::Error::invalid_length(0, &self));
        };
        let Some(arguments) = seq.next_element::<&RawValue>()? else {
            return Err(de::Error::invalid_length(1, &self));
        };
        let Some(Str(id)) = seq.next_element()? else {
            return Err(de::Error::invalid_length(2, &self));
        };
        if seq.next_element::<IgnoredAny>()?.is_some() {
            return Err(de::Error::invalid_length(4, &self));
        }
        if !is_object(arguments.get()) {
            return Err(de::Error::custom("the arguments are not an object"));
        }
        Ok(Call {
            name: name.into_owned(),
            arguments: share(self.body, arguments.get()),
            id: id.into_owned(),
        })
    }
}

/// Whether the text of a JSON value is an object whose members are all
/// strings, as `createdIds` is.
fn is_id_map(value: &str) -> bool {
    struct Ids;

    impl<'de> Visitor<'de> for Ids {
        type Value = ();

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("a map of ids")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            while let Some(Str(_)) = map.next_key()? {
                let Str(_) = map.next_value()?;
            }
            Ok(())
        }
    }

    let mut reader = serde_json::Deserializer::from_str(value);
    reader.deserialize_map(Ids).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    const CORE: &str = "urn:ietf:params:jmap:core";
    const MAIL: &str = "urn:ietf:params:jmap:mail";

    fn known() -> BTreeSet<String> {
        [CORE, MAIL].into_iter().map(String::from).collect()
    }

    fn parse(text: &str) -> Result<Request, Mismatch> {
        let body = Bytes::copy_from_slice(text.as_bytes());
        let text = std::str::from_utf8(&body).unwrap();
        read(&body, text, &known(), 16)
    }

    fn call(name: &str, arguments: &str, id: &str) -> Call {
        Call {
            name: name.to_string(),
            arguments: Bytes::copy_from_slice(arguments.as_bytes()),
            id: id.to_string(),
        }
    }

    #[test]
    fn the_example_request_of_the_specification() {
        // RFC 8620 section 3.3.1.
        let request = parse(
            r#"{
              "using": [ "urn:ietf:params:jmap:core", "urn:ietf:params:jmap:mail" ],
              "methodCalls": [
                [ "method1", {
                  "arg1": "arg1data",
                  "arg2": "arg2data"
                }, "c1" ],
                [ "method2", {
                  "arg1": "arg1data"
                }, "c2" ],
                [ "method3", {}, "c3" ]
              ]
            }"#,
        )
        .unwrap();
        assert_eq!(request.count, 3);
        assert_eq!(request.unknown, None);
        assert_eq!(request.created_ids, None);
        assert_eq!(request.calls.len(), 3);
        assert_eq!(request.calls[0].name, "method1");
        assert_eq!(request.calls[0].id, "c1");
        let arguments: serde_json::Value =
            serde_json::from_slice(&request.calls[0].arguments).unwrap();
        assert_eq!(
            arguments,
            serde_json::json!({"arg1": "arg1data", "arg2": "arg2data"})
        );
        assert_eq!(
            request.calls[1].arguments,
            "{\n                  \"arg1\": \"arg1data\"\n                }"
        );
        assert_eq!(request.calls[2], call("method3", "{}", "c3"));
    }

    #[test]
    fn arguments_are_the_bytes_of_the_request() {
        let text = r#"{"methodCalls":[["a",{ "x" : [1.0, 1e2] , "y":"\u00e9" },"1"]],"using":[]}"#;
        let body = Bytes::copy_from_slice(text.as_bytes());
        let request = read(&body, text_of(&body), &known(), 16).unwrap();
        let arguments = &request.calls[0].arguments;
        assert_eq!(arguments, r#"{ "x" : [1.0, 1e2] , "y":"\u00e9" }"#);
        // Not a copy: a piece of the body.
        let start = body.as_ptr() as usize;
        let at = arguments.as_ptr() as usize;
        assert!(at > start && at + arguments.len() < start + body.len());
    }

    fn text_of(body: &Bytes) -> &str {
        std::str::from_utf8(body).unwrap()
    }

    #[test]
    fn names_and_ids_are_what_the_strings_stand_for() {
        let request =
            parse(r#"{"using":[],"methodCalls":[["Foo\/g\u0065t",{},"c\"1\n"]]}"#).unwrap();
        assert_eq!(request.calls, [call("Foo/get", "{}", "c\"1\n")]);
        let request = parse(r#"{"using":[],"methodCalls":[["",{},""]]}"#).unwrap();
        assert_eq!(request.calls, [call("", "{}", "")]);
    }

    #[test]
    fn other_members_are_ignored() {
        let request =
            parse(r#"{"extra":[1,{"using":5}],"using":[],"more":null,"methodCalls":[],"x":{}}"#)
                .unwrap();
        assert_eq!(request.calls, []);
        assert_eq!(request.count, 0);
    }

    #[test]
    fn created_ids_are_kept_as_they_were_sent() {
        let request =
            parse(r#"{"using":[],"methodCalls":[],"createdIds":{ "k1" : "id1", "k2":"id2" }}"#)
                .unwrap();
        assert_eq!(
            request.created_ids.as_deref(),
            Some(&br#"{ "k1" : "id1", "k2":"id2" }"#[..])
        );
        let request = parse(r#"{"createdIds":{},"using":[],"methodCalls":[]}"#).unwrap();
        assert_eq!(request.created_ids.as_deref(), Some(&b"{}"[..]));
        for ids in [
            "null",
            "[]",
            "\"a\"",
            "5",
            "{\"a\":1}",
            "{\"a\":null}",
            "{\"a\":{}}",
        ] {
            let text = format!(r#"{{"using":[],"methodCalls":[],"createdIds":{ids}}}"#);
            assert!(parse(&text).is_err(), "{ids}");
        }
    }

    #[test]
    fn the_first_unknown_capability_is_reported() {
        let using = |list: &str| {
            parse(&format!(r#"{{"using":{list},"methodCalls":[]}}"#))
                .unwrap()
                .unknown
        };
        assert_eq!(using("[]"), None);
        assert_eq!(using(&format!("[\"{CORE}\"]")), None);
        assert_eq!(using(&format!("[\"{MAIL}\",\"{CORE}\",\"{MAIL}\"]")), None);
        assert_eq!(
            using(&format!(
                "[\"{CORE}\",\"https://example.com/apis/foobar\",\"x\"]"
            ))
            .as_deref(),
            Some("https://example.com/apis/foobar")
        );
        // Names are compared exactly.
        assert_eq!(
            using("[\"URN:ietf:params:jmap:core\"]").as_deref(),
            Some("URN:ietf:params:jmap:core")
        );
        assert_eq!(using("[\"\"]").as_deref(), Some(""));
        // Of a very long name only the start is kept.
        let long = "x".repeat(10_000);
        assert_eq!(
            using(&format!("[\"{long}\"]")).unwrap().len(),
            CAPABILITY_SHOWN
        );
    }

    #[test]
    fn calls_past_the_number_to_keep_are_counted_and_dropped() {
        let calls = vec![r#"["m",{},"c"]"#; 40].join(",");
        let text = format!(r#"{{"using":[],"methodCalls":[{calls}]}}"#);
        let request = parse(&text).unwrap();
        assert_eq!(request.count, 40);
        assert_eq!(request.calls.len(), 16);
        // They still have to be method calls.
        let text = format!(r#"{{"using":[],"methodCalls":[{calls},["m",{{}}]]}}"#);
        assert!(parse(&text).is_err());
    }

    #[test]
    fn what_is_not_a_request_object_is_turned_down() {
        let cases = [
            "null",
            "true",
            "5",
            "\"request\"",
            "[]",
            "[{\"using\":[],\"methodCalls\":[]}]",
            "{}",
            r#"{"using":[]}"#,
            r#"{"methodCalls":[]}"#,
            r#"{"Using":[],"methodCalls":[]}"#,
            r#"{"using":null,"methodCalls":[]}"#,
            r#"{"using":"urn:ietf:params:jmap:core","methodCalls":[]}"#,
            r#"{"using":{},"methodCalls":[]}"#,
            r#"{"using":[1],"methodCalls":[]}"#,
            r#"{"using":[null],"methodCalls":[]}"#,
            r#"{"using":[["a"]],"methodCalls":[]}"#,
            r#"{"using":[],"methodCalls":null}"#,
            r#"{"using":[],"methodCalls":{}}"#,
            r#"{"using":[],"methodCalls":"m"}"#,
            r#"{"using":[],"methodCalls":[null]}"#,
            r#"{"using":[],"methodCalls":["m"]}"#,
            r#"{"using":[],"methodCalls":[{}]}"#,
            r#"{"using":[],"methodCalls":[[]]}"#,
            r#"{"using":[],"methodCalls":[["m"]]}"#,
            r#"{"using":[],"methodCalls":[["m",{}]]}"#,
            r#"{"using":[],"methodCalls":[["m",{},"c","d"]]}"#,
            r#"{"using":[],"methodCalls":[[1,{},"c"]]}"#,
            r#"{"using":[],"methodCalls":[[null,{},"c"]]}"#,
            r#"{"using":[],"methodCalls":[["m",{},1]]}"#,
            r#"{"using":[],"methodCalls":[["m",{},null]]}"#,
            r#"{"using":[],"methodCalls":[["m",[],"c"]]}"#,
            r#"{"using":[],"methodCalls":[["m",null,"c"]]}"#,
            r#"{"using":[],"methodCalls":[["m","{}","c"]]}"#,
            r#"{"using":[],"methodCalls":[["m",5,"c"]]}"#,
            r#"{"using":[],"methodCalls":[["m",{},"c"],["m",{}]]}"#,
        ];
        for text in cases {
            assert!(parse(text).is_err(), "{text}");
        }
    }

    #[test]
    fn a_mismatch_says_where() {
        let mismatch = parse("{\"using\":[],\n \"methodCalls\":[[\"m\",5,\"c\"]]}").unwrap_err();
        assert_eq!(mismatch.line, 2);
        assert!(mismatch.column > 0);
    }
}
