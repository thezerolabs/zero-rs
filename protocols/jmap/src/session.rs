//! The Session object (RFC 8620 section 2).
//!
//! It is made once, from the settings, and served as it is, unless the
//! settings say to ask the application for each caller's accounts: then the
//! binding puts what the application answers in place of the accounts, the
//! primary accounts and the user name made here.

use std::collections::BTreeMap;

use serde_json::Value;
use zr_core::hash64;

use crate::config::{Account, CORE_CAPABILITY, JmapConfig, JsonObject};

/// The largest value of JMAP's `UnsignedInt`: 2^53 - 1.
const MAX_UNSIGNED: u64 = (1 << 53) - 1;

/// The Session object for `config` as JSON text, and its `state`. `api_path`
/// is the path of the API endpoint.
pub(crate) fn build(config: &JmapConfig, api_path: &str) -> (String, String) {
    let base = config.base_url.trim_end_matches('/');
    let mut session = JsonObject::new();
    let mut put = |name: &str, value: Value| session.insert(name.to_string(), value);
    put("capabilities", Value::Object(capabilities(config)));
    put("accounts", Value::Object(accounts(&config.accounts)));
    put("primaryAccounts", strings(&config.primary_accounts));
    put("username", Value::from(config.username.as_str()));
    put("apiUrl", Value::from(format!("{base}{api_path}")));
    put("downloadUrl", Value::from(url(base, &config.download_url)));
    put("uploadUrl", Value::from(url(base, &config.upload_url)));
    put(
        "eventSourceUrl",
        Value::from(url(base, &config.event_source_url)),
    );
    let state = if config.state.is_empty() {
        state_of(&session)
    } else {
        config.state.clone()
    };
    session.insert("state".to_string(), Value::from(state.as_str()));
    (Value::Object(session).to_string(), state)
}

/// Rewrites `maxSizeRequest` in a built Session object `session` to
/// `max_size_request`, keeping its `state` when `fixed_state` is true and
/// otherwise hashing the updated object just as [`build`] does.
pub(crate) fn with_max_size_request(
    session: &[u8],
    max_size_request: usize,
    fixed_state: bool,
) -> (String, String) {
    let mut object = match serde_json::from_slice(session) {
        Ok(Value::Object(object)) => object,
        _ => JsonObject::new(),
    };
    let previous = object.remove("state");
    if let Some(core) = object
        .get_mut("capabilities")
        .and_then(Value::as_object_mut)
        .and_then(|caps| caps.get_mut(CORE_CAPABILITY))
        .and_then(Value::as_object_mut)
    {
        core.insert(
            "maxSizeRequest".to_string(),
            Value::from(wide(max_size_request).min(MAX_UNSIGNED)),
        );
    }
    let state = if fixed_state {
        previous
            .as_ref()
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_string()
    } else {
        state_of(&object)
    };
    object.insert("state".to_string(), Value::from(state.as_str()));
    (Value::Object(object).to_string(), state)
}

/// The `state` made from all the other members of a Session object, so that
/// it changes when any of them does.
fn state_of(session: &JsonObject) -> String {
    let rest = Value::Object(session.clone()).to_string();
    format!("{:016x}", hash64(rest.as_bytes()))
}

/// A URL of the Session object: one that starts with a slash is a path on
/// this server and gets the base in front.
fn url(base: &str, template: &str) -> String {
    if template.starts_with('/') {
        format!("{base}{template}")
    } else {
        template.to_string()
    }
}

/// `capabilities`: what is configured, and the core capability.
fn capabilities(config: &JmapConfig) -> JsonObject {
    let mut all = JsonObject::new();
    for (name, details) in &config.capabilities {
        all.insert(name.clone(), Value::Object(details.clone()));
    }
    // Last, so that it takes the place of an entry the settings have for it.
    all.insert(CORE_CAPABILITY.to_string(), Value::Object(core(config)));
    all
}

/// The object of the core capability: the limits of the server.
fn core(config: &JmapConfig) -> JsonObject {
    let mut core = JsonObject::new();
    let mut put = |name: &str, value: u64| {
        core.insert(name.to_string(), Value::from(value.min(MAX_UNSIGNED)));
    };
    put("maxSizeUpload", config.max_size_upload);
    put("maxConcurrentUpload", config.max_concurrent_upload);
    put("maxSizeRequest", wide(config.max_size_request));
    put("maxConcurrentRequests", config.max_concurrent_requests);
    put("maxCallsInRequest", wide(config.max_calls_in_request));
    put("maxObjectsInGet", config.max_objects_in_get);
    put("maxObjectsInSet", config.max_objects_in_set);
    let collations = config.collation_algorithms.iter();
    let collations = collations.map(|name| Value::from(name.as_str()));
    core.insert(
        "collationAlgorithms".to_string(),
        Value::Array(collations.collect()),
    );
    core
}

/// A size of this machine as a number of the Session object.
fn wide(number: usize) -> u64 {
    u64::try_from(number).unwrap_or(u64::MAX)
}

/// `accounts`: each account by its id.
fn accounts(accounts: &BTreeMap<String, Account>) -> JsonObject {
    let mut all = JsonObject::new();
    for (id, account) in accounts {
        let mut object = JsonObject::new();
        let mut put = |name: &str, value: Value| object.insert(name.to_string(), value);
        put("name", Value::from(account.name.as_str()));
        put("isPersonal", Value::from(account.is_personal));
        put("isReadOnly", Value::from(account.is_read_only));
        let capabilities = account.account_capabilities.iter();
        let capabilities =
            capabilities.map(|(name, details)| (name.clone(), Value::Object(details.clone())));
        put("accountCapabilities", Value::Object(capabilities.collect()));
        all.insert(id.clone(), Value::Object(object));
    }
    all
}

/// A map of strings as a JSON object.
fn strings(map: &BTreeMap<String, String>) -> Value {
    let members = map.iter();
    let members = members.map(|(name, value)| (name.clone(), Value::from(value.as_str())));
    Value::Object(members.collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn session(config: &JmapConfig) -> Value {
        let (text, state) = build(config, "/jmap/api");
        let session: Value = serde_json::from_str(&text).expect("the Session object is JSON");
        assert_eq!(session["state"], Value::from(state));
        session
    }

    fn object(value: Value) -> JsonObject {
        match value {
            Value::Object(object) => object,
            other => panic!("not an object: {other}"),
        }
    }

    #[test]
    fn the_session_of_the_default_settings() {
        let session = session(&JmapConfig::default());
        let state = session["state"].as_str().unwrap().to_string();
        assert_eq!(state.len(), 16);
        assert!(state.bytes().all(|b| b.is_ascii_hexdigit()));
        assert_eq!(
            session,
            json!({
                "capabilities": {
                    "urn:ietf:params:jmap:core": {
                        "maxSizeUpload": 50000000,
                        "maxConcurrentUpload": 4,
                        "maxSizeRequest": 10000000,
                        "maxConcurrentRequests": 4,
                        "maxCallsInRequest": 16,
                        "maxObjectsInGet": 500,
                        "maxObjectsInSet": 500,
                        "collationAlgorithms": [],
                    },
                },
                "accounts": {},
                "primaryAccounts": {},
                "username": "",
                "apiUrl": "/jmap/api",
                "downloadUrl": "/jmap/download/{accountId}/{blobId}/{name}?accept={type}",
                "uploadUrl": "/jmap/upload/{accountId}/",
                "eventSourceUrl":
                    "/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
                "state": state,
            })
        );
    }

    #[test]
    fn the_example_session_of_the_specification() {
        // RFC 8620 section 2.1, with the name of the limit on requests at
        // once as section 2 defines it.
        let mail = "urn:ietf:params:jmap:mail";
        let contacts = "urn:ietf:params:jmap:contacts";
        let mut config = JmapConfig {
            username: "john@example.com".to_string(),
            base_url: "https://jmap.example.com".to_string(),
            download_url: "https://jmap.example.com/download/{accountId}/{blobId}/{name}?accept={type}"
                .to_string(),
            upload_url: "https://jmap.example.com/upload/{accountId}/".to_string(),
            event_source_url:
                "https://jmap.example.com/eventsource/?types={types}&closeafter={closeafter}&ping={ping}"
                    .to_string(),
            state: "75128aab4b1b".to_string(),
            max_concurrent_requests: 8,
            max_calls_in_request: 32,
            max_objects_in_get: 256,
            max_objects_in_set: 128,
            collation_algorithms: vec![
                "i;ascii-numeric".to_string(),
                "i;ascii-casemap".to_string(),
                "i;unicode-casemap".to_string(),
            ],
            ..JmapConfig::default()
        };
        config
            .capabilities
            .insert(mail.to_string(), JsonObject::new());
        config
            .capabilities
            .insert(contacts.to_string(), JsonObject::new());
        let extension = object(json!({"paint": "green", "maxFoosFinangled": 42}));
        config
            .capabilities
            .insert("https://example.com/apis/foobar".to_string(), extension);
        let mut john = Account {
            name: "john@example.com".to_string(),
            is_personal: true,
            is_read_only: false,
            account_capabilities: BTreeMap::new(),
        };
        john.account_capabilities.insert(
            mail.to_string(),
            object(json!({"maxMailboxesPerEmail": null})),
        );
        john.account_capabilities
            .insert(contacts.to_string(), JsonObject::new());
        let mut jane = Account {
            name: "jane@example.com".to_string(),
            is_personal: false,
            is_read_only: true,
            account_capabilities: BTreeMap::new(),
        };
        jane.account_capabilities
            .insert(mail.to_string(), JsonObject::new());
        config.accounts.insert("A13824".to_string(), john);
        config.accounts.insert("A97813".to_string(), jane);
        for capability in [mail, contacts] {
            config
                .primary_accounts
                .insert(capability.to_string(), "A13824".to_string());
        }

        assert_eq!(
            session(&config),
            json!({
                "capabilities": {
                    "urn:ietf:params:jmap:core": {
                        "maxSizeUpload": 50000000,
                        "maxConcurrentUpload": 4,
                        "maxSizeRequest": 10000000,
                        "maxConcurrentRequests": 8,
                        "maxCallsInRequest": 32,
                        "maxObjectsInGet": 256,
                        "maxObjectsInSet": 128,
                        "collationAlgorithms": [
                            "i;ascii-numeric",
                            "i;ascii-casemap",
                            "i;unicode-casemap"
                        ]
                    },
                    "urn:ietf:params:jmap:mail": {},
                    "urn:ietf:params:jmap:contacts": {},
                    "https://example.com/apis/foobar": {
                        "paint": "green",
                        "maxFoosFinangled": 42
                    }
                },
                "accounts": {
                    "A13824": {
                        "name": "john@example.com",
                        "isPersonal": true,
                        "isReadOnly": false,
                        "accountCapabilities": {
                            "urn:ietf:params:jmap:mail": {
                                "maxMailboxesPerEmail": null
                            },
                            "urn:ietf:params:jmap:contacts": {}
                        }
                    },
                    "A97813": {
                        "name": "jane@example.com",
                        "isPersonal": false,
                        "isReadOnly": true,
                        "accountCapabilities": {
                            "urn:ietf:params:jmap:mail": {}
                        }
                    }
                },
                "primaryAccounts": {
                    "urn:ietf:params:jmap:mail": "A13824",
                    "urn:ietf:params:jmap:contacts": "A13824"
                },
                "username": "john@example.com",
                "apiUrl": "https://jmap.example.com/jmap/api",
                "downloadUrl":
                    "https://jmap.example.com/download/{accountId}/{blobId}/{name}?accept={type}",
                "uploadUrl": "https://jmap.example.com/upload/{accountId}/",
                "eventSourceUrl":
                    "https://jmap.example.com/eventsource/?types={types}&closeafter={closeafter}&ping={ping}",
                "state": "75128aab4b1b"
            })
        );
    }

    #[test]
    fn the_base_goes_before_paths_on_this_server() {
        for base in [
            "https://mail.example.org",
            "https://mail.example.org/",
            "https://mail.example.org//",
        ] {
            let config = JmapConfig {
                base_url: base.to_string(),
                upload_url: "https://uploads.example.net/{accountId}/".to_string(),
                ..JmapConfig::default()
            };
            let session = session(&config);
            assert_eq!(session["apiUrl"], "https://mail.example.org/jmap/api");
            assert_eq!(
                session["downloadUrl"],
                "https://mail.example.org/jmap/download/{accountId}/{blobId}/{name}?accept={type}"
            );
            assert_eq!(
                session["eventSourceUrl"],
                "https://mail.example.org/jmap/eventsource/?types={types}&closeafter={closeafter}&ping={ping}"
            );
            // A whole URL is left as it is.
            assert_eq!(
                session["uploadUrl"],
                "https://uploads.example.net/{accountId}/"
            );
        }
    }

    #[test]
    fn the_state_changes_when_anything_else_does() {
        let base = JmapConfig::default();
        let state = |config: &JmapConfig| build(config, "/jmap/api").1;
        let first = state(&base);
        assert_eq!(first, state(&base.clone()));

        let mut changed = vec![
            JmapConfig {
                username: "someone".to_string(),
                ..base.clone()
            },
            JmapConfig {
                max_calls_in_request: 17,
                ..base.clone()
            },
            JmapConfig {
                base_url: "https://example.org".to_string(),
                ..base.clone()
            },
            JmapConfig {
                collation_algorithms: vec!["i;octet".to_string()],
                ..base.clone()
            },
        ];
        let mut with_capability = base.clone();
        with_capability
            .capabilities
            .insert("urn:ietf:params:jmap:mail".to_string(), JsonObject::new());
        changed.push(with_capability);
        let mut with_account = base.clone();
        with_account
            .accounts
            .insert("A1".to_string(), Account::default());
        changed.push(with_account);
        let mut with_primary = base.clone();
        with_primary
            .primary_accounts
            .insert("urn:ietf:params:jmap:mail".to_string(), "A1".to_string());
        changed.push(with_primary);

        let mut states = vec![first];
        for config in &changed {
            states.push(state(config));
        }
        let mut distinct = states.clone();
        distinct.sort();
        distinct.dedup();
        assert_eq!(distinct.len(), states.len(), "{states:?}");

        // What the Session object does not show does not change its state.
        let mut unseen = base.clone();
        unseen
            .methods
            .insert("Foo/frob".to_string(), crate::config::MethodKind::Query);
        unseen.max_depth = 10;
        assert_eq!(state(&unseen), states[0]);

        // A state that is set is used as it is.
        let fixed = JmapConfig {
            state: "75128aab4b1b".to_string(),
            username: "someone".to_string(),
            ..base
        };
        assert_eq!(state(&fixed), "75128aab4b1b");
    }

    #[test]
    fn the_core_capability_is_always_the_servers_own() {
        let mut config = JmapConfig::default();
        config.capabilities.insert(
            CORE_CAPABILITY.to_string(),
            object(json!({"maxSizeRequest": 1, "invented": true})),
        );
        let session = session(&config);
        let core = &session["capabilities"][CORE_CAPABILITY];
        assert_eq!(core["maxSizeRequest"], 10_000_000);
        assert_eq!(core.get("invented"), None);
        assert_eq!(session["capabilities"].as_object().unwrap().len(), 1);
    }

    #[test]
    fn numbers_stay_within_what_json_carries_exactly() {
        let config = JmapConfig {
            max_size_upload: u64::MAX,
            max_concurrent_upload: (1 << 53) - 1,
            max_size_request: usize::MAX,
            max_concurrent_requests: 1 << 53,
            max_calls_in_request: 0,
            max_objects_in_get: 0,
            ..JmapConfig::default()
        };
        let session = session(&config);
        let core = &session["capabilities"][CORE_CAPABILITY];
        let most = 9_007_199_254_740_991u64;
        assert_eq!(core["maxSizeUpload"], most);
        assert_eq!(core["maxConcurrentUpload"], most);
        assert_eq!(core["maxSizeRequest"], most.min(usize::MAX as u64));
        assert_eq!(core["maxConcurrentRequests"], most);
        assert_eq!(core["maxCallsInRequest"], 0);
        assert_eq!(core["maxObjectsInGet"], 0);
    }

    #[test]
    fn text_from_the_settings_is_written_as_json_strings() {
        let mut config = JmapConfig {
            username: "a \"quoted\" name\n".to_string(),
            ..JmapConfig::default()
        };
        config.accounts.insert(
            "id\"1".to_string(),
            Account {
                name: "back\\slash".to_string(),
                ..Account::default()
            },
        );
        let session = session(&config);
        assert_eq!(session["username"], "a \"quoted\" name\n");
        assert_eq!(session["accounts"]["id\"1"]["name"], "back\\slash");
    }

    #[test]
    fn rewriting_max_size_request_matches_building_with_it() {
        for fixed in ["", "fixed-state"] {
            let base = JmapConfig {
                state: fixed.to_string(),
                username: "alice".to_string(),
                max_size_request: 10_000_000,
                ..JmapConfig::default()
            };
            let (raw, _) = build(&base, "/jmap/api");
            for capped in [0, 1, 20_000, usize::MAX] {
                let rebuilt = with_max_size_request(raw.as_bytes(), capped, !fixed.is_empty());
                let direct = build(
                    &JmapConfig {
                        max_size_request: capped,
                        ..base.clone()
                    },
                    "/jmap/api",
                );
                assert_eq!(rebuilt, direct, "fixed={fixed:?} capped={capped}");
            }
        }
    }
}
