//! The `region_request` of a network's configuration (appendix D.7 item 3):
//! the state of this node's latest region change request, as the panel
//! hands it back. It is only shown and used to hold back the region change
//! suggestion while a request is pending (D.9.2); it never changes how the
//! network runs.
//!
//! Errors name a field path and a rule, never a value: the reasons are
//! free text written by people.

use serde::Deserialize;
use serde_json::Value;

use super::directory::Invalid;
use crate::backbone::region::RegionId;
use crate::config::valid_instance_id;

/// Longest `reason` and `reject_reason`, in characters (the panel trims
/// both and keeps at most 500).
pub const MAX_REASON_CHARS: usize = 500;

/// Where a request stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequestState {
    /// Submitted, waiting for the network's manager.
    Pending,
    /// Refused; kept until this node asks again or withdraws.
    Rejected,
}

/// A checked `region_request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RegionRequest {
    /// The panel's request ID (an instance ID's form).
    pub id: String,
    /// The region asked for.
    pub region: String,
    pub state: RequestState,
    /// The node owner's reason; may be empty.
    pub reason: String,
    /// The manager's reason for a refusal; empty when none was given and
    /// while the request is pending.
    pub reject_reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Raw {
    id: String,
    region: String,
    state: String,
    reason: String,
    reject_reason: Option<String>,
}

impl RegionRequest {
    /// Checks one network's `region_request`; `at` is its field path, such
    /// as `networks[0].region_request`. `null` gives `None`. Every field is
    /// required; `reject_reason` may be `null`.
    pub fn from_value(value: &Value, at: &str) -> Result<Option<Self>, Invalid> {
        if value.is_null() {
            return Ok(None);
        }
        let raw: Raw = serde_json::from_value(value.clone())
            .map_err(|_| Invalid::new(at, "fields missing, unknown or of the wrong type"))?;
        if !valid_instance_id(&raw.id) {
            return Err(Invalid::new(
                format!("{at}.id"),
                "1-64 ASCII letters, digits or '-', starting with a letter or digit",
            ));
        }
        if RegionId::parse(&raw.region).is_none() {
            return Err(Invalid::new(
                format!("{at}.region"),
                "must be a region code",
            ));
        }
        let state = match raw.state.as_str() {
            "pending" => RequestState::Pending,
            "rejected" => RequestState::Rejected,
            _ => {
                return Err(Invalid::new(
                    format!("{at}.state"),
                    "must be pending or rejected",
                ))
            }
        };
        let reject_reason = raw.reject_reason.unwrap_or_default();
        for (field, text) in [("reason", &raw.reason), ("reject_reason", &reject_reason)] {
            if text.chars().count() > MAX_REASON_CHARS {
                return Err(Invalid::new(
                    format!("{at}.{field}"),
                    "at most 500 characters",
                ));
            }
        }
        Ok(Some(Self {
            id: raw.id,
            region: raw.region,
            state,
            reason: raw.reason,
            reject_reason,
        }))
    }

    pub fn pending(&self) -> bool {
        self.state == RequestState::Pending
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const AT: &str = "networks[0].region_request";

    fn pending() -> Value {
        json!({ "id": "42", "region": "eu", "state": "pending", "reason": "moved to Paris", "reject_reason": "" })
    }

    #[test]
    fn takes_the_panels_two_states_and_null() {
        let request = RegionRequest::from_value(&pending(), AT).unwrap().unwrap();
        assert!(request.pending());
        assert_eq!(request.region, "eu");
        assert_eq!(request.reason, "moved to Paris");
        let mut rejected = pending();
        rejected["state"] = json!("rejected");
        rejected["reject_reason"] = json!("no capacity");
        let request = RegionRequest::from_value(&rejected, AT).unwrap().unwrap();
        assert_eq!(request.state, RequestState::Rejected);
        assert_eq!(request.reject_reason, "no capacity");
        let mut no_reason = pending();
        no_reason["reject_reason"] = Value::Null;
        let request = RegionRequest::from_value(&no_reason, AT).unwrap().unwrap();
        assert_eq!(request.reject_reason, "");
        assert_eq!(RegionRequest::from_value(&Value::Null, AT).unwrap(), None);
        // 500 characters, not bytes.
        let mut long = pending();
        long["reason"] = json!("é".repeat(MAX_REASON_CHARS));
        assert!(RegionRequest::from_value(&long, AT).is_ok());
    }

    #[test]
    fn faults_name_the_field_and_never_the_value() {
        type Fault = (Box<dyn Fn(&mut Value)>, &'static str);
        let cases: Vec<Fault> = vec![
            (
                Box::new(|v| v["id"] = json!("")),
                "networks[0].region_request.id",
            ),
            (
                Box::new(|v| v["id"] = json!("-1")),
                "networks[0].region_request.id",
            ),
            (
                Box::new(|v| v["id"] = json!("a".repeat(65))),
                "networks[0].region_request.id",
            ),
            (
                Box::new(|v| v["region"] = json!("EU")),
                "networks[0].region_request.region",
            ),
            (
                Box::new(|v| v["region"] = json!("e")),
                "networks[0].region_request.region",
            ),
            (
                Box::new(|v| v["state"] = json!("approved")),
                "networks[0].region_request.state",
            ),
            (
                Box::new(|v| v["reason"] = json!("x".repeat(MAX_REASON_CHARS + 1))),
                "networks[0].region_request.reason",
            ),
            (
                Box::new(|v| v["reject_reason"] = json!("x".repeat(MAX_REASON_CHARS + 1))),
                "networks[0].region_request.reject_reason",
            ),
            (Box::new(|v| v["extra"] = json!(1)), AT),
            (
                Box::new(|v| {
                    v.as_object_mut().unwrap().remove("reason");
                }),
                AT,
            ),
            (Box::new(|v| v["reason"] = json!(5)), AT),
            (Box::new(|v| *v = json!("pending")), AT),
        ];
        for (change, field) in cases {
            let mut v = pending();
            change(&mut v);
            let error = RegionRequest::from_value(&v, AT).unwrap_err();
            assert_eq!(error.field, field);
            assert!(!error.to_string().contains("Paris"), "{error}");
        }
    }
}
