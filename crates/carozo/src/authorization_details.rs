//! RFC 9396 Rich Authorization Requests (`authorization_details`) types,
//! bounded unique-key JSON parsing, policy validation, deterministic subset
//! downscoping, and plain-text consent summaries.
//!
//! # Security invariant
//!
//! Every `authorization_details` payload enforces strict byte, array-length,
//! string-length, extension-key, and nesting-depth bounds before leaving this
//! module. Duplicate JSON keys fail closed at every nesting level. Policy
//! validation fails closed against each client's allowlisted
//! [`AuthorizationDetailType`] values and registered [`Audience`], and
//! downscoping requires exact equality on `extensions` so opaque API fields
//! cannot widen or mutate permissions silently.

use core::fmt;
use core::str::FromStr;
use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Map, Number, Value};
use thiserror::Error;

use crate::audience::{Audience, ResourceUri};
use crate::json_strict::{StrictJsonError, parse_unique_json_value};
use crate::scope::Scope;

/// Query and form parameter name for RFC 9396 `authorization_details`.
pub const AUTHORIZATION_DETAILS_FIELD: &str = "authorization_details";

/// Maximum accepted raw JSON byte length of one `authorization_details` value.
pub const MAX_AUTHZ_DETAILS_BYTES: usize = 4_096;

/// Maximum number of objects permitted in one `authorization_details` array.
pub const MAX_AUTHZ_DETAILS_ITEMS: usize = 8;

/// Maximum JSON nesting depth permitted inside extension values.
pub const MAX_JSON_DEPTH: usize = 4;

/// Maximum byte length of an [`AuthorizationDetailType`] or extension key.
pub const MAX_TYPE_BYTES: usize = 128;

/// Maximum number of entries permitted in any array field (`locations`,
/// `actions`, `datatypes`, `privileges`, or extension arrays).
pub const MAX_FIELD_ITEMS: usize = 16;

/// Maximum byte length of any string field (`actions`, `datatypes`,
/// `identifier`, `privileges`, or extension string values).
pub const MAX_STRING_BYTES: usize = 512;

/// Maximum number of extension keys permitted in one [`AuthorizationDetail`]
/// or nested extension JSON object.
pub const MAX_EXTENSION_KEYS: usize = 8;

/// Error returned when a caller constructs a request, consent, grant, or token
/// record with both an empty [`crate::Scope`] and absent
/// [`AuthorizationDetails`].
///
/// # Security invariant
///
/// Per RFC 9396 section 3.1, an empty `scope` is valid only when accompanied
/// by non-empty `authorization_details`. Refusing empty-scope records without
/// `authorization_details` makes zero-authorization grants unrepresentable.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
#[error("an empty scope requires non-empty authorization_details")]
pub struct EmptyAuthorizationError;

/// Non-empty authorization bounds pairing a canonical [`Scope`] with optional
/// RFC 9396 [`AuthorizationDetails`].
///
/// # Security invariant
///
/// Enforces `!scopes.is_empty() || authorization_details.is_some()` once at
/// construction so zero-authorization requests, consents, grants, and token
/// records are unrepresentable across the domain model.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrantedPermissions {
    scopes: Scope,
    authorization_details: Option<Box<AuthorizationDetails>>,
}

impl GrantedPermissions {
    /// Constructs non-empty authorization bounds from a [`Scope`] and optional
    /// [`AuthorizationDetails`].
    ///
    /// # Security invariant
    ///
    /// Rejects the empty combination (`scopes.is_empty()` and
    /// `authorization_details.is_none()`) so every constructed value carries at
    /// least one scope token or one structured authorization detail.
    ///
    /// # Error Conditions
    ///
    /// Returns [`EmptyAuthorizationError`] when `scopes` is empty and
    /// `authorization_details` is `None`.
    pub fn try_new(
        scopes: Scope,
        authorization_details: Option<AuthorizationDetails>,
    ) -> Result<GrantedPermissions, EmptyAuthorizationError> {
        if scopes.is_empty() && authorization_details.is_none() {
            return Err(EmptyAuthorizationError);
        }
        Ok(GrantedPermissions {
            scopes,
            authorization_details: authorization_details.map(Box::new),
        })
    }

    /// Constructs authorization bounds from a non-empty [`Scope`] with no
    /// [`AuthorizationDetails`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`EmptyAuthorizationError`] when `scopes` is empty.
    pub fn from_scope(scopes: Scope) -> Result<GrantedPermissions, EmptyAuthorizationError> {
        GrantedPermissions::try_new(scopes, None)
    }

    /// Constructs authorization bounds from [`AuthorizationDetails`] with an
    /// empty [`Scope`].
    ///
    /// # Security invariant
    ///
    /// [`AuthorizationDetails`] is guaranteed non-empty by construction, so
    /// pairing it with [`Scope::empty`] always satisfies the non-empty
    /// authorization invariant without failing.
    #[must_use]
    pub fn from_authorization_details(
        authorization_details: AuthorizationDetails,
    ) -> GrantedPermissions {
        GrantedPermissions {
            scopes: Scope::empty(),
            authorization_details: Some(Box::new(authorization_details)),
        }
    }

    /// Replaces or attaches RFC 9396 [`AuthorizationDetails`] while preserving
    /// the existing [`Scope`].
    ///
    /// # Security invariant
    ///
    /// Attaching a non-empty [`AuthorizationDetails`] preserves the non-empty
    /// authorization invariant unconditionally.
    #[must_use]
    pub fn with_authorization_details(
        mut self,
        authorization_details: AuthorizationDetails,
    ) -> GrantedPermissions {
        self.authorization_details = Some(Box::new(authorization_details));
        self
    }

    /// Replaces or clears RFC 9396 [`AuthorizationDetails`], failing closed if
    /// clearing it would leave an empty [`Scope`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`EmptyAuthorizationError`] when `authorization_details` is
    /// `None` and `self.scopes()` is empty.
    pub fn try_with_authorization_details(
        mut self,
        authorization_details: Option<AuthorizationDetails>,
    ) -> Result<GrantedPermissions, EmptyAuthorizationError> {
        if self.scopes.is_empty() && authorization_details.is_none() {
            return Err(EmptyAuthorizationError);
        }
        self.authorization_details = authorization_details.map(Box::new);
        Ok(self)
    }

    /// Returns the canonical [`Scope`] set (which is empty only when
    /// [`GrantedPermissions::authorization_details`] is `Some`).
    #[must_use]
    pub const fn scopes(&self) -> &Scope {
        &self.scopes
    }

    /// Returns the optional validated RFC 9396 [`AuthorizationDetails`].
    #[must_use]
    pub fn authorization_details(&self) -> Option<&AuthorizationDetails> {
        self.authorization_details.as_deref()
    }

    /// Consumes these bounds and returns the underlying `(Scope, Option<AuthorizationDetails>)`
    /// pair.
    #[must_use]
    pub fn into_parts(self) -> (Scope, Option<AuthorizationDetails>) {
        (self.scopes, self.authorization_details.map(|d| *d))
    }
}

/// Validated RFC 9396 section 2.1 `type` identifier (`1..=128` visible ASCII
/// bytes).
///
/// # Security invariant
///
/// Rejects empty strings, whitespace, control characters, non-ASCII bytes, and
/// values exceeding [`MAX_TYPE_BYTES`] in a linear byte scan. Case is
/// preserved per RFC 9396 section 12 exact string comparison rules.
#[derive(Clone, Debug, Hash, PartialEq, Eq, PartialOrd, Ord)]
pub struct AuthorizationDetailType(String);

impl AuthorizationDetailType {
    /// Parses one RFC 9396 authorization details `type` identifier.
    ///
    /// # Security invariant
    ///
    /// Scans each byte once, rejecting empty values, values longer than 128
    /// bytes, and bytes outside visible ASCII (`0x21..=0x7E`).
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuthorizationDetailsError`] when the value is empty,
    /// overlong, or carries a forbidden character.
    pub fn parse(value: &str) -> Result<AuthorizationDetailType, AuthorizationDetailsError> {
        validate_type_or_key(value)?;
        Ok(AuthorizationDetailType(value.to_owned()))
    }

    /// Returns the exact type identifier string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AuthorizationDetailType {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for AuthorizationDetailType {
    type Err = AuthorizationDetailsError;

    fn from_str(value: &str) -> Result<AuthorizationDetailType, AuthorizationDetailsError> {
        AuthorizationDetailType::parse(value)
    }
}

impl Serialize for AuthorizationDetailType {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

/// Internal validated representation sealed inside [`BoundedJsonValue`].
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
enum BoundedJsonValueInner {
    Null,
    Bool(bool),
    Number(Number),
    String(String),
    Array(Vec<BoundedJsonValue>),
    Object(BTreeMap<String, BoundedJsonValue>),
}

/// Borrowed view of a validated [`BoundedJsonValue`].
///
/// # Security invariant
///
/// Exposes validated JSON extension values for inspection without permitting
/// callers to construct unbounded strings, arrays, or deeply nested objects.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq)]
pub enum BoundedJsonValueRef<'a> {
    /// JSON `null`.
    Null,
    /// JSON boolean.
    Bool(bool),
    /// Finite JSON number.
    Number(&'a Number),
    /// Bounded printable string without control characters.
    String(&'a str),
    /// Bounded array of at most [`MAX_FIELD_ITEMS`] nested values.
    Array(&'a [BoundedJsonValue]),
    /// Bounded object of at most [`MAX_EXTENSION_KEYS`] sorted entries.
    Object(&'a BTreeMap<String, BoundedJsonValue>),
}

/// Bounded JSON value stored inside [`AuthorizationDetail::extensions`].
///
/// # Security invariant
///
/// The internal representation is sealed so every instance respects
/// [`MAX_JSON_DEPTH`], [`MAX_FIELD_ITEMS`], [`MAX_STRING_BYTES`], and
/// [`MAX_EXTENSION_KEYS`], contains no control characters in strings, and
/// stores object keys in deterministic sorted [`BTreeMap`] order for canonical
/// serialization and exact comparison.
///
/// ```compile_fail,E0423
/// # use carozo::BoundedJsonValue;
/// let _forged = BoundedJsonValue::String("x".repeat(10_000));
/// ```
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct BoundedJsonValue(BoundedJsonValueInner);

impl BoundedJsonValue {
    /// Validates and wraps a [`serde_json::Value`] under the extension depth,
    /// collection, key, and string ceilings.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuthorizationDetailsError`] when any depth, array length,
    /// object key count, key format, or string byte bound fails.
    pub fn from_json_value(value: &Value) -> Result<BoundedJsonValue, AuthorizationDetailsError> {
        BoundedJsonValue::from_value(value, 1)
    }

    /// Returns a borrowed view of this validated JSON value.
    #[must_use]
    pub fn as_ref(&self) -> BoundedJsonValueRef<'_> {
        match &self.0 {
            BoundedJsonValueInner::Null => BoundedJsonValueRef::Null,
            BoundedJsonValueInner::Bool(flag) => BoundedJsonValueRef::Bool(*flag),
            BoundedJsonValueInner::Number(num) => BoundedJsonValueRef::Number(num),
            BoundedJsonValueInner::String(text) => BoundedJsonValueRef::String(text.as_str()),
            BoundedJsonValueInner::Array(items) => BoundedJsonValueRef::Array(items.as_slice()),
            BoundedJsonValueInner::Object(entries) => BoundedJsonValueRef::Object(entries),
        }
    }

    /// Converts this bounded value into a canonical [`serde_json::Value`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        match &self.0 {
            BoundedJsonValueInner::Null => Value::Null,
            BoundedJsonValueInner::Bool(flag) => Value::Bool(*flag),
            BoundedJsonValueInner::Number(num) => Value::Number(num.clone()),
            BoundedJsonValueInner::String(text) => Value::String(text.clone()),
            BoundedJsonValueInner::Array(items) => {
                Value::Array(items.iter().map(BoundedJsonValue::to_json_value).collect())
            }
            BoundedJsonValueInner::Object(entries) => {
                let mut map = Map::with_capacity(entries.len());
                for (key, value) in entries {
                    map.insert(key.clone(), value.to_json_value());
                }
                Value::Object(map)
            }
        }
    }

    /// Formats this bounded value as compact canonical JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json_value())
            .expect("BoundedJsonValue serializes to valid JSON")
    }

    fn from_value(
        value: &Value,
        depth: usize,
    ) -> Result<BoundedJsonValue, AuthorizationDetailsError> {
        if depth > MAX_JSON_DEPTH {
            return Err(AuthorizationDetailsError::TooDeep);
        }
        match value {
            Value::Null => Ok(BoundedJsonValue(BoundedJsonValueInner::Null)),
            Value::Bool(flag) => Ok(BoundedJsonValue(BoundedJsonValueInner::Bool(*flag))),
            Value::Number(num) => Ok(BoundedJsonValue(BoundedJsonValueInner::Number(num.clone()))),
            Value::String(text) => {
                validate_bounded_string(text)?;
                Ok(BoundedJsonValue(BoundedJsonValueInner::String(
                    text.clone(),
                )))
            }
            Value::Array(items) => {
                if items.len() > MAX_FIELD_ITEMS {
                    return Err(AuthorizationDetailsError::TooManyFieldItems);
                }
                if depth == MAX_JSON_DEPTH {
                    return Err(AuthorizationDetailsError::TooDeep);
                }
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(BoundedJsonValue::from_value(item, depth + 1)?);
                }
                Ok(BoundedJsonValue(BoundedJsonValueInner::Array(out)))
            }
            Value::Object(entries) => {
                if entries.len() > MAX_EXTENSION_KEYS {
                    return Err(AuthorizationDetailsError::TooManyExtensionKeys);
                }
                if depth == MAX_JSON_DEPTH {
                    return Err(AuthorizationDetailsError::TooDeep);
                }
                let mut out = BTreeMap::new();
                for (key, entry_val) in entries {
                    validate_type_or_key(key)?;
                    out.insert(
                        key.clone(),
                        BoundedJsonValue::from_value(entry_val, depth + 1)?,
                    );
                }
                Ok(BoundedJsonValue(BoundedJsonValueInner::Object(out)))
            }
        }
    }
}

impl Serialize for BoundedJsonValue {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json_value().serialize(serializer)
    }
}

/// One validated RFC 9396 section 2 authorization detail object.
///
/// # Security invariant
///
/// Always carries a validated [`AuthorizationDetailType`], canonical
/// [`ResourceUri`] `locations`, bounded printable common string fields
/// (`actions`, `datatypes`, `identifier`, `privileges`), and a bounded
/// `extensions` map.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct AuthorizationDetail {
    detail_type: AuthorizationDetailType,
    locations: Vec<ResourceUri>,
    actions: Vec<String>,
    datatypes: Vec<String>,
    identifier: Option<String>,
    privileges: Vec<String>,
    extensions: BTreeMap<String, BoundedJsonValue>,
}

impl AuthorizationDetail {
    /// Returns the RFC 9396 `type` identifier.
    #[must_use]
    pub fn detail_type(&self) -> &AuthorizationDetailType {
        &self.detail_type
    }

    /// Returns the validated RFC 9396 `locations` resource URIs.
    #[must_use]
    pub fn locations(&self) -> &[ResourceUri] {
        &self.locations
    }

    /// Returns the validated RFC 9396 `actions` strings.
    #[must_use]
    pub fn actions(&self) -> &[String] {
        &self.actions
    }

    /// Returns the validated RFC 9396 `datatypes` strings.
    #[must_use]
    pub fn datatypes(&self) -> &[String] {
        &self.datatypes
    }

    /// Returns the optional validated RFC 9396 `identifier` string.
    #[must_use]
    pub fn identifier(&self) -> Option<&str> {
        self.identifier.as_deref()
    }

    /// Returns the validated RFC 9396 `privileges` strings.
    #[must_use]
    pub fn privileges(&self) -> &[String] {
        &self.privileges
    }

    /// Returns the bounded API-specific extension members in canonical key
    /// order.
    #[must_use]
    pub fn extensions(&self) -> &BTreeMap<String, BoundedJsonValue> {
        &self.extensions
    }

    /// Reports whether this detail requests permissions strictly within
    /// `granted`.
    ///
    /// # Security invariant
    ///
    /// Requires exact equality on `detail_type`, `identifier`, and
    /// `extensions`, and enforces subset inclusion on every set-valued field
    /// (`locations`, `actions`, `datatypes`, and `privileges`). An empty or
    /// omitted field on `granted` requires the corresponding field on `self`
    /// to remain empty or omitted, so callers cannot inject unconsented
    /// values. Dropping a non-empty field that is present on `granted` returns
    /// `false`.
    #[must_use]
    pub fn is_covered_by(&self, granted: &AuthorizationDetail) -> bool {
        if self.detail_type != granted.detail_type {
            return false;
        }
        if !set_field_subset(&self.locations, &granted.locations) {
            return false;
        }
        if !set_field_subset(&self.actions, &granted.actions) {
            return false;
        }
        if !set_field_subset(&self.datatypes, &granted.datatypes) {
            return false;
        }
        if !set_field_subset(&self.privileges, &granted.privileges) {
            return false;
        }
        if self.identifier != granted.identifier {
            return false;
        }
        self.extensions == granted.extensions
    }

    /// Serializes this detail into a canonical JSON object.
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut map = Map::new();
        map.insert(
            String::from("type"),
            Value::String(self.detail_type.as_str().to_owned()),
        );
        if !self.locations.is_empty() {
            map.insert(
                String::from("locations"),
                Value::Array(
                    self.locations
                        .iter()
                        .map(|loc| Value::String(loc.as_str().to_owned()))
                        .collect(),
                ),
            );
        }
        if !self.actions.is_empty() {
            map.insert(
                String::from("actions"),
                Value::Array(self.actions.iter().cloned().map(Value::String).collect()),
            );
        }
        if !self.datatypes.is_empty() {
            map.insert(
                String::from("datatypes"),
                Value::Array(self.datatypes.iter().cloned().map(Value::String).collect()),
            );
        }
        if let Some(ref id) = self.identifier {
            map.insert(String::from("identifier"), Value::String(id.clone()));
        }
        if !self.privileges.is_empty() {
            map.insert(
                String::from("privileges"),
                Value::Array(self.privileges.iter().cloned().map(Value::String).collect()),
            );
        }
        for (key, val) in &self.extensions {
            map.insert(key.clone(), val.to_json_value());
        }
        Value::Object(map)
    }

    /// Formats deterministic plain-text summary lines for escaped consent
    /// rendering.
    ///
    /// # Security invariant
    ///
    /// Emits plain text with zero HTML markup; HTML adapters escape every
    /// line at their rendering boundary.
    #[must_use]
    pub fn summary_lines(&self) -> Vec<String> {
        let mut lines = Vec::new();
        lines.push(format!("type: {}", self.detail_type.as_str()));
        if !self.locations.is_empty() {
            let joined: Vec<&str> = self.locations.iter().map(ResourceUri::as_str).collect();
            lines.push(format!("locations: {}", joined.join(", ")));
        }
        if !self.actions.is_empty() {
            lines.push(format!("actions: {}", self.actions.join(", ")));
        }
        if !self.datatypes.is_empty() {
            lines.push(format!("datatypes: {}", self.datatypes.join(", ")));
        }
        if let Some(ref id) = self.identifier {
            lines.push(format!("identifier: {id}"));
        }
        if !self.privileges.is_empty() {
            lines.push(format!("privileges: {}", self.privileges.join(", ")));
        }
        for (key, value) in &self.extensions {
            lines.push(format!("{key}: {}", value.to_json_string()));
        }
        lines
    }

    fn from_object(
        obj: &Map<String, Value>,
    ) -> Result<AuthorizationDetail, AuthorizationDetailsError> {
        let raw_type = obj
            .get("type")
            .and_then(Value::as_str)
            .ok_or(AuthorizationDetailsError::MissingType)?;
        let detail_type = AuthorizationDetailType::parse(raw_type)?;

        let mut locations = Vec::new();
        let mut actions = Vec::new();
        let mut datatypes = Vec::new();
        let mut identifier = None;
        let mut privileges = Vec::new();
        let mut extensions = BTreeMap::new();

        for (key, val) in obj {
            match key.as_str() {
                "type" => {}
                "locations" => {
                    let arr = val
                        .as_array()
                        .ok_or(AuthorizationDetailsError::InvalidFieldType)?;
                    if arr.len() > MAX_FIELD_ITEMS {
                        return Err(AuthorizationDetailsError::TooManyFieldItems);
                    }
                    for entry in arr {
                        let raw_uri = entry
                            .as_str()
                            .ok_or(AuthorizationDetailsError::InvalidFieldType)?;
                        let uri = ResourceUri::parse(raw_uri)
                            .map_err(|_| AuthorizationDetailsError::InvalidLocation)?;
                        locations.push(uri);
                    }
                }
                "actions" => {
                    actions = parse_string_array(val)?;
                }
                "datatypes" => {
                    datatypes = parse_string_array(val)?;
                }
                "identifier" => {
                    let raw = val
                        .as_str()
                        .ok_or(AuthorizationDetailsError::InvalidFieldType)?;
                    validate_bounded_string(raw)?;
                    identifier = Some(raw.to_owned());
                }
                "privileges" => {
                    privileges = parse_string_array(val)?;
                }
                other => {
                    if extensions.len() == MAX_EXTENSION_KEYS {
                        return Err(AuthorizationDetailsError::TooManyExtensionKeys);
                    }
                    validate_type_or_key(other)?;
                    let bounded = BoundedJsonValue::from_value(val, 1)?;
                    extensions.insert(other.to_owned(), bounded);
                }
            }
        }

        Ok(AuthorizationDetail {
            detail_type,
            locations,
            actions,
            datatypes,
            identifier,
            privileges,
            extensions,
        })
    }
}

/// Validated non-empty array of RFC 9396 authorization detail objects
/// (`1..=8` entries, at most 4,096 bytes serialized).
///
/// # Security invariant
///
/// Always holds between 1 and [`MAX_AUTHZ_DETAILS_ITEMS`] validated
/// [`AuthorizationDetail`] entries parsed from duplicate-key-free JSON.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
pub struct AuthorizationDetails {
    items: Vec<AuthorizationDetail>,
}

impl AuthorizationDetails {
    /// Parses a JSON-encoded RFC 9396 `authorization_details` parameter.
    ///
    /// # Security invariant
    ///
    /// Enforces [`MAX_AUTHZ_DETAILS_BYTES`] before deserializing, rejects
    /// duplicate JSON object keys at every nesting depth, enforces
    /// `1..=MAX_AUTHZ_DETAILS_ITEMS` objects, validates every common field and
    /// bounded extension value, and carries zero raw input bytes on failure.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuthorizationDetailsError`] when the input exceeds size
    /// limits, is malformed JSON, carries duplicate keys, is empty, or fails
    /// any field or nesting bound.
    pub fn parse_json(raw: &str) -> Result<AuthorizationDetails, AuthorizationDetailsError> {
        if raw.is_empty() {
            return Err(AuthorizationDetailsError::Empty);
        }
        if raw.len() > MAX_AUTHZ_DETAILS_BYTES {
            return Err(AuthorizationDetailsError::TooLarge);
        }
        let value =
            parse_unique_json_value(raw.as_bytes(), MAX_JSON_DEPTH + 2).map_err(
                |err| match err {
                    StrictJsonError::DuplicateKey => AuthorizationDetailsError::DuplicateKey,
                    StrictJsonError::TooDeep => AuthorizationDetailsError::TooDeep,
                    StrictJsonError::Malformed => AuthorizationDetailsError::MalformedJson,
                },
            )?;
        AuthorizationDetails::from_json_value(&value)
    }

    /// Validates an already-parsed duplicate-key-free JSON value as
    /// [`AuthorizationDetails`].
    ///
    /// # Security invariant
    ///
    /// Enforces all structural, count, string, location, extension, and
    /// serialized byte-length ceilings identical to
    /// [`AuthorizationDetails::parse_json`].
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuthorizationDetailsError`] when `value` is not a bounded
    /// non-empty array of valid authorization detail objects.
    pub fn from_json_value(
        value: &Value,
    ) -> Result<AuthorizationDetails, AuthorizationDetailsError> {
        let array = value
            .as_array()
            .ok_or(AuthorizationDetailsError::MalformedJson)?;
        if array.is_empty() {
            return Err(AuthorizationDetailsError::Empty);
        }
        if array.len() > MAX_AUTHZ_DETAILS_ITEMS {
            return Err(AuthorizationDetailsError::TooManyItems);
        }
        let mut items = Vec::with_capacity(array.len());
        for entry in array {
            let obj = entry
                .as_object()
                .ok_or(AuthorizationDetailsError::MalformedJson)?;
            items.push(AuthorizationDetail::from_object(obj)?);
        }
        let details = AuthorizationDetails { items };
        if details.to_json_string().len() > MAX_AUTHZ_DETAILS_BYTES {
            return Err(AuthorizationDetailsError::TooLarge);
        }
        Ok(details)
    }

    /// Returns the validated authorization detail entries in order.
    #[must_use]
    pub fn items(&self) -> &[AuthorizationDetail] {
        &self.items
    }

    /// Returns the number of authorization detail entries (`1..=8`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.items.len()
    }

    /// Reports whether this value holds zero entries (always `false`).
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }

    /// Validates every entry against a client's allowlisted
    /// [`AuthorizationDetailType`] list and permitted [`Audience`].
    ///
    /// # Security invariant
    ///
    /// Fails closed whenever `allowed_types` is empty, whenever any entry
    /// names a `type` outside `allowed_types`, or whenever any entry names a
    /// `location` outside `allowed_audience`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuthorizationDetailsError::DisallowedType`] or
    /// [`AuthorizationDetailsError::UnauthorizedLocation`] on policy refusal.
    pub fn validate_for_client(
        &self,
        allowed_types: &[AuthorizationDetailType],
        allowed_audience: &Audience,
    ) -> Result<(), AuthorizationDetailsError> {
        for detail in &self.items {
            if !allowed_types.contains(&detail.detail_type) {
                return Err(AuthorizationDetailsError::DisallowedType);
            }
            for location in &detail.locations {
                if !allowed_audience.contains_resource(location) {
                    return Err(AuthorizationDetailsError::UnauthorizedLocation);
                }
            }
        }
        Ok(())
    }

    /// Validates that every `location` across all entries belongs to
    /// `effective_audience`.
    ///
    /// # Error Conditions
    ///
    /// Returns [`AuthorizationDetailsError::UnauthorizedLocation`] when any
    /// `location` lies outside `effective_audience`.
    pub fn validate_locations_against(
        &self,
        effective_audience: &Audience,
    ) -> Result<(), AuthorizationDetailsError> {
        for detail in &self.items {
            for location in &detail.locations {
                if !effective_audience.contains_resource(location) {
                    return Err(AuthorizationDetailsError::UnauthorizedLocation);
                }
            }
        }
        Ok(())
    }

    /// Reports whether every entry in `self` is covered by at least one entry
    /// in `granted` per RFC 9396 section 6.1 deterministic downscoping.
    ///
    /// # Security invariant
    ///
    /// Enforces exact `type`, `identifier`, and `extensions` equality and
    /// subset inclusion on every common array field (`locations`, `actions`,
    /// `datatypes`, and `privileges`). Empty or omitted fields on `granted`
    /// never act as wildcards and reject any injected values on `self`.
    #[must_use]
    pub fn is_subset_of(&self, granted: &AuthorizationDetails) -> bool {
        self.items
            .iter()
            .all(|req| granted.items.iter().any(|g| req.is_covered_by(g)))
    }

    /// Serializes this value into a canonical JSON array [`serde_json::Value`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        Value::Array(
            self.items
                .iter()
                .map(AuthorizationDetail::to_json_value)
                .collect(),
        )
    }

    /// Serializes this value into compact canonical JSON.
    #[must_use]
    pub fn to_json_string(&self) -> String {
        serde_json::to_string(&self.to_json_value())
            .expect("AuthorizationDetails serializes to valid JSON")
    }

    /// Produces deterministic plain-text summary lines for escaped
    /// zero-JavaScript consent page rendering.
    ///
    /// # Security invariant
    ///
    /// Emits plain text without HTML markup; rendering adapters escape every
    /// line at the HTML boundary.
    #[must_use]
    pub fn summary_lines(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (index, item) in self.items.iter().enumerate() {
            if self.items.len() > 1 {
                out.push(format!("request {}:", index + 1));
            }
            out.extend(item.summary_lines());
        }
        out
    }
}

impl Serialize for AuthorizationDetails {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_json_value().serialize(serializer)
    }
}

/// Reason that an RFC 9396 `authorization_details` value was refused.
///
/// # Security invariant
///
/// Carries zero untrusted input bytes so errors never echo attacker text.
#[derive(Clone, Copy, Debug, Hash, PartialEq, Eq, Error)]
pub enum AuthorizationDetailsError {
    /// The input is empty or an empty JSON array.
    #[error("authorization_details is empty")]
    Empty,
    /// The input exceeds [`MAX_AUTHZ_DETAILS_BYTES`].
    #[error("authorization_details exceeds 4096 bytes")]
    TooLarge,
    /// The input is not valid JSON or does not hold an array of objects.
    #[error("authorization_details is not a valid JSON array of objects")]
    MalformedJson,
    /// A JSON object repeated a member name.
    #[error("authorization_details contains a duplicate JSON key")]
    DuplicateKey,
    /// The array holds more than [`MAX_AUTHZ_DETAILS_ITEMS`] objects.
    #[error("authorization_details contains more than 8 items")]
    TooManyItems,
    /// An object omits the required `type` string field.
    #[error("an authorization_details object is missing the required type field")]
    MissingType,
    /// A `type` or extension key is empty, overlong, or outside visible ASCII.
    #[error("an authorization_details type or key is malformed")]
    InvalidTypeOrKey,
    /// A common field has the wrong JSON value type.
    #[error("an authorization_details field has an invalid JSON type")]
    InvalidFieldType,
    /// An array field holds more than [`MAX_FIELD_ITEMS`] entries.
    #[error("an authorization_details array field exceeds 16 items")]
    TooManyFieldItems,
    /// A string value is empty, exceeds [`MAX_STRING_BYTES`], or carries a
    /// control character.
    #[error("an authorization_details string value is malformed or too long")]
    InvalidString,
    /// A `locations` entry is not a valid RFC 8707 resource URI.
    #[error("an authorization_details location is not a valid resource URI")]
    InvalidLocation,
    /// An object holds more than [`MAX_EXTENSION_KEYS`] extension keys.
    #[error("an authorization_details object exceeds 8 extension keys")]
    TooManyExtensionKeys,
    /// An extension value exceeds [`MAX_JSON_DEPTH`] nesting levels.
    #[error("an authorization_details value exceeds the maximum JSON depth")]
    TooDeep,
    /// A `type` value is not permitted by client policy.
    #[error("an authorization_details type is not allowed for this client")]
    DisallowedType,
    /// A `locations` entry is not permitted by the client or target audience.
    #[error("an authorization_details location is outside the authorized audience")]
    UnauthorizedLocation,
}

fn set_field_subset<T: PartialEq>(requested: &[T], granted: &[T]) -> bool {
    if granted.is_empty() {
        return requested.is_empty();
    }
    if requested.is_empty() {
        return false;
    }
    requested.iter().all(|item| granted.contains(item))
}

fn validate_type_or_key(value: &str) -> Result<(), AuthorizationDetailsError> {
    if value.is_empty() || value.len() > MAX_TYPE_BYTES {
        return Err(AuthorizationDetailsError::InvalidTypeOrKey);
    }
    if value.bytes().any(|b| !(0x21..=0x7e).contains(&b)) {
        return Err(AuthorizationDetailsError::InvalidTypeOrKey);
    }
    Ok(())
}

fn validate_bounded_string(value: &str) -> Result<(), AuthorizationDetailsError> {
    if value.is_empty() || value.len() > MAX_STRING_BYTES {
        return Err(AuthorizationDetailsError::InvalidString);
    }
    if value.chars().any(char::is_control) {
        return Err(AuthorizationDetailsError::InvalidString);
    }
    Ok(())
}

fn parse_string_array(val: &Value) -> Result<Vec<String>, AuthorizationDetailsError> {
    let arr = val
        .as_array()
        .ok_or(AuthorizationDetailsError::InvalidFieldType)?;
    if arr.len() > MAX_FIELD_ITEMS {
        return Err(AuthorizationDetailsError::TooManyFieldItems);
    }
    let mut out = Vec::with_capacity(arr.len());
    for entry in arr {
        let s = entry
            .as_str()
            .ok_or(AuthorizationDetailsError::InvalidFieldType)?;
        validate_bounded_string(s)?;
        out.push(s.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_common_fields_and_bounded_extensions_round_trip() {
        let raw = r#"[
            {
                "type": "mcp_tool",
                "locations": ["https://MCP.Example:443/tools"],
                "actions": ["read", "invoke"],
                "datatypes": ["docs"],
                "identifier": "repo-1",
                "privileges": ["member"],
                "tool": "search",
                "limits": {"max_calls": 5}
            }
        ]"#;
        let parsed = AuthorizationDetails::parse_json(raw).expect("valid authorization_details");
        assert_eq!(parsed.len(), 1);
        let item = &parsed.items()[0];
        assert_eq!(item.detail_type().as_str(), "mcp_tool");
        assert_eq!(item.locations()[0].as_str(), "https://mcp.example/tools");
        assert_eq!(item.actions(), &["read", "invoke"]);
        assert_eq!(item.datatypes(), &["docs"]);
        assert_eq!(item.identifier(), Some("repo-1"));
        assert_eq!(item.privileges(), &["member"]);
        assert_eq!(item.extensions().len(), 2);

        let canonical = parsed.to_json_string();
        let reparsed = AuthorizationDetails::parse_json(&canonical).expect("canonical round-trips");
        assert_eq!(parsed, reparsed);

        let lines = parsed.summary_lines();
        assert!(lines.iter().any(|l| l == "type: mcp_tool"));
        assert!(
            lines
                .iter()
                .any(|l| l == "locations: https://mcp.example/tools")
        );
        assert!(lines.iter().any(|l| l == "actions: read, invoke"));
    }

    #[test]
    fn rejects_duplicate_keys_oversize_depth_and_malformed_locations() {
        assert_eq!(
            AuthorizationDetails::parse_json(""),
            Err(AuthorizationDetailsError::Empty)
        );
        assert_eq!(
            AuthorizationDetails::parse_json("[]"),
            Err(AuthorizationDetailsError::Empty)
        );
        assert_eq!(
            AuthorizationDetails::parse_json(r#"[{"type":"a","type":"b"}]"#),
            Err(AuthorizationDetailsError::DuplicateKey)
        );
        assert_eq!(
            AuthorizationDetails::parse_json(r#"[{"type":"a","ext":{"k":1,"k":2}}]"#),
            Err(AuthorizationDetailsError::DuplicateKey)
        );
        assert_eq!(
            AuthorizationDetails::parse_json(r#"[{"type":"a","locations":["not-a-uri"]}]"#),
            Err(AuthorizationDetailsError::InvalidLocation)
        );
        assert_eq!(
            AuthorizationDetails::parse_json(r#"[{"type":"a","ext":{"a":{"b":{"c":{"d":1}}}}}]"#),
            Err(AuthorizationDetailsError::TooDeep)
        );
        let too_large = format!(
            r#"[{{"type":"a","identifier":"{}"}}]"#,
            "x".repeat(MAX_AUTHZ_DETAILS_BYTES)
        );
        assert_eq!(
            AuthorizationDetails::parse_json(&too_large),
            Err(AuthorizationDetailsError::TooLarge)
        );
    }

    #[test]
    fn enforces_client_policy_and_deterministic_downscoping() {
        let granted = AuthorizationDetails::parse_json(
            r#"[{
                "type": "mcp_tool",
                "locations": ["https://mcp.example/tools", "https://mcp.example/files"],
                "actions": ["read", "write"],
                "identifier": "workspace-7",
                "server": "docs"
            }]"#,
        )
        .unwrap();
        let allowed_types = vec![AuthorizationDetailType::parse("mcp_tool").unwrap()];
        let aud =
            Audience::parse(&["https://mcp.example/tools", "https://mcp.example/files"]).unwrap();
        assert!(granted.validate_for_client(&allowed_types, &aud).is_ok());
        assert_eq!(
            granted.validate_for_client(&[], &aud),
            Err(AuthorizationDetailsError::DisallowedType)
        );
        let narrow_aud = Audience::parse(&["https://mcp.example/tools"]).unwrap();
        assert_eq!(
            granted.validate_for_client(&allowed_types, &narrow_aud),
            Err(AuthorizationDetailsError::UnauthorizedLocation)
        );

        let subset = AuthorizationDetails::parse_json(
            r#"[{
                "type": "mcp_tool",
                "locations": ["https://mcp.example/tools"],
                "actions": ["read"],
                "identifier": "workspace-7",
                "server": "docs"
            }]"#,
        )
        .unwrap();
        assert!(subset.is_subset_of(&granted));

        // Broadening action fails.
        let broaden_action = AuthorizationDetails::parse_json(
            r#"[{
                "type": "mcp_tool",
                "locations": ["https://mcp.example/tools"],
                "actions": ["delete"],
                "identifier": "workspace-7",
                "server": "docs"
            }]"#,
        )
        .unwrap();
        assert!(!broaden_action.is_subset_of(&granted));

        // Mutating extension fails.
        let mutate_ext = AuthorizationDetails::parse_json(
            r#"[{
                "type": "mcp_tool",
                "locations": ["https://mcp.example/tools"],
                "actions": ["read"],
                "identifier": "workspace-7",
                "server": "billing"
            }]"#,
        )
        .unwrap();
        assert!(!mutate_ext.is_subset_of(&granted));

        // Dropping restricted field (`actions`) fails.
        let drop_actions = AuthorizationDetails::parse_json(
            r#"[{
                "type": "mcp_tool",
                "locations": ["https://mcp.example/tools"],
                "identifier": "workspace-7",
                "server": "docs"
            }]"#,
        )
        .unwrap();
        assert!(!drop_actions.is_subset_of(&granted));
    }

    #[test]
    fn omitted_or_empty_granted_fields_reject_injected_values() {
        let minimal_granted = AuthorizationDetails::parse_json(r#"[{"type":"mcp_tool"}]"#).unwrap();
        let explicit_empty_granted = AuthorizationDetails::parse_json(
            r#"[{"type":"mcp_tool","locations":[],"actions":[],"datatypes":[],"privileges":[]}]"#,
        )
        .unwrap();

        // Identical minimal forms remain covered by each other.
        assert!(minimal_granted.is_subset_of(&minimal_granted));
        assert!(minimal_granted.is_subset_of(&explicit_empty_granted));
        assert!(explicit_empty_granted.is_subset_of(&minimal_granted));

        for injected_json in [
            r#"[{"type":"mcp_tool","actions":["admin"]}]"#,
            r#"[{"type":"mcp_tool","privileges":["superuser"]}]"#,
            r#"[{"type":"mcp_tool","datatypes":["secrets"]}]"#,
            r#"[{"type":"mcp_tool","locations":["https://mcp.example/admin"]}]"#,
            r#"[{"type":"mcp_tool","identifier":"vault-0"}]"#,
        ] {
            let injected = AuthorizationDetails::parse_json(injected_json).unwrap();
            assert!(
                !injected.is_subset_of(&minimal_granted),
                "minimal granted detail must reject injected field in {injected_json}"
            );
            assert!(
                !injected.is_subset_of(&explicit_empty_granted),
                "empty-array granted detail must reject injected field in {injected_json}"
            );
        }
    }

    #[test]
    fn granted_permissions_enforces_non_empty_bound() {
        assert_eq!(
            GrantedPermissions::try_new(Scope::empty(), None),
            Err(EmptyAuthorizationError)
        );
        assert_eq!(
            GrantedPermissions::from_scope(Scope::empty()),
            Err(EmptyAuthorizationError)
        );

        let scope = Scope::parse("openid").unwrap();
        let details =
            AuthorizationDetails::parse_json(r#"[{"type":"mcp_tool","actions":["read"]}]"#)
                .unwrap();

        let scope_only = GrantedPermissions::from_scope(scope.clone()).unwrap();
        assert_eq!(scope_only.scopes(), &scope);
        assert!(scope_only.authorization_details().is_none());

        let with_both = scope_only.with_authorization_details(details.clone());
        assert_eq!(with_both.scopes(), &scope);
        assert_eq!(with_both.authorization_details(), Some(&details));

        let rar_only = GrantedPermissions::from_authorization_details(details.clone());
        assert!(rar_only.scopes().is_empty());
        assert_eq!(rar_only.authorization_details(), Some(&details));
        assert_eq!(
            rar_only.clone().try_with_authorization_details(None),
            Err(EmptyAuthorizationError)
        );

        let (parts_scope, parts_details) = with_both.into_parts();
        assert_eq!(parts_scope, scope);
        assert_eq!(parts_details, Some(details));
    }

    #[test]
    fn bounded_json_value_exposes_borrowed_ref_and_enforces_bounds() {
        let valid = BoundedJsonValue::from_json_value(&serde_json::json!({
            "flag": true,
            "count": 3,
            "tags": ["read"],
            "empty": null
        }))
        .expect("bounded object");
        let BoundedJsonValueRef::Object(map) = valid.as_ref() else {
            panic!("expected object view");
        };
        assert_eq!(map["flag"].as_ref(), BoundedJsonValueRef::Bool(true));
        assert_eq!(map["empty"].as_ref(), BoundedJsonValueRef::Null);
        assert!(matches!(
            map["count"].as_ref(),
            BoundedJsonValueRef::Number(_)
        ));
        let BoundedJsonValueRef::Array(items) = map["tags"].as_ref() else {
            panic!("expected array view");
        };
        assert_eq!(items[0].as_ref(), BoundedJsonValueRef::String("read"));

        let oversized = serde_json::Value::String("a".repeat(MAX_STRING_BYTES + 1));
        assert_eq!(
            BoundedJsonValue::from_json_value(&oversized),
            Err(AuthorizationDetailsError::InvalidString)
        );
    }
}
