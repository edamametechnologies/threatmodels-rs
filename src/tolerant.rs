//! Reading the lists of a published model entry by entry.
//!
//! A client parses a published model as a whole. One list entry it could not
//! read (a value its build does not know, an entry of a newer shape, a
//! pattern its build cannot compile) used to refuse the whole file: the
//! client kept the data it held and took no later publication until it was
//! upgraded. A list read through this module skips such an entry instead, and
//! the parse reports what it skipped ([`SkippedEntry`]): the list, the entry's
//! position or key, what the list does ([`ListClass`]) and a reason that
//! carries none of the entry's content.
//!
//! Only the entries of a list are read this way. A missing list, a list that
//! is not a list, a missing or mistyped field anywhere outside a list entry,
//! and a duplicate key anywhere inside a list entry still refuse the file.
//! So does an unreadable entry of a list that does not opt in: a list whose
//! entries narrow or veto a relief, or that an empty value would leave
//! unrestricted, must not lose one, since that would widen the relief.
//!
//! A list opts in with `#[serde(deserialize_with = "tolerant::relief")]`
//! (or `detection`, `informational`) on its field. A struct of lists that
//! several fields hold, each with its own class, opts in per holder: its
//! list fields carry `deserialize_with = "tolerant::inherit"` and each field
//! that holds it `deserialize_with = "tolerant::relief_fields"` (or
//! `detection_fields`, `informational_fields`). The class reaches the lists
//! of the struct the holder holds directly, never a struct below one of its
//! plain fields; under a holder without one of these the lists stay strict.
//! An entry is read whole: every list inside an entry is strict, whatever
//! its attribute, and an entry with an unreadable part is skipped.
//!
//! Entries are skipped only inside [`parse`] and [`parse_model`]. A plain
//! `serde_json::from_str` of the same type reads every list strictly, as
//! before this module existed: an unreadable entry is an error.

use serde::de::{
    value::BorrowedStrDeserializer, DeserializeOwned, DeserializeSeed, Deserializer, Error as _,
    MapAccess, SeqAccess, Visitor,
};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::Value;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::hash::BuildHasher;
use tracing::warn;

/// What a list does, which decides what skipping one of its entries means.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ListClass {
    /// Every reader uses an entry only to relieve, demote, suppress, trust or
    /// explain, and an empty list relieves nothing. A skipped entry is no
    /// relief: what it would have relieved is graded as if the entry had
    /// never been published.
    Relief,
    /// An entry makes something detected or observed, and no reader takes
    /// it as a veto of a relief or a condition of the evidence floor. A
    /// skipped entry is less detection: the client says so in its coverage.
    Detection,
    /// No reader turns an entry into a finding, a record, a budget or a
    /// grade (a template, a key that names a model). A skipped entry changes
    /// nothing a user is told.
    Informational,
    /// A class a newer build reports and this one does not know (read from
    /// a helper or a status of another version). Counted as detection.
    Unknown,
}

impl ListClass {
    /// Stable name for logs and status reports.
    pub fn as_str(self) -> &'static str {
        match self {
            ListClass::Relief => "relief",
            ListClass::Detection => "detection",
            ListClass::Informational => "informational",
            ListClass::Unknown => "unknown",
        }
    }

    /// The class a skip is reported under where detection coverage is
    /// judged: an unknown class counts as detection.
    pub fn counts_as_detection(self) -> bool {
        matches!(self, ListClass::Detection | ListClass::Unknown)
    }
}

impl Serialize for ListClass {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Read by name, so that a class a newer process sends (the helper's copy
/// of the params, through the coverage snapshot) never fails the record it
/// arrives in: it reads as [`ListClass::Unknown`].
impl<'de> Deserialize<'de> for ListClass {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let name = String::deserialize(deserializer)?;
        Ok(match name.as_str() {
            "relief" => ListClass::Relief,
            "detection" => ListClass::Detection,
            "informational" => ListClass::Informational,
            _ => ListClass::Unknown,
        })
    }
}

/// One entry of a published list that this client could not read, and
/// skipped.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SkippedEntry {
    /// Where the list is in the published file, as a path from its root:
    /// `secret_content_signatures`, `app_self_temp_staging.windows`,
    /// `transcript_stores`.
    pub list: String,
    /// The entry's position in the published list (`3`), or its key in a
    /// published map (`claude_code`).
    pub entry: String,
    pub class: ListClass,
    /// Why the entry was not read, without its content: `missing field
    /// `mode``, `unknown variant, expected one of ...`, `invalid type,
    /// expected a string`, or the reason the list's own check gave.
    pub reason: String,
}

/// How many entries of one list a model's parse skipped.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ListSkipCount {
    /// The published file: `cve-detection-params-db.json`.
    pub model: String,
    /// The list's path in it, as [`SkippedEntry::list`].
    pub list: String,
    pub class: ListClass,
    pub skipped: usize,
}

/// The entries `skipped` counted per list, in list order.
pub fn skip_counts(model: &str, skipped: &[SkippedEntry]) -> Vec<ListSkipCount> {
    let mut counts: BTreeMap<(String, ListClass), usize> = BTreeMap::new();
    for entry in skipped {
        *counts.entry((entry.list.clone(), entry.class)).or_default() += 1;
    }
    counts
        .into_iter()
        .map(|((list, class), skipped)| ListSkipCount {
            model: model.to_string(),
            list,
            class,
            skipped,
        })
        .collect()
}

/// `skipped` on one line: `list[entry] (class): reason; ...`, the first 20.
pub fn describe(skipped: &[SkippedEntry]) -> String {
    const SHOWN: usize = 20;
    let mut text = skipped
        .iter()
        .take(SHOWN)
        .map(|entry| {
            format!(
                "{}[{}] ({}): {}",
                entry.list,
                entry.entry,
                entry.class.as_str(),
                entry.reason
            )
        })
        .collect::<Vec<_>>()
        .join("; ");
    if skipped.len() > SHOWN {
        text.push_str(&format!("; and {} more", skipped.len() - SHOWN));
    }
    text
}

/// Parse `data` as `T`, skipping the unreadable entries of its tolerant
/// lists. Anything else that does not read refuses the whole document, as a
/// plain `serde_json::from_str` would.
pub fn parse<T: DeserializeOwned>(data: &str) -> serde_json::Result<(T, Vec<SkippedEntry>)> {
    let collecting = Collecting::start();
    let parsed = serde_json::from_str::<T>(data);
    let pending = collecting.finish();
    let parsed = parsed?;
    if pending.is_empty() {
        return Ok((parsed, Vec::new()));
    }
    // serde does not tell a field's deserializer the field's name: each list
    // that skipped an entry is found again in the document by its content,
    // walking the document in the order of its text, the order it was read
    // in.
    let document: Node = serde_json::from_str(data)?;
    Ok((parsed, locate(&document, pending)))
}

/// [`parse`] for the published file `model`, with one WARN line when it
/// skipped entries. A model is parsed once per version it receives (at start
/// and when a download with a new signature arrives), so the line comes once
/// per version, not once per read of the model.
pub fn parse_model<T: DeserializeOwned>(
    model: &str,
    data: &str,
) -> anyhow::Result<(T, Vec<SkippedEntry>)> {
    let (parsed, skipped) =
        parse::<T>(data).map_err(|e| anyhow::anyhow!("Failed to parse '{}': {}", model, e))?;
    if !skipped.is_empty() {
        warn!(
            "'{}': skipped {} published list entr{} this client cannot read: {}",
            model,
            skipped.len(),
            if skipped.len() == 1 { "y" } else { "ies" },
            describe(&skipped)
        );
    }
    Ok((parsed, skipped))
}

/// A list or map whose entries can be read one by one.
pub trait TolerantList: Sized {
    /// Read every entry; an unreadable one fails the whole list.
    #[doc(hidden)]
    fn read_strict<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error>;
    /// Read entry by entry inside [`parse`]; strictly outside it.
    #[doc(hidden)]
    fn read_tolerant<'de, D: Deserializer<'de>>(
        deserializer: D,
        class: ListClass,
    ) -> Result<Self, D::Error>;
}

impl<T: DeserializeOwned> TolerantList for Vec<T> {
    fn read_strict<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Vec::<T>::deserialize(deserializer)
    }

    fn read_tolerant<'de, D: Deserializer<'de>>(
        deserializer: D,
        class: ListClass,
    ) -> Result<Self, D::Error> {
        read_checked(deserializer, class, |_: &T| Ok(()))
    }
}

impl<V: DeserializeOwned> TolerantList for BTreeMap<String, V> {
    fn read_strict<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        BTreeMap::<String, V>::deserialize(deserializer)
    }

    fn read_tolerant<'de, D: Deserializer<'de>>(
        deserializer: D,
        class: ListClass,
    ) -> Result<Self, D::Error> {
        if !collecting() {
            return Self::read_strict(deserializer);
        }
        read_map_entries(deserializer, class)
    }
}

impl<V: DeserializeOwned, S: BuildHasher + Default> TolerantList for HashMap<String, V, S> {
    fn read_strict<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        HashMap::<String, V, S>::deserialize(deserializer)
    }

    fn read_tolerant<'de, D: Deserializer<'de>>(
        deserializer: D,
        class: ListClass,
    ) -> Result<Self, D::Error> {
        if !collecting() {
            return Self::read_strict(deserializer);
        }
        read_map_entries(deserializer, class)
    }
}

/// `deserialize_with` for a list or map whose entries relieve something.
pub fn relief<'de, D: Deserializer<'de>, L: TolerantList>(deserializer: D) -> Result<L, D::Error> {
    L::read_tolerant(deserializer, ListClass::Relief)
}

/// `deserialize_with` for a list or map whose entries detect something.
pub fn detection<'de, D: Deserializer<'de>, L: TolerantList>(
    deserializer: D,
) -> Result<L, D::Error> {
    L::read_tolerant(deserializer, ListClass::Detection)
}

/// `deserialize_with` for a list or map whose entries change no finding.
pub fn informational<'de, D: Deserializer<'de>, L: TolerantList>(
    deserializer: D,
) -> Result<L, D::Error> {
    L::read_tolerant(deserializer, ListClass::Informational)
}

/// `deserialize_with` for a list of a struct several fields hold: it takes
/// the class its holder gives ([`relief_fields`], [`detection_fields`],
/// [`informational_fields`]), and is strict under a holder that gives none.
pub fn inherit<'de, D: Deserializer<'de>, L: TolerantList>(deserializer: D) -> Result<L, D::Error> {
    match INHERITED.with(Cell::get) {
        Some(class) => L::read_tolerant(deserializer, class),
        None => L::read_strict(deserializer),
    }
}

/// `deserialize_with` for a field holding a struct whose lists
/// [`inherit`]: they are relief lists here.
pub fn relief_fields<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<T, D::Error> {
    read_held(deserializer, ListClass::Relief)
}

/// As [`relief_fields`], for detection lists.
pub fn detection_fields<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<T, D::Error> {
    read_held(deserializer, ListClass::Detection)
}

/// As [`relief_fields`], for informational lists.
pub fn informational_fields<'de, D: Deserializer<'de>, T: DeserializeOwned>(
    deserializer: D,
) -> Result<T, D::Error> {
    read_held(deserializer, ListClass::Informational)
}

/// The struct a holder field holds, with `class` given to its own
/// [`inherit`] lists. Inside [`parse`] the struct is read from its value
/// through [`HeldStruct`], which gives the class only to the struct's direct
/// fields: a plain field that holds another struct is read with no class, so
/// that struct's lists stay strict.
fn read_held<'de, D, T>(deserializer: D, class: ListClass) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
{
    if !collecting() {
        return T::deserialize(deserializer);
    }
    let value = NoDuplicateKeys::deserialize(deserializer)?.0;
    with_inherited(class, || T::deserialize(HeldStruct(&value))).map_err(D::Error::custom)
}

/// Read a list entry by entry, each entry also passing `check` (a pattern
/// that must compile, a value that must parse). Inside [`parse`] an entry
/// that does not read or does not pass is skipped with the reason `check`
/// gave, which must not quote the entry. Outside it the first such entry
/// fails the list, as a plain parse does. Inside it as outside, a duplicate
/// key anywhere in an entry refuses the whole document.
pub fn read_checked<'de, D, T, C>(
    deserializer: D,
    class: ListClass,
    check: C,
) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned,
    C: Fn(&T) -> Result<(), String>,
{
    if !collecting() {
        let list = Vec::<T>::deserialize(deserializer)?;
        for (index, entry) in list.iter().enumerate() {
            check(entry).map_err(|reason| D::Error::custom(format!("entry {index}: {reason}")))?;
        }
        return Ok(list);
    }
    let raw: Vec<Value> = Vec::<NoDuplicateKeys>::deserialize(deserializer)?
        .into_iter()
        .map(|entry| entry.0)
        .collect();
    let mut kept = Vec::with_capacity(raw.len());
    let mut skipped = Vec::new();
    for (index, value) in raw.iter().enumerate() {
        match read_entry::<T>(value, &check) {
            Ok(entry) => kept.push(entry),
            Err(reason) => skipped.push((index.to_string(), reason)),
        }
    }
    if !skipped.is_empty() {
        push_pending(PendingList {
            class,
            container: Value::Array(raw),
            entries: skipped,
        });
    }
    Ok(kept)
}

/// A map read entry by entry. Its own keys are read as a plain map reads
/// them (a repeated key keeps the last value); a duplicate key inside a
/// value refuses the document.
fn read_map_entries<'de, D, V, M>(deserializer: D, class: ListClass) -> Result<M, D::Error>
where
    D: Deserializer<'de>,
    V: DeserializeOwned,
    M: FromIterator<(String, V)>,
{
    let raw = deserializer.deserialize_map(MapOfEntriesVisitor)?;
    let mut kept = Vec::with_capacity(raw.len());
    let mut skipped = Vec::new();
    for (key, value) in raw.iter() {
        match read_entry::<V>(value, &|_: &V| Ok(())) {
            Ok(entry) => kept.push((key.clone(), entry)),
            Err(reason) => skipped.push((key.clone(), reason)),
        }
    }
    if !skipped.is_empty() {
        push_pending(PendingList {
            class,
            container: Value::Object(raw),
            entries: skipped,
        });
    }
    Ok(kept.into_iter().collect())
}

/// One entry, read whole: with no parse collecting and no class inherited
/// while it is read, every list inside it is strict, whatever its
/// attribute, so one unreadable part skips the entry and nothing inside it
/// is recorded on its own.
fn read_entry<T: DeserializeOwned>(
    value: &Value,
    check: &dyn Fn(&T) -> Result<(), String>,
) -> Result<T, String> {
    let read = {
        let _suspended = Suspended::start();
        T::deserialize(value)
    };
    match read {
        Ok(entry) => check(&entry).map(|()| entry),
        Err(e) => Err(reason_of(&e)),
    }
}

/// A serde error as a reason that names the schema, never the entry's
/// content: the field a missing-field error names is the schema's; the value
/// an invalid-type or unknown-variant error quotes is the entry's, and it
/// comes before the last `, expected `, which only the schema's description
/// follows.
fn reason_of(error: &serde_json::Error) -> String {
    let message = error.to_string();
    if message.starts_with("missing field `") {
        return message;
    }
    for kind in [
        "unknown variant",
        "invalid type",
        "invalid value",
        "invalid length",
        "unknown field",
    ] {
        if message.starts_with(kind) {
            return match message.rsplit_once(", expected ") {
                Some((_, expected)) => format!("{kind}, expected {expected}"),
                None => kind.to_string(),
            };
        }
    }
    "unreadable entry".to_string()
}

/// A list that skipped entries, before its path is known.
struct PendingList {
    class: ListClass,
    /// The list or map as published, to find it in the document.
    container: Value,
    /// (position or key, reason).
    entries: Vec<(String, String)>,
}

thread_local! {
    /// The lists that skipped entries in the parse running on this thread;
    /// `None` outside [`parse`], and while an entry is read, where every list
    /// is strict.
    static PENDING: RefCell<Option<Vec<PendingList>>> = const { RefCell::new(None) };
    /// The class the holder of the struct being read gives its
    /// [`inherit`] lists.
    static INHERITED: Cell<Option<ListClass>> = const { Cell::new(None) };
}

fn collecting() -> bool {
    PENDING.with(|p| p.borrow().is_some())
}

fn push_pending(list: PendingList) {
    PENDING.with(|p| {
        if let Some(pending) = p.borrow_mut().as_mut() {
            pending.push(list);
        }
    });
}

fn with_inherited<R>(class: ListClass, read: impl FnOnce() -> R) -> R {
    let previous = INHERITED.with(|c| c.replace(Some(class)));
    let result = read();
    INHERITED.with(|c| c.set(previous));
    result
}

fn with_inherited_none<R>(read: impl FnOnce() -> R) -> R {
    let previous = INHERITED.with(|c| c.replace(None));
    let result = read();
    INHERITED.with(|c| c.set(previous));
    result
}

/// The collection of one [`parse`]: installed for its duration, the state of
/// an enclosing one restored after it (a parse inside a parse, a panic). A
/// parse starts with no class inherited, whatever its caller was reading.
struct Collecting {
    previous: Option<Option<Vec<PendingList>>>,
    previous_inherited: Option<ListClass>,
}

impl Collecting {
    fn start() -> Self {
        let previous = PENDING.with(|p| p.replace(Some(Vec::new())));
        let previous_inherited = INHERITED.with(|c| c.replace(None));
        Self {
            previous: Some(previous),
            previous_inherited,
        }
    }

    fn finish(mut self) -> Vec<PendingList> {
        let previous = self.previous.take().unwrap_or(None);
        PENDING.with(|p| p.replace(previous)).unwrap_or_default()
    }
}

impl Drop for Collecting {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            PENDING.with(|p| p.replace(previous));
        }
        INHERITED.with(|c| c.set(self.previous_inherited));
    }
}

/// No collection and no inherited class while an entry is read; both are
/// restored after it, also on a panic.
struct Suspended {
    pending: Option<Option<Vec<PendingList>>>,
    inherited: Option<ListClass>,
}

impl Suspended {
    fn start() -> Self {
        Self {
            pending: Some(PENDING.with(|p| p.replace(None))),
            inherited: INHERITED.with(|c| c.replace(None)),
        }
    }
}

impl Drop for Suspended {
    fn drop(&mut self) {
        if let Some(pending) = self.pending.take() {
            PENDING.with(|p| p.replace(pending));
        }
        INHERITED.with(|c| c.set(self.inherited));
    }
}

/// A JSON value read so that a key repeated in any object of it is an error
/// (`duplicate field`), as it is for a struct a plain parse reads. A
/// `serde_json::Value` keeps the last of the repeated keys.
struct NoDuplicateKeys(Value);

impl<'de> Deserialize<'de> for NoDuplicateKeys {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer
            .deserialize_any(NoDuplicateKeysVisitor)
            .map(NoDuplicateKeys)
    }
}

struct NoDuplicateKeysVisitor;

impl<'de> Visitor<'de> for NoDuplicateKeysVisitor {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Value, E> {
        Ok(Value::from(v))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, v: &str) -> Result<Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Value, E> {
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        NoDuplicateKeys::deserialize(deserializer).map(|v| v.0)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<NoDuplicateKeys>()? {
            items.push(item.0);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(A::Error::custom(format_args!("duplicate field `{key}`")));
            }
            let value = map.next_value::<NoDuplicateKeys>()?;
            object.insert(key, value.0);
        }
        Ok(Value::Object(object))
    }
}

/// The entries of a tolerant map: its own keys as a plain map reads them
/// (the last of a repeated key), each value read with [`NoDuplicateKeys`].
struct MapOfEntriesVisitor;

impl<'de> Visitor<'de> for MapOfEntriesVisitor {
    type Value = serde_json::Map<String, Value>;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a map")
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
        let mut object = serde_json::Map::new();
        while let Some((key, value)) = map.next_entry::<String, NoDuplicateKeys>()? {
            object.insert(key, value.0);
        }
        Ok(object)
    }
}

/// The struct a holder holds, read from its value: its fields are read
/// through [`DirectField`].
struct HeldStruct<'a>(&'a Value);

impl<'de> Deserializer<'de> for HeldStruct<'de> {
    type Error = serde_json::Error;

    fn deserialize_any<V: Visitor<'de>>(self, visitor: V) -> Result<V::Value, Self::Error> {
        match self.0 {
            Value::Object(fields) => visitor.visit_map(HeldFields {
                fields: fields.iter(),
                value: None,
            }),
            other => other.deserialize_any(visitor),
        }
    }

    serde::forward_to_deserialize_any! {
        bool i8 i16 i32 i64 i128 u8 u16 u32 u64 u128 f32 f64 char str string
        bytes byte_buf option unit unit_struct newtype_struct seq tuple
        tuple_struct map struct enum identifier ignored_any
    }
}

struct HeldFields<'a> {
    fields: serde_json::map::Iter<'a>,
    value: Option<&'a Value>,
}

impl<'a> MapAccess<'a> for HeldFields<'a> {
    type Error = serde_json::Error;

    fn next_key_seed<K: DeserializeSeed<'a>>(
        &mut self,
        seed: K,
    ) -> Result<Option<K::Value>, Self::Error> {
        match self.fields.next() {
            Some((key, value)) => {
                self.value = Some(value);
                seed.deserialize(BorrowedStrDeserializer::<serde_json::Error>::new(key))
                    .map(Some)
            }
            None => Ok(None),
        }
    }

    fn next_value_seed<V: DeserializeSeed<'a>>(
        &mut self,
        seed: V,
    ) -> Result<V::Value, Self::Error> {
        match self.value.take() {
            Some(value) => seed.deserialize(DirectField(value)),
            None => Err(serde_json::Error::custom("a value without its key")),
        }
    }
}

/// A direct field of a held struct. A list or a scalar is read with the
/// holder's class in force (an [`inherit`] list takes it); an object, a
/// struct below a plain field, is read with no class, so its lists are
/// strict.
struct DirectField<'a>(&'a Value);

macro_rules! direct_field_methods {
    ($($method:ident($($arg:ident: $ty:ty),*)),* $(,)?) => {
        $(
            fn $method<V: Visitor<'a>>(
                self,
                $($arg: $ty,)*
                visitor: V,
            ) -> Result<V::Value, Self::Error> {
                let value = self.0;
                if value.is_object() {
                    with_inherited_none(|| value.$method($($arg,)* visitor))
                } else {
                    value.$method($($arg,)* visitor)
                }
            }
        )*
    };
}

impl<'a> Deserializer<'a> for DirectField<'a> {
    type Error = serde_json::Error;

    direct_field_methods! {
        deserialize_any(),
        deserialize_bool(),
        deserialize_i8(),
        deserialize_i16(),
        deserialize_i32(),
        deserialize_i64(),
        deserialize_i128(),
        deserialize_u8(),
        deserialize_u16(),
        deserialize_u32(),
        deserialize_u64(),
        deserialize_u128(),
        deserialize_f32(),
        deserialize_f64(),
        deserialize_char(),
        deserialize_str(),
        deserialize_string(),
        deserialize_bytes(),
        deserialize_byte_buf(),
        deserialize_option(),
        deserialize_unit(),
        deserialize_unit_struct(name: &'static str),
        deserialize_newtype_struct(name: &'static str),
        deserialize_seq(),
        deserialize_tuple(len: usize),
        deserialize_tuple_struct(name: &'static str, len: usize),
        deserialize_map(),
        deserialize_struct(name: &'static str, fields: &'static [&'static str]),
        deserialize_enum(name: &'static str, variants: &'static [&'static str]),
        deserialize_identifier(),
        deserialize_ignored_any(),
    }
}

/// A JSON document with its objects' keys in the order of the text (a
/// `serde_json::Value` without the `preserve_order` feature sorts them).
enum Node {
    Scalar(Value),
    Array(Vec<Node>),
    Object(Vec<(String, Node)>),
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        deserializer.deserialize_any(NodeVisitor)
    }
}

struct NodeVisitor;

impl<'de> Visitor<'de> for NodeVisitor {
    type Value = Node;

    fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
        f.write_str("a JSON value")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Node, E> {
        Ok(Node::Scalar(Value::Bool(v)))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Node, E> {
        Ok(Node::Scalar(Value::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Node, E> {
        Ok(Node::Scalar(Value::from(v)))
    }

    fn visit_f64<E>(self, v: f64) -> Result<Node, E> {
        Ok(Node::Scalar(
            serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number),
        ))
    }

    fn visit_str<E>(self, v: &str) -> Result<Node, E> {
        Ok(Node::Scalar(Value::String(v.to_owned())))
    }

    fn visit_string<E>(self, v: String) -> Result<Node, E> {
        Ok(Node::Scalar(Value::String(v)))
    }

    fn visit_none<E>(self) -> Result<Node, E> {
        Ok(Node::Scalar(Value::Null))
    }

    fn visit_unit<E>(self) -> Result<Node, E> {
        Ok(Node::Scalar(Value::Null))
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Node, D::Error> {
        Node::deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Node, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element::<Node>()? {
            items.push(item);
        }
        Ok(Node::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Node, A::Error> {
        let mut fields = Vec::new();
        while let Some((key, value)) = map.next_entry::<String, Node>()? {
            fields.push((key, value));
        }
        Ok(Node::Object(fields))
    }
}

impl Node {
    fn is_container(&self) -> bool {
        !matches!(self, Node::Scalar(_))
    }

    /// The same JSON as `value`. A key repeated in an object of the text
    /// counts once, with its last value, as a parse reads it.
    fn equals(&self, value: &Value) -> bool {
        match (self, value) {
            (Node::Scalar(scalar), _) => scalar == value,
            (Node::Array(items), Value::Array(values)) => {
                items.len() == values.len()
                    && items
                        .iter()
                        .zip(values)
                        .all(|(item, value)| item.equals(value))
            }
            (Node::Object(fields), Value::Object(values)) => {
                let mut last: BTreeMap<&str, &Node> = BTreeMap::new();
                for (key, node) in fields {
                    last.insert(key.as_str(), node);
                }
                last.len() == values.len()
                    && values
                        .iter()
                        .all(|(key, value)| last.get(key.as_str()).is_some_and(|n| n.equals(value)))
            }
            _ => false,
        }
    }
}

/// Name each pending list by the path of the container in `document` that
/// holds the same value, taking each container once. Containers are walked
/// in the order of the text, which is the order the parse read the lists
/// in: two lists with the same content get their own paths.
fn locate(document: &Node, pending: Vec<PendingList>) -> Vec<SkippedEntry> {
    let mut containers: Vec<(String, &Node)> = Vec::new();
    collect_containers(document, "", &mut containers);
    let mut taken = vec![false; containers.len()];
    let mut located = Vec::new();
    for list in pending {
        let found = containers
            .iter()
            .enumerate()
            .find(|(index, (_, node))| !taken[*index] && node.equals(&list.container));
        let path = match found {
            Some((index, (path, _))) => {
                taken[index] = true;
                path.clone()
            }
            None => "(not located)".to_string(),
        };
        for (entry, reason) in list.entries {
            located.push(SkippedEntry {
                list: path.clone(),
                entry,
                class: list.class,
                reason,
            });
        }
    }
    located
}

/// Every array and object below `node` with its path, parents first, in
/// the order of the text.
fn collect_containers<'a>(node: &'a Node, path: &str, out: &mut Vec<(String, &'a Node)>) {
    match node {
        Node::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                if item.is_container() {
                    let child = format!("{path}[{index}]");
                    out.push((child.clone(), item));
                    collect_containers(item, &child, out);
                }
            }
        }
        Node::Object(fields) => {
            for (key, item) in fields {
                if item.is_container() {
                    let child = child_path(path, key);
                    out.push((child.clone(), item));
                    collect_containers(item, &child, out);
                }
            }
        }
        Node::Scalar(_) => {}
    }
}

fn child_path(parent: &str, key: &str) -> String {
    let plain = !key.is_empty()
        && key
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-');
    match (parent.is_empty(), plain) {
        (true, true) => key.to_string(),
        (false, true) => format!("{parent}.{key}"),
        (_, false) => format!(
            "{parent}[{}]",
            serde_json::to_string(key).unwrap_or_else(|_| "\"?\"".to_string())
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "snake_case")]
    enum Mode {
        Off,
        Alert,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Signature {
        label: String,
        mode: Mode,
        ports: Vec<u16>,
    }

    #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
    struct PlatformLists {
        #[serde(deserialize_with = "crate::tolerant::inherit")]
        macos: Vec<String>,
        #[serde(deserialize_with = "crate::tolerant::inherit")]
        windows: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Model {
        date: String,
        #[serde(deserialize_with = "crate::tolerant::detection")]
        signatures: Vec<Signature>,
        #[serde(deserialize_with = "crate::tolerant::relief")]
        trusted: Vec<String>,
        #[serde(deserialize_with = "crate::tolerant::relief")]
        services: BTreeMap<String, Signature>,
        #[serde(deserialize_with = "crate::tolerant::informational")]
        notes: HashMap<String, Vec<String>>,
        /// A guard: no attribute, strict.
        excludes: Vec<String>,
        #[serde(deserialize_with = "crate::tolerant::relief_fields")]
        relieved: PlatformLists,
        #[serde(deserialize_with = "crate::tolerant::detection_fields")]
        detected: PlatformLists,
        /// Held without a class: its lists stay strict.
        guarded: PlatformLists,
        #[serde(deserialize_with = "checked_ranges")]
        ranges: Vec<String>,
    }

    fn checked_ranges<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<String>, D::Error> {
        read_checked(deserializer, ListClass::Relief, |range: &String| {
            if range.contains('/') {
                Ok(())
            } else {
                Err("not a range".to_string())
            }
        })
    }

    fn sig(label: &str) -> serde_json::Value {
        json!({"label": label, "mode": "alert", "ports": [443]})
    }

    fn document() -> serde_json::Value {
        json!({
            "date": "2026-11-25",
            "signatures": [sig("ssh"), sig("aws"), sig("kube")],
            "trusted": ["a", "b"],
            "services": {"aws": sig("aws"), "gcp": sig("gcp")},
            "notes": {"one": ["x"], "two": ["y"]},
            "excludes": ["/usr/local/"],
            "relieved": {"macos": ["m1"], "windows": ["w1"]},
            "detected": {"macos": ["d1"], "windows": ["d2"]},
            "guarded": {"macos": ["g1"], "windows": ["g2"]},
            "ranges": ["10.0.0.0/8", "192.0.0.0/29"],
        })
    }

    fn parse_value(value: &serde_json::Value) -> serde_json::Result<(Model, Vec<SkippedEntry>)> {
        parse::<Model>(&value.to_string())
    }

    #[test]
    fn a_readable_document_skips_nothing_and_matches_a_plain_parse() {
        let (parsed, skipped) = parse_value(&document()).expect("parses");
        assert!(skipped.is_empty());
        let plain: Model = serde_json::from_value(document()).expect("plain parse");
        assert_eq!(parsed, plain);
    }

    #[test]
    fn an_unknown_variant_skips_its_entry_and_keeps_the_others() {
        let mut doc = document();
        doc["signatures"][1]["mode"] = json!("block");
        let (parsed, skipped) = parse_value(&doc).expect("parses");
        let labels: Vec<&str> = parsed.signatures.iter().map(|s| s.label.as_str()).collect();
        assert_eq!(labels, ["ssh", "kube"]);
        assert_eq!(
            skipped,
            vec![SkippedEntry {
                list: "signatures".to_string(),
                entry: "1".to_string(),
                class: ListClass::Detection,
                reason: "unknown variant, expected `off` or `alert`".to_string(),
            }]
        );
        // The same document refuses a plain parse.
        assert!(serde_json::from_value::<Model>(doc).is_err());
    }

    #[test]
    fn a_missing_or_mistyped_field_inside_an_entry_skips_the_entry() {
        let mut doc = document();
        doc["signatures"][0]
            .as_object_mut()
            .expect("an object")
            .remove("mode");
        doc["signatures"][2]["ports"] = json!([70000]);
        let (parsed, skipped) = parse_value(&doc).expect("parses");
        assert_eq!(parsed.signatures.len(), 1);
        assert_eq!(parsed.signatures[0].label, "aws");
        let reasons: Vec<(&str, &str)> = skipped
            .iter()
            .map(|s| (s.entry.as_str(), s.reason.as_str()))
            .collect();
        assert_eq!(
            reasons,
            [
                ("0", "missing field `mode`"),
                ("2", "invalid value, expected u16")
            ]
        );
    }

    #[test]
    fn a_reason_never_quotes_the_entry() {
        let mut doc = document();
        doc["trusted"][1] = json!({"secret-looking": "s3cr3t-value"});
        doc["signatures"][0]["mode"] = json!("s3cr3t-mode");
        let (_, skipped) = parse_value(&doc).expect("parses");
        assert_eq!(skipped.len(), 2);
        for entry in &skipped {
            assert!(!entry.reason.contains("s3cr3t"), "{entry:?}");
        }
        assert!(!describe(&skipped).contains("s3cr3t"));

        // Content that itself holds the text serde puts before the schema's
        // description.
        let mut doc = document();
        doc["signatures"][0]["ports"] = json!(["x, expected s3cr3t-content"]);
        doc["signatures"][1]["mode"] = json!("y, expected s3cr3t-variant");
        let (_, skipped) = parse_value(&doc).expect("parses");
        let reasons: Vec<&str> = skipped.iter().map(|s| s.reason.as_str()).collect();
        assert_eq!(
            reasons,
            [
                "invalid type, expected u16",
                "unknown variant, expected `off` or `alert`"
            ]
        );
    }

    #[test]
    fn a_map_skips_by_key() {
        let mut doc = document();
        doc["services"]["gcp"]["mode"] = json!("block");
        doc["notes"]["two"] = json!([1]);
        let (parsed, skipped) = parse_value(&doc).expect("parses");
        assert_eq!(parsed.services.keys().collect::<Vec<_>>(), ["aws"]);
        assert_eq!(parsed.notes.len(), 1);
        let mut found: Vec<(String, String, ListClass)> = skipped
            .into_iter()
            .map(|s| (s.list, s.entry, s.class))
            .collect();
        found.sort();
        assert_eq!(
            found,
            [
                (
                    "notes".to_string(),
                    "two".to_string(),
                    ListClass::Informational
                ),
                ("services".to_string(), "gcp".to_string(), ListClass::Relief),
            ]
        );
    }

    #[test]
    fn a_guard_list_refuses_the_document() {
        let mut doc = document();
        doc["excludes"][0] = json!(7);
        assert!(parse_value(&doc).is_err());
    }

    #[test]
    fn a_struct_of_lists_takes_its_holders_class_and_is_strict_without_one() {
        let mut doc = document();
        doc["relieved"]["windows"][0] = json!(1);
        doc["detected"]["macos"][0] = json!(2);
        let (parsed, skipped) = parse_value(&doc).expect("parses");
        assert!(parsed.relieved.windows.is_empty());
        assert_eq!(parsed.relieved.macos, ["m1"]);
        assert!(parsed.detected.macos.is_empty());
        let mut found: Vec<(String, ListClass)> =
            skipped.into_iter().map(|s| (s.list, s.class)).collect();
        found.sort();
        assert_eq!(
            found,
            [
                ("detected.macos".to_string(), ListClass::Detection),
                ("relieved.windows".to_string(), ListClass::Relief),
            ]
        );

        let mut guarded = document();
        guarded["guarded"]["macos"][0] = json!(3);
        assert!(parse_value(&guarded).is_err());
    }

    #[test]
    fn a_check_skips_an_entry_inside_parse_and_refuses_it_outside() {
        let mut doc = document();
        doc["ranges"][0] = json!("10.0.0.0");
        let (parsed, skipped) = parse_value(&doc).expect("parses");
        assert_eq!(parsed.ranges, ["192.0.0.0/29"]);
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].list, "ranges");
        assert_eq!(skipped[0].entry, "0");
        assert_eq!(skipped[0].reason, "not a range");
        let plain = serde_json::from_value::<Model>(doc).expect_err("strict outside parse");
        assert!(plain.to_string().contains("not a range"), "{plain}");
    }

    #[test]
    fn a_missing_list_or_field_refuses_the_document() {
        for field in ["signatures", "trusted", "services", "date", "relieved"] {
            let mut doc = document();
            doc.as_object_mut().expect("an object").remove(field);
            assert!(parse_value(&doc).is_err(), "missing {field} must refuse");
        }
        let mut doc = document();
        doc["relieved"]
            .as_object_mut()
            .expect("an object")
            .remove("macos");
        assert!(parse_value(&doc).is_err(), "a missing inner list refuses");
        let mut doc = document();
        doc["trusted"] = json!("a");
        assert!(
            parse_value(&doc).is_err(),
            "a list that is not a list refuses"
        );
    }

    #[test]
    fn outside_parse_every_list_is_strict() {
        let mut doc = document();
        doc["trusted"][0] = json!(1);
        assert!(serde_json::from_value::<Model>(doc.clone()).is_err());
        assert!(serde_json::from_str::<Model>(&doc.to_string()).is_err());
        // And the collection a parse installs is gone after it.
        let _ = parse_value(&document());
        assert!(serde_json::from_str::<Model>(&doc.to_string()).is_err());
        // A map, a held struct's list and a checked list too.
        for edit in [
            ("services", "gcp"),
            ("notes", "two"),
            ("relieved", "windows"),
            ("ranges", ""),
        ] {
            let mut doc = document();
            match edit {
                ("services", key) => doc["services"][key]["mode"] = json!("block"),
                ("notes", key) => doc["notes"][key] = json!([1]),
                ("relieved", key) => doc["relieved"][key][0] = json!(1),
                _ => doc["ranges"][0] = json!("10.0.0.0"),
            }
            assert!(
                serde_json::from_str::<Model>(&doc.to_string()).is_err(),
                "{edit:?} must refuse a plain parse"
            );
            assert!(
                parse_value(&doc).is_ok(),
                "{edit:?} is skipped inside a parse"
            );
        }
    }

    #[test]
    fn a_list_identical_to_another_is_named_once_each() {
        let mut doc = document();
        doc["relieved"]["windows"] = json!(["same", 1]);
        doc["detected"]["windows"] = json!(["same", 1]);
        let (_, skipped) = parse_value(&doc).expect("parses");
        let mut lists: Vec<String> = skipped.into_iter().map(|s| s.list).collect();
        lists.sort();
        assert_eq!(lists, ["detected.windows", "relieved.windows"]);
    }

    #[test]
    fn counts_are_per_list() {
        let mut doc = document();
        doc["signatures"][0]["mode"] = json!("block");
        doc["signatures"][2]["mode"] = json!("block");
        doc["trusted"][0] = json!(null);
        let (_, skipped) = parse_value(&doc).expect("parses");
        assert_eq!(
            skip_counts("model.json", &skipped),
            vec![
                ListSkipCount {
                    model: "model.json".to_string(),
                    list: "signatures".to_string(),
                    class: ListClass::Detection,
                    skipped: 2,
                },
                ListSkipCount {
                    model: "model.json".to_string(),
                    list: "trusted".to_string(),
                    class: ListClass::Relief,
                    skipped: 1,
                },
            ]
        );
    }

    #[test]
    fn a_path_quotes_a_key_that_is_not_a_plain_name() {
        assert_eq!(child_path("", "a_b-1"), "a_b-1");
        assert_eq!(child_path("a", "b"), "a.b");
        assert_eq!(child_path("a", "b.c"), "a[\"b.c\"]");
    }

    #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
    struct Outer {
        nested: PlatformLists,
        #[serde(deserialize_with = "crate::tolerant::inherit")]
        own: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Entry {
        name: String,
        #[serde(deserialize_with = "crate::tolerant::relief")]
        inner: Vec<String>,
        #[serde(deserialize_with = "crate::tolerant::inherit")]
        inherited: Vec<String>,
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Held {
        #[serde(deserialize_with = "crate::tolerant::relief_fields")]
        outer: Outer,
        #[serde(deserialize_with = "crate::tolerant::relief")]
        entries: Vec<Entry>,
        #[serde(deserialize_with = "crate::tolerant::relief_fields")]
        held_entries: HeldEntries,
    }

    #[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize)]
    struct HeldEntries {
        #[serde(deserialize_with = "crate::tolerant::inherit")]
        entries: Vec<Entry>,
    }

    fn held_document() -> serde_json::Value {
        json!({
            "outer": {"nested": {"macos": ["m"], "windows": ["w"]}, "own": ["o"]},
            "entries": [
                {"name": "a", "inner": ["x"], "inherited": ["i"]},
                {"name": "b", "inner": ["y"], "inherited": ["j"]},
            ],
            "held_entries": {"entries": [{"name": "c", "inner": ["z"], "inherited": ["k"]}]},
        })
    }

    #[test]
    fn a_holder_gives_its_class_to_its_own_lists_only() {
        // The held struct's own list takes the class.
        let mut doc = held_document();
        doc["outer"]["own"][0] = json!(1);
        let (held, skipped) = parse::<Held>(&doc.to_string()).expect("parses");
        assert!(held.outer.own.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].list, "outer.own");
        assert_eq!(skipped[0].class, ListClass::Relief);

        // A struct below one of its plain fields does not: its lists are
        // strict, and an unreadable entry there refuses the document.
        let mut doc = held_document();
        doc["outer"]["nested"]["macos"][0] = json!(1);
        assert!(parse::<Held>(&doc.to_string()).is_err());
    }

    #[test]
    fn a_list_inside_an_entry_is_read_with_its_entry() {
        // An explicit class does not make a list inside an entry tolerant:
        // the entry is skipped whole, recorded once, under its own list.
        let mut doc = held_document();
        doc["entries"][1]["inner"][0] = json!(2);
        let (held, skipped) = parse::<Held>(&doc.to_string()).expect("parses");
        let names: Vec<&str> = held.entries.iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a"]);
        assert_eq!(
            skipped,
            vec![SkippedEntry {
                list: "entries".to_string(),
                entry: "1".to_string(),
                class: ListClass::Relief,
                reason: "invalid type, expected a string".to_string(),
            }]
        );

        // Nor does a holder's class reach an inherit list inside an entry of
        // the held struct's list.
        let mut doc = held_document();
        doc["held_entries"]["entries"][0]["inherited"][0] = json!(3);
        let (held, skipped) = parse::<Held>(&doc.to_string()).expect("parses");
        assert!(held.held_entries.entries.is_empty());
        assert_eq!(skipped.len(), 1);
        assert_eq!(skipped[0].list, "held_entries.entries");
        assert_eq!(skipped[0].entry, "0");
    }

    #[test]
    fn a_parse_inside_a_holder_starts_with_no_class() {
        #[derive(Debug, Deserialize)]
        struct Bare {
            plain: PlatformLists,
        }
        let inner = with_inherited(ListClass::Relief, || {
            parse::<Bare>(r#"{"plain":{"macos":[1],"windows":[]}}"#)
        });
        assert!(
            inner.is_err(),
            "a holder-less list inside a nested parse is strict"
        );
        // The class is back for the caller afterwards.
        assert_eq!(
            with_inherited(ListClass::Detection, || {
                let (bare, _) = parse::<Bare>(r#"{"plain":{"macos":["m"],"windows":[]}}"#)
                    .expect("a readable document parses");
                assert_eq!(bare.plain.macos, ["m"]);
                INHERITED.with(Cell::get)
            }),
            Some(ListClass::Detection)
        );
    }

    #[test]
    fn a_duplicate_key_inside_an_entry_refuses_the_document() {
        let text = document().to_string();
        // A repeated field inside an entry of a tolerant list.
        let tolerant_entry = text.replacen(r#""label":"ssh","#, r#""label":"ssh","label":"x","#, 1);
        assert_ne!(tolerant_entry, text);
        assert!(serde_json::from_str::<Model>(&tolerant_entry).is_err());
        let refused =
            parse::<Model>(&tolerant_entry).expect_err("refused as a plain parse refuses");
        assert!(refused.to_string().contains("duplicate field"), "{refused}");
        // Inside an entry of a tolerant map.
        let in_map = text.replacen(r#""gcp":{"#, r#""gcp":{"label":"y","#, 1);
        assert_ne!(in_map, text);
        assert!(parse::<Model>(&in_map).is_err());
        // Inside a held struct.
        let in_holder = text.replacen(r#""relieved":{"#, r#""relieved":{"macos":[],"#, 1);
        assert_ne!(in_holder, text);
        assert!(parse::<Model>(&in_holder).is_err());
        // A map's own key repeated keeps the last value, as a plain parse.
        let map_key = text.replacen(
            r#""services":{"#,
            r#""services":{"gcp":{"label":"old","mode":"off","ports":[]},"#,
            1,
        );
        assert_ne!(map_key, text);
        let plain = serde_json::from_str::<Model>(&map_key).expect("a plain parse keeps the last");
        let (tolerant, skipped) = parse::<Model>(&map_key).expect("so does the tolerant one");
        assert_eq!(tolerant.services, plain.services);
        assert!(skipped.is_empty());
    }

    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct TwoLists {
        #[serde(deserialize_with = "crate::tolerant::relief")]
        r: Vec<String>,
        #[serde(deserialize_with = "crate::tolerant::detection")]
        d: Vec<String>,
    }

    #[test]
    fn lists_with_the_same_content_are_named_in_the_order_of_the_text() {
        // Keys not in sorted order: `r` comes first in the text.
        let (_, skipped) = parse::<TwoLists>(r#"{"r":["s",1],"d":["s",1]}"#).expect("parses");
        let named: Vec<(&str, ListClass)> =
            skipped.iter().map(|s| (s.list.as_str(), s.class)).collect();
        assert_eq!(
            named,
            [("r", ListClass::Relief), ("d", ListClass::Detection)]
        );
    }

    #[test]
    fn a_class_this_build_does_not_know_reads_as_unknown() {
        let count: ListSkipCount = serde_json::from_value(json!({
            "model": "m.json", "list": "l", "class": "quarantine", "skipped": 2
        }))
        .expect("a newer class does not fail the record");
        assert_eq!(count.class, ListClass::Unknown);
        assert!(count.class.counts_as_detection());
        assert!(!ListClass::Relief.counts_as_detection());
        for class in [
            ListClass::Relief,
            ListClass::Detection,
            ListClass::Informational,
        ] {
            let text = serde_json::to_string(&class).expect("serializes");
            assert_eq!(text, format!("\"{}\"", class.as_str()));
            assert_eq!(
                serde_json::from_str::<ListClass>(&text).expect("reads"),
                class
            );
        }
    }
}
