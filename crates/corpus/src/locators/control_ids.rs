//! Located physical input facts: the key scanner table, its state readers, the
//! debug and native event vocabularies, and the per-row electrical predicate,
//! all decoded from raw firmware bytes.
//!
//! The decode is pure firmware: nothing here needs the physical-controls body.
//! Every address is pinned per firmware and grammar-verified against the mapped
//! image (the scanner lookup immediates, the stable-state reader, the native
//! resolver pointer blocks). A firmware without a pinned layout is rejected
//! rather than guessed. Target claims, which do need the body, are applied
//! afterwards by [`claim_targets`] from the physical-controls documents.

use crate::Lookup;
use serde_json::{Value, json};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, String>;

const UNIT: &str = "main";
const SCHEMA_URI: &str = "https://fujimod.com/schemas/control-ids.schema.json";

/// Per-firmware pinned layout of the located control-input tables.
struct Layout {
    scanner_base: u64,
    scanner_count: u32,
    scanner_stride: u32,
    scanner_lookup: u64,
    /// Stable-state reader routine identity.
    reader_addr: u64,
    reader_size: u64,
    /// Reader address and byte length of the native-name resolver's main table.
    nkn_reader: u64,
    nkn_size: u64,
    /// Descriptor table `{slot, event, char*}` (stride 12) base.
    nkn_descriptor: u64,
    /// Native names emitted as `movw`/`movt` immediates, not held in a table.
    nkn_immediates: &'static [(u32, u64)],
    /// Native-name pointer blocks: `(virtual event-0 base, event_lo, event_hi)`,
    /// where the pointer for event `e` is read at `base + 4 * e`.
    nkn_blocks: &'static [(u64, u32, u32)],
    /// Debug-command vocabulary table base (stride 16, sentinel event 0xFFFFFFFF).
    debug_keys_base: u64,
}

fn layout(firmware: &str) -> Result<Layout> {
    match firmware {
        "xt1-552" => Ok(Layout {
            scanner_base: 0x00AF_5400,
            scanner_count: 100,
            scanner_stride: 28,
            scanner_lookup: 0x0087_6AF4,
            reader_addr: 0x0087_6CA8,
            reader_size: 64,
            nkn_reader: 0x007D_60DC,
            nkn_size: 8972,
            nkn_descriptor: 0x00A2_EFF0,
            nkn_immediates: &[
                (9, 0x0098_A1F0),
                (12, 0x0098_A200),
                (15, 0x0098_A20C),
                (25, 0x0098_A258),
                (3079, 0x0098_B118),
            ],
            nkn_blocks: &[
                (0x007D_5698, 2048, 2202),
                (0x007D_6824, 768, 832),
                (0x007D_6B30, 512, 572),
                (0x007D_6528, 1024, 1067),
                (0x007D_61D8, 1280, 1318),
                (0x007D_7208, 26, 63),
                (0x007A_5AC0, 1024, 1055),
                (0x007A_5E14, 795, 810),
                (0x007D_4D18, 2816, 2827),
                (0x007D_6F04, 257, 266),
                (0x007D_4948, 3072, 3078),
                (0x007A_54DC, 1312, 1316),
                (0x007D_5E74, 1536, 1540),
                (0x007D_5104, 2560, 2564),
                (0x007D_5A88, 1792, 1795),
            ],
            debug_keys_base: 0x013F_1EDC,
        }),
        other => Err(format!(
            "control-ids layout is not pinned for firmware {other}"
        )),
    }
}

fn read<L: Lookup>(index: &L, firmware: &str, va: u64, size: usize) -> Result<Vec<u8>> {
    index
        .read(firmware, UNIT, va, size)
        .map_err(|error| error.to_string())?
        .ok_or_else(|| format!("firmware {firmware} does not map {size} bytes at {va:#x}"))
}

fn rd32<L: Lookup>(index: &L, firmware: &str, va: u64) -> Result<u32> {
    let bytes = read(index, firmware, va, 4)?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

/// Read a bounded NUL-terminated ASCII string at `va`.
fn read_cstr<L: Lookup>(index: &L, firmware: &str, va: u64) -> Result<String> {
    const MAX: usize = 48;
    let bytes = read(index, firmware, va, MAX)?;
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or_else(|| format!("unterminated string at {va:#x}"))?;
    let text = &bytes[..end];
    if !text.is_ascii() {
        return Err(format!("non-ASCII string at {va:#x}"));
    }
    Ok(String::from_utf8_lossy(text).into_owned())
}

fn valid_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|c| c.is_ascii_alphabetic())
        && name.len() >= 2
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// One decoded scanner record: a closed set of located predicate operands.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Record {
    event: u32,
    kind: u8,
    source: u32,
    lower: u16,
    upper: u16,
}

/// Decode one fixed 28-byte scanner record (seven little-endian words).
fn decode_record(bytes: &[u8]) -> Result<Record> {
    if bytes.len() < 28 {
        return Err(format!("scanner record is {} bytes, need 28", bytes.len()));
    }
    let word = |i: usize| {
        let o = i * 4;
        u32::from_le_bytes([bytes[o], bytes[o + 1], bytes[o + 2], bytes[o + 3]])
    };
    let w2 = word(2);
    let w4 = word(4);
    Ok(Record {
        event: word(0),
        kind: ((w2 >> 8) & 0xFF) as u8,
        source: word(3),
        lower: (w4 & 0xFFFF) as u16,
        upper: ((w4 >> 16) & 0xFFFF) as u16,
    })
}

/// Located electrical predicate for one record, or `None` when the hardware is
/// not modeled by a located predicate (callback and combined-source kinds).
/// GPIO connection identities are synthesized from the port and pin; the body
/// join in [`claim_targets`] renames the ones a body connection owns.
fn electrical_json(record: &Record) -> Option<Value> {
    match record.kind {
        0 => Some(json!({
            "kind": "adc",
            "connection_id": format!("controls-adc-{}", record.source),
            "intervals": [{ "kind": "literal", "lower": record.lower, "upper": record.upper }],
            "callback": Value::Null,
            "expected_result": Value::Null,
        })),
        1 => Some(json!({
            "kind": "adc",
            "connection_id": format!("controls-adc-{}", record.source),
            "intervals": [{ "kind": "configuration_u16", "lower": record.lower, "upper": record.upper }],
            "callback": Value::Null,
            "expected_result": Value::Null,
        })),
        2 => {
            let port = record.source >> 16;
            let pin = record.source & 0xFFFF;
            Some(json!({
                "kind": "gpio",
                "connection_id": format!("controls-gpio-{port}-{pin}"),
                "expected_level": false,
                "scanner": { "kind": "direct" },
            }))
        }
        _ => None,
    }
}

fn region_sha<L: Lookup>(index: &L, firmware: &str, va: u64, size: usize) -> Result<String> {
    Ok(fujimod_firmware::sha256(&read(index, firmware, va, size)?))
}

/// Walk the debug-command vocabulary table in memory order.
fn debug_keys<L: Lookup>(index: &L, firmware: &str, layout: &Layout) -> Result<Vec<(String, u32)>> {
    let mut keys = Vec::new();
    let mut va = layout.debug_keys_base;
    loop {
        let record = read(index, firmware, va, 16)?;
        let event = u32::from_le_bytes([record[12], record[13], record[14], record[15]]);
        if event == 0xFFFF_FFFF {
            break;
        }
        let end = record[..12].iter().position(|&b| b == 0).unwrap_or(12);
        let name = String::from_utf8_lossy(&record[..end]).into_owned();
        keys.push((name, event));
        va += 16;
    }
    Ok(keys)
}

/// Resolve the native event names by replaying the firmware resolver: pointer
/// blocks (primary), code immediates, and the descriptor table (gap filler).
fn native_key_names<L: Lookup>(
    index: &L,
    firmware: &str,
    layout: &Layout,
) -> Result<BTreeMap<u32, (String, u64)>> {
    let mut names: BTreeMap<u32, (String, u64)> = BTreeMap::new();

    // Descriptor table {slot, event, char*}, stride 12, first name wins.
    let mut descriptor: BTreeMap<u32, (String, u64)> = BTreeMap::new();
    let mut va = layout.nkn_descriptor;
    for index_in_table in 0..512u32 {
        let slot = rd32(index, firmware, va)?;
        if index_in_table > 0 && slot < 0x101 {
            break;
        }
        let event = rd32(index, firmware, va + 4)?;
        let pointer = u64::from(rd32(index, firmware, va + 8)?);
        let Ok(name) = read_cstr(index, firmware, pointer) else {
            break;
        };
        if !valid_name(&name) {
            break;
        }
        descriptor.entry(event).or_insert((name, pointer));
        va += 12;
    }
    for (event, value) in descriptor {
        names.insert(event, value);
    }

    // Code immediates override the descriptor.
    for &(event, pointer) in layout.nkn_immediates {
        names.insert(event, (read_cstr(index, firmware, pointer)?, pointer));
    }

    // Pointer blocks are the primary, highest-priority source.
    for &(base, lo, hi) in layout.nkn_blocks {
        for event in lo..=hi {
            let pointer = u64::from(rd32(index, firmware, base + 4 * u64::from(event))?);
            let name = read_cstr(index, firmware, pointer)?;
            if !valid_name(&name) {
                return Err(format!(
                    "native-name block {base:#x} event {event} points to an invalid name"
                ));
            }
            names.insert(event, (name, pointer));
        }
    }

    Ok(names)
}

/// Locate every control-input fact in one firmware. Inputs are emitted with
/// `unclaimed` targets and synthesized electrical connection ids; the body join
/// in [`claim_targets`] assigns control and connection ownership.
pub fn control_ids<L: Lookup>(index: &L, firmware: &str) -> Result<Value> {
    let layout = layout(firmware)?;

    let scanner_bytes = usize::try_from(layout.scanner_count)
        .and_then(|c| usize::try_from(layout.scanner_stride).map(|s| c * s))
        .map_err(|_| "scanner extent overflow".to_string())?;
    let scanner = json!({
        "base": layout.scanner_base,
        "count": layout.scanner_count,
        "stride": layout.scanner_stride,
        "lookup": layout.scanner_lookup,
        "sha256": region_sha(index, firmware, layout.scanner_base, scanner_bytes)?,
    });

    let input_readers = json!({
        "calibration": Value::Null,
        "scanner": {
            "stable_offset": 21,
            "stable_width": 1,
            "pressed_value": 1,
            "released_value": 0,
            "routine": {
                "address": layout.reader_addr,
                "size": layout.reader_size,
                "sha256": region_sha(index, firmware, layout.reader_addr,
                    usize::try_from(layout.reader_size).map_err(|_| "reader size overflow".to_string())?)?,
            },
        },
    });

    let names = native_key_names(index, firmware, &layout)?;
    let native_rows: Vec<Value> = names
        .iter()
        .map(|(event, (name, address))| {
            json!({
                "event": event,
                "name": name,
                "string_address": address,
            })
        })
        .collect();
    let native_key_names = json!({
        "rows": native_rows,
        "reader": layout.nkn_reader,
        "size": layout.nkn_size,
        "sha256": region_sha(index, firmware, layout.nkn_reader,
            usize::try_from(layout.nkn_size).map_err(|_| "native-name size overflow".to_string())?)?,
    });

    let debug = debug_keys(index, firmware, &layout)?;
    let debug_keys_json: Vec<Value> = debug
        .iter()
        .map(|(name, event)| json!({ "name": name, "event": event }))
        .collect();
    // event -> name when exactly one debug key carries that event.
    let mut debug_event_count: BTreeMap<u32, usize> = BTreeMap::new();
    for (_, event) in &debug {
        *debug_event_count.entry(*event).or_default() += 1;
    }
    let debug_name_for_event = |event: u32| -> Option<&str> {
        (debug_event_count.get(&event) == Some(&1))
            .then(|| {
                debug
                    .iter()
                    .find(|(_, e)| *e == event)
                    .map(|(n, _)| n.as_str())
            })
            .flatten()
    };

    let mut inputs = Vec::with_capacity(layout.scanner_count as usize);
    for i in 0..layout.scanner_count {
        let va = layout.scanner_base + u64::from(i) * u64::from(layout.scanner_stride);
        let record = decode_record(&read(index, firmware, va, layout.scanner_stride as usize)?)?;
        let debug_key = debug_name_for_event(record.event);
        inputs.push(json!({
            "id": format!("row-{i}"),
            "event": record.event,
            "debug_key": debug_key,
            "target": { "kind": "unclaimed" },
            "scanner": {
                "index": i,
                "witness": {
                    "physical_key": record.event,
                    "input_kind": format!("kind_{}", record.kind),
                    "source": record.source,
                    "lower": record.lower,
                    "upper": record.upper,
                },
            },
            "electrical": electrical_json(&record),
        }));
    }

    Ok(json!({
        "$schema": SCHEMA_URI,
        "schema": 1,
        "id": format!("{firmware}-control-ids"),
        "firmware_id": firmware,
        "scanner": scanner,
        "input_readers": input_readers,
        "native_key_names": native_key_names,
        "event_translation": Value::Null,
        "debug_keys": debug_keys_json,
        "inputs": inputs,
        "undelivered_rows": [],
        "interfaces": {},
    }))
}

// ---------------------------------------------------------------------------
// Body join: assign control and connection targets from the physical-controls
// documents. Operates purely on `serde_json::Value`, so the corpus crate keeps
// no dependency on the catalog control types.
// ---------------------------------------------------------------------------

/// A control's enumerated input binding and the claim identity it asserts.
struct Claim {
    claim_id: String,
    binding: Value,
}

fn obj(value: &Value) -> Option<&serde_json::Map<String, Value>> {
    value.as_object()
}

/// Enumerate every control's input bindings in the deterministic order the
/// catalog uses: controls by sorted id, then a per-behavior binding order.
fn enumerate_bindings(controls: &Value) -> Vec<Claim> {
    let mut claims = Vec::new();
    let Some(map) = obj(controls) else {
        return claims;
    };
    let mut ids: Vec<&String> = map.keys().collect();
    ids.sort();
    for id in ids {
        let Some(behavior) = map[id].get("behavior").filter(|b| !b.is_null()) else {
            continue;
        };
        let kind = behavior.get("kind").and_then(Value::as_str).unwrap_or("");
        let mut push = |claim_id: String, binding: &Value| {
            claims.push(Claim {
                claim_id,
                binding: binding.clone(),
            });
        };
        match kind {
            "pad" => {
                if let Some(directions) = behavior.get("directions").and_then(Value::as_object) {
                    for dir in ["up", "down", "left", "right"] {
                        if let Some(binding) = directions.get(dir).filter(|b| !b.is_null()) {
                            push(format!("{id}.{dir}"), binding);
                        }
                    }
                }
                if let Some(binding) = behavior.get("press").filter(|b| !b.is_null()) {
                    push(id.clone(), binding);
                }
            }
            "rocker" => {
                for field in ["decrease", "increase", "press"] {
                    if let Some(binding) = behavior.get(field).filter(|b| !b.is_null()) {
                        push(id.clone(), binding);
                    }
                }
            }
            "button" => {
                if let Some(binding) = behavior.get("press").filter(|b| !b.is_null()) {
                    push(id.clone(), binding);
                }
            }
            "shutter" => {
                if let Some(stages) = behavior.get("stages").and_then(Value::as_object) {
                    for (_, bindings) in stages {
                        if let Some(list) = bindings.as_array() {
                            for binding in list {
                                push(id.clone(), binding);
                            }
                        }
                    }
                }
            }
            "dial" | "ring" => {
                if let Some(binding) = behavior.get("press").filter(|b| !b.is_null()) {
                    push(id.clone(), binding);
                }
                if let Some(motion) = behavior.get("motion") {
                    match motion.get("kind").and_then(Value::as_str) {
                        Some("positions") => {
                            if let Some(positions) =
                                motion.get("positions").and_then(Value::as_array)
                            {
                                for position in positions {
                                    if let Some(key) = position.get("key").filter(|k| !k.is_null())
                                    {
                                        push(id.clone(), key);
                                    }
                                }
                            }
                        }
                        Some("steps") => {
                            for field in ["decrease", "increase"] {
                                if let Some(key) = motion.get(field).filter(|k| !k.is_null()) {
                                    push(id.clone(), key);
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            "switch" | "lever" => {
                if let Some(positions) = behavior.get("positions").and_then(Value::as_array) {
                    for position in positions {
                        if let Some(key) = position.get("key").filter(|k| !k.is_null()) {
                            push(id.clone(), key);
                        }
                    }
                }
            }
            _ => {}
        }
    }
    claims
}

/// Resolve a binding to its firmware event using the located vocabularies.
fn binding_event(binding: &Value, doc: &Value) -> Option<u32> {
    let kind = binding.get("kind").and_then(Value::as_str)?;
    match kind {
        "debug_key" => {
            let name = binding.get("name").and_then(Value::as_str)?;
            unique_event(doc["debug_keys"].as_array()?, name)
        }
        "native_input" => {
            let name = binding.get("name").and_then(Value::as_str)?;
            let rows = doc["native_key_names"].get("rows")?.as_array()?;
            unique_event(rows, name)
        }
        "scanner_row" => {
            let row = binding.get("row").and_then(Value::as_str)?;
            doc["inputs"]
                .as_array()?
                .iter()
                .find(|input| input.get("id").and_then(Value::as_str) == Some(row))
                .and_then(|input| input.get("event").and_then(Value::as_u64))
                .map(|event| event as u32)
        }
        _ => None,
    }
}

fn unique_event(rows: &[Value], name: &str) -> Option<u32> {
    let mut matches = rows
        .iter()
        .filter(|row| row.get("name").and_then(Value::as_str) == Some(name));
    let event = matches
        .next()?
        .get("event")
        .and_then(Value::as_u64)
        .map(|event| event as u32)?;
    Some(event)
}

/// GPIO `(port, pin)` -> `(connection_id, active_level)` from the body.
fn body_gpio_connections(body: &Value) -> BTreeMap<(u32, u32), (String, bool)> {
    let mut out = BTreeMap::new();
    if let Some(connections) = body.get("connections").and_then(Value::as_array) {
        for connection in connections {
            let Some(id) = connection.get("id").and_then(Value::as_str) else {
                continue;
            };
            if let Some(signals) = connection.get("signals").and_then(Value::as_array) {
                for signal in signals {
                    if signal.get("kind").and_then(Value::as_str) == Some("gpio")
                        && let (Some(port), Some(pin)) = (
                            signal.get("port").and_then(Value::as_u64),
                            signal.get("pin").and_then(Value::as_u64),
                        )
                    {
                        let level = signal
                            .get("active_level")
                            .and_then(Value::as_bool)
                            .unwrap_or(false);
                        out.insert((port as u32, pin as u32), (id.to_string(), level));
                    }
                }
            }
        }
    }
    out
}

/// Apply the physical-controls body join to a generated document in place:
/// claim scanner rows and synthesize debug inputs for controls, mark connection
/// detectors, and rename body-owned GPIO electrical connections.
pub fn claim_targets(doc: &mut Value, controls: &Value, body: &Value) -> Result<()> {
    let controls = controls
        .get("controls")
        .ok_or_else(|| "physical-controls document has no controls".to_string())?;
    let gpio = body_gpio_connections(body);
    let mut detectors: Vec<String> = Vec::new();
    if let Some(slot) = body.get("card_slot") {
        for field in ["detect_connection_id", "write_protect_connection_id"] {
            if let Some(id) = slot.get(field).and_then(Value::as_str) {
                detectors.push(id.to_string());
            }
        }
    }

    // Snapshot immutable lookups before mutating inputs.
    let snapshot = doc.clone();
    let claims = enumerate_bindings(controls);

    // Which events have at least one scanner row (claimed or not)?
    let scanner_events: std::collections::BTreeSet<u32> = doc["inputs"]
        .as_array()
        .map(|inputs| {
            inputs
                .iter()
                .filter(|i| {
                    i.get("id")
                        .and_then(Value::as_str)
                        .is_some_and(|id| id.starts_with("row-"))
                })
                .filter_map(|i| i.get("event").and_then(Value::as_u64).map(|e| e as u32))
                .collect()
        })
        .unwrap_or_default();

    // Synthetic debug inputs created for claimed events with no scanner row.
    let mut synthetic: BTreeMap<u32, Value> = BTreeMap::new();

    for claim in &claims {
        let Some(event) = binding_event(&claim.binding, &snapshot) else {
            return Err(format!(
                "control {} names an unresolved binding {}",
                claim.claim_id, claim.binding
            ));
        };
        let target = json!({ "kind": "control", "control_id": claim.claim_id });

        // First unclaimed scanner row with this event.
        let inputs = doc["inputs"]
            .as_array_mut()
            .ok_or_else(|| "document inputs are not an array".to_string())?;
        let claimed = inputs.iter_mut().find(|input| {
            input.get("event").and_then(Value::as_u64) == Some(u64::from(event))
                && input
                    .get("id")
                    .and_then(Value::as_str)
                    .is_some_and(|id| id.starts_with("row-"))
                && input
                    .get("target")
                    .and_then(|t| t.get("kind"))
                    .and_then(Value::as_str)
                    == Some("unclaimed")
        });
        if let Some(input) = claimed {
            input["target"] = target;
            continue;
        }
        // A claimed scanner row already serves this event: re-reference only.
        if scanner_events.contains(&event) {
            continue;
        }
        // Otherwise synthesize a debug input, if a debug key carries the event.
        if let Some(existing) = synthetic.get_mut(&event) {
            if existing["target"]["kind"] == "unclaimed" {
                existing["target"] = target;
            }
            continue;
        }
        let debug_key = snapshot["debug_keys"]
            .as_array()
            .and_then(|keys| {
                keys.iter()
                    .find(|k| k.get("event").and_then(Value::as_u64) == Some(u64::from(event)))
            })
            .and_then(|k| k.get("name").and_then(Value::as_str));
        let Some(name) = debug_key else {
            return Err(format!(
                "control {} claims event {event} with no scanner row or debug key",
                claim.claim_id
            ));
        };
        synthetic.insert(
            event,
            json!({
                "id": format!("debug-{event}"),
                "event": event,
                "debug_key": name,
                "target": target,
                "scanner": Value::Null,
                "electrical": Value::Null,
            }),
        );
    }

    // Rename body-owned GPIO electrical connections, and mark connection
    // detectors on their matching, still-unclaimed scanner rows.
    if let Some(inputs) = doc["inputs"].as_array_mut() {
        for input in inputs.iter_mut() {
            let source = input
                .get("scanner")
                .and_then(|s| s.get("witness"))
                .and_then(|w| w.get("source"))
                .and_then(Value::as_u64);
            let is_gpio = input
                .get("electrical")
                .and_then(|e| e.get("kind"))
                .and_then(Value::as_str)
                == Some("gpio");
            if !is_gpio {
                continue;
            }
            let Some(source) = source else { continue };
            let port = (source >> 16) as u32;
            let pin = (source & 0xFFFF) as u32;
            if let Some((connection_id, level)) = gpio.get(&(port, pin)) {
                input["electrical"]["connection_id"] = json!(connection_id);
                input["electrical"]["expected_level"] = json!(level);
                if detectors.iter().any(|d| d == connection_id)
                    && input["target"]["kind"] == "unclaimed"
                {
                    input["target"] =
                        json!({ "kind": "connection", "connection_id": connection_id });
                }
            }
        }
    }

    // Append synthetic debug inputs after the scanner rows, in event order.
    if let Some(inputs) = doc["inputs"].as_array_mut() {
        for (_, input) in synthetic {
            inputs.push(input);
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Ordered serialization.
//
// `control_ids` returns a `serde_json::Value`, whose object key order is not
// significant (and is sorted unless the `preserve_order` feature is on, which
// this crate must NOT request: it unifies onto the shared `serde_json` for the
// whole workspace and reorders the committed JSON Schemas). To emit a document
// that is byte-for-byte identical to the committed generated files, the value
// is re-serialized through these mirror types: `#[derive(Serialize)]` writes
// struct fields in declaration order regardless of the map backing, so the key
// order follows the catalog control types exactly. Optional fields carry no
// `skip_serializing_if`, so an absent value is emitted as an explicit `null`,
// matching the committed files.
// ---------------------------------------------------------------------------

/// Re-serialize a located control-ids document in canonical field order, as the
/// committed generated files store it (two-space pretty, explicit nulls).
pub fn to_ordered_string(document: &Value) -> Result<String> {
    let typed: output::Document =
        serde_json::from_value(document.clone()).map_err(|error| error.to_string())?;
    serde_json::to_string_pretty(&typed).map_err(|error| error.to_string())
}

mod output {
    use serde::{Deserialize, Serialize};
    use serde_json::Value;
    use std::collections::BTreeMap;

    #[derive(Serialize, Deserialize)]
    pub struct Document {
        #[serde(rename = "$schema")]
        pub schema_uri: String,
        pub schema: u32,
        pub id: String,
        pub firmware_id: String,
        pub scanner: Scanner,
        pub input_readers: InputReaders,
        pub native_key_names: NativeKeyNames,
        pub event_translation: Option<Value>,
        pub debug_keys: Vec<DebugKey>,
        pub inputs: Vec<Input>,
        pub undelivered_rows: Vec<Value>,
        pub interfaces: BTreeMap<String, Value>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Scanner {
        pub base: u64,
        pub count: u32,
        pub stride: u32,
        pub lookup: u64,
        pub sha256: String,
    }

    #[derive(Serialize, Deserialize)]
    pub struct InputReaders {
        pub calibration: Option<u64>,
        pub scanner: ScannerReader,
    }

    #[derive(Serialize, Deserialize)]
    pub struct ScannerReader {
        pub stable_offset: u32,
        pub stable_width: u8,
        pub pressed_value: u8,
        pub released_value: u8,
        pub routine: AddressIdentity,
    }

    #[derive(Serialize, Deserialize)]
    pub struct AddressIdentity {
        pub address: u64,
        pub size: u64,
        pub sha256: String,
    }

    #[derive(Serialize, Deserialize)]
    pub struct NativeKeyNames {
        pub rows: Vec<NativeKeyName>,
        pub reader: u64,
        pub size: u64,
        pub sha256: String,
    }

    #[derive(Serialize, Deserialize)]
    pub struct NativeKeyName {
        pub event: u32,
        pub name: String,
        pub string_address: u64,
    }

    #[derive(Serialize, Deserialize)]
    pub struct DebugKey {
        pub name: String,
        pub event: u32,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Input {
        pub id: String,
        pub event: u32,
        pub debug_key: Option<String>,
        pub target: Target,
        pub scanner: Option<LocatedScannerRecord>,
        pub electrical: Option<Electrical>,
    }

    #[derive(Serialize, Deserialize)]
    pub struct LocatedScannerRecord {
        pub index: u32,
        pub witness: Witness,
    }

    #[derive(Serialize, Deserialize)]
    pub struct Witness {
        pub physical_key: u32,
        pub input_kind: String,
        pub source: u32,
        pub lower: u16,
        pub upper: u16,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum Target {
        Control { control_id: String },
        Connection { connection_id: String },
        Unclaimed,
    }

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum Electrical {
        Adc {
            connection_id: String,
            intervals: Vec<AdcInterval>,
            callback: Option<u64>,
            expected_result: Option<u32>,
        },
        Gpio {
            connection_id: String,
            expected_level: bool,
            scanner: GpioScanner,
        },
    }

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum AdcInterval {
        Literal { lower: u16, upper: u16 },
        ConfigurationU16 { lower: u16, upper: u16 },
    }

    #[derive(Serialize, Deserialize)]
    #[serde(tag = "kind", rename_all = "snake_case")]
    pub enum GpioScanner {
        Direct,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record_bytes(words: [u32; 7]) -> Vec<u8> {
        words.iter().flat_map(|w| w.to_le_bytes()).collect()
    }

    #[test]
    fn discriminator_maps_byte_eight_to_the_closed_kind() {
        for kind in 0u32..=5 {
            let record = decode_record(&record_bytes([7, 0, kind << 8, 2, 0, 0, 0])).unwrap();
            assert_eq!(record.kind, kind as u8);
        }
        // Only the second byte of word two selects the kind.
        let record = decode_record(&record_bytes([7, 0, 0x0000_03FF, 2, 0, 0, 0])).unwrap();
        assert_eq!(record.kind, 3);
    }

    #[test]
    fn bounds_unpack_from_the_low_and_high_halves_of_word_four() {
        let record = decode_record(&record_bytes([7, 0, 0x100, 6, 0x3768_37BC, 0, 0])).unwrap();
        assert_eq!((record.lower, record.upper), (0x37BC, 0x3768));
        assert_eq!(record.event, 7);
        assert_eq!(record.source, 6);
    }

    #[test]
    fn a_short_record_is_rejected() {
        assert!(decode_record(&[0u8; 27]).is_err());
        assert!(decode_record(&[]).is_err());
        assert!(decode_record(&[0u8; 28]).is_ok());
    }

    #[test]
    fn electrical_follows_the_kind() {
        let adc_literal = electrical_json(&Record {
            event: 15,
            kind: 0,
            source: 5,
            lower: 0,
            upper: 1023,
        })
        .unwrap();
        assert_eq!(adc_literal["kind"], "adc");
        assert_eq!(adc_literal["connection_id"], "controls-adc-5");
        assert_eq!(adc_literal["intervals"][0]["kind"], "literal");
        assert!(adc_literal["callback"].is_null());

        let adc_config = electrical_json(&Record {
            event: 1,
            kind: 1,
            source: 6,
            lower: 1,
            upper: 2,
        })
        .unwrap();
        assert_eq!(adc_config["intervals"][0]["kind"], "configuration_u16");

        let gpio = electrical_json(&Record {
            event: 17,
            kind: 2,
            source: 0x000F_0001,
            lower: 1,
            upper: 0,
        })
        .unwrap();
        assert_eq!(gpio["kind"], "gpio");
        assert_eq!(gpio["connection_id"], "controls-gpio-15-1");
        assert_eq!(gpio["scanner"]["kind"], "direct");

        for kind in [3u8, 4, 5] {
            assert!(
                electrical_json(&Record {
                    event: 1,
                    kind,
                    source: 1,
                    lower: 0,
                    upper: 1
                })
                .is_none()
            );
        }
    }

    #[test]
    fn valid_name_accepts_key_tokens_and_rejects_noise() {
        assert!(valid_name("KEY_OK"));
        assert!(valid_name("PLAYPEER_SEARCH"));
        assert!(!valid_name(""));
        assert!(!valid_name("_LEADING"));
        assert!(!valid_name("1BAD"));
        assert!(!valid_name("has space"));
    }

    #[test]
    fn missing_layout_is_an_error_not_a_guess() {
        assert!(layout("xt10-100").is_err());
        assert!(layout("xt1-552").is_ok());
    }
}
