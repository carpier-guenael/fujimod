//! Facts-driven EXR II runtime key input (X-T1 and its siblings).
//!
//! EXR II firmware does not take key events on an interrupt per key. It fills a
//! scanner table in DRAM from the electrical state of GPIO pins and ADC ladders,
//! and a periodic kernel-tick timer (the `exr2-system-timers` block, control
//! `0x23`, IRQ `0x20`) wakes the parked core to re-run that scan. So a host
//! simulates a press the same way the hardware presents one: it drives the
//! electrical input the firmware reads, then lets guest time advance so the
//! next tick re-scans. Writing the scanner table's stable byte directly is not
//! enough -- the reader routine recomputes it from the electrical source on the
//! next scan.
//!
//! This module turns a *named* key (for example `KEY_PLAY`) into its electrical
//! interpretation, using only catalog facts: the firmware control-ID document
//! (`control-ids.generated.json`: `native_key_names` -> event, `inputs` ->
//! `ElectricalInput`) and the body's connection map (connection id -> GPIO
//! pin / ADC channel). No firmware address is embedded here; the scanner-table
//! geometry and reader routine stay in the facts, never in device code.
use fujimod_catalog::reference::{ConnectionSignal, ResolvedSelection};
use fujimod_catalog_controls::{ElectricalInput, FirmwareControlIds};
use fujimod_emulator_devices::capability::GpioInputs;
use fujimod_emulator_devices::parts::pins::Pin;
use fujimod_emulator_session::Session;

/// The body-plan label of the EXR II controls GPIO controller. It is a device
/// node name, not a firmware address.
pub const CONTROLS_GPIO_NODE: &str = "serial_gpio";

/// The electrical interpretation of a named EXR II key.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Exr2KeyWire {
    /// A direct GPIO key. Pressed drives the pad to `active_level`; released
    /// drives it to the opposite level.
    Gpio { pin: Pin, active_level: bool },
    /// An ADC-ladder key on `channel`. The pressed band's bounds are
    /// `configuration_u16` values that live in the firmware's loaded
    /// configuration block, so driving one needs that block read first; the
    /// resolver reports the channel and leaves band calibration to the caller.
    Adc { channel: u8 },
}

/// Decode a selection's bundled firmware control-ID document.
pub fn control_ids(selection: &ResolvedSelection) -> Result<FirmwareControlIds, String> {
    let value = selection
        .control_ids
        .as_ref()
        .ok_or("firmware declares no control-ID facts")?;
    FirmwareControlIds::decode_document(value, "firmware control IDs")
}

/// Resolve a native key name (such as `KEY_PLAY`) to its electrical wire.
pub fn resolve_key(
    ids: &FirmwareControlIds,
    selection: &ResolvedSelection,
    native_name: &str,
) -> Result<Exr2KeyWire, String> {
    let names = ids
        .native_key_names
        .as_ref()
        .ok_or("firmware declares no native key names")?;
    let event = names
        .rows
        .iter()
        .find(|row| row.name == native_name)
        .ok_or_else(|| format!("firmware has no native key {native_name}"))?
        .event;
    // A key can have an unclaimed duplicate row with no electrical facts; take
    // the row that carries a located electrical interpretation.
    let electrical = ids
        .inputs
        .iter()
        .find(|input| input.event == event && input.electrical.is_some())
        .and_then(|input| input.electrical.as_ref())
        .ok_or_else(|| format!("{native_name} has no located electrical input"))?;
    match electrical {
        ElectricalInput::Gpio { connection_id, .. } => {
            let (port, pin, active_level) = gpio_connection(selection, connection_id)?;
            Ok(Exr2KeyWire::Gpio {
                pin: Pin { port, pin },
                active_level,
            })
        }
        ElectricalInput::Adc { connection_id, .. } => Ok(Exr2KeyWire::Adc {
            channel: adc_connection(selection, connection_id)?,
        }),
        _ => Err(format!(
            "{native_name} is a callback or combined-source key with no direct electrical drive"
        )),
    }
}

fn gpio_connection(
    selection: &ResolvedSelection,
    connection_id: &str,
) -> Result<(u8, u8, bool), String> {
    match signal(selection, connection_id)? {
        ConnectionSignal::Gpio {
            port,
            pin,
            active_level,
        } => Ok((*port, *pin, *active_level)),
        _ => Err(format!("connection {connection_id} is not a GPIO signal")),
    }
}

fn adc_connection(selection: &ResolvedSelection, connection_id: &str) -> Result<u8, String> {
    match signal(selection, connection_id)? {
        ConnectionSignal::Adc { channel, .. } => Ok(*channel),
        _ => Err(format!("connection {connection_id} is not an ADC signal")),
    }
}

fn signal<'a>(
    selection: &'a ResolvedSelection,
    connection_id: &str,
) -> Result<&'a ConnectionSignal, String> {
    let connection = selection
        .body
        .connections
        .iter()
        .find(|connection| connection.id == connection_id)
        .ok_or_else(|| format!("body has no connection {connection_id}"))?;
    connection
        .signals
        .first()
        .ok_or_else(|| format!("connection {connection_id} declares no signal"))
}

/// Present a GPIO key as pressed or released by driving its pad. The board
/// wakes the GPIO controller; the next kernel tick re-scans it. Advance guest
/// time after this call for the firmware to observe the change.
pub fn set_gpio_key(
    session: &mut Session,
    gpio_node: &str,
    pin: Pin,
    active_level: bool,
    pressed: bool,
) -> Result<(), String> {
    let level = if pressed { active_level } else { !active_level };
    let id = session.node(gpio_node)?;
    session
        .board
        .edit_capability::<dyn GpioInputs, _>(id, |gpio| gpio.request_inputs(&[(pin, level)]))
}

/// Present a resolved key wire as pressed or released. Only GPIO keys are
/// driven directly; ADC-ladder keys report the channel for the caller to drive
/// with the firmware's calibrated band.
pub fn set_key(
    session: &mut Session,
    gpio_node: &str,
    wire: Exr2KeyWire,
    pressed: bool,
) -> Result<(), String> {
    match wire {
        Exr2KeyWire::Gpio { pin, active_level } => {
            set_gpio_key(session, gpio_node, pin, active_level, pressed)
        }
        Exr2KeyWire::Adc { channel } => Err(format!(
            "ADC key on channel {channel} needs calibrated band drive, not a direct level"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use fujimod_catalog::reference::ReferenceCatalog;

    fn xt1() -> ResolvedSelection {
        ReferenceCatalog::bundled()
            .expect("bundled reference catalog")
            .resolve_firmware("xt1-552")
            .expect("resolve xt1-552")
    }

    #[test]
    fn named_gpio_keys_resolve_to_their_body_pins() {
        let selection = xt1();
        let ids = control_ids(&selection).expect("xt1 control IDs");
        // KEY_PLAY is a direct GPIO key on controls-gpio-3-2, active low.
        assert_eq!(
            resolve_key(&ids, &selection, "KEY_PLAY").unwrap(),
            Exr2KeyWire::Gpio {
                pin: Pin { port: 3, pin: 2 },
                active_level: false,
            }
        );
        // KEY_DELETE on controls-gpio-3-6, active low.
        assert_eq!(
            resolve_key(&ids, &selection, "KEY_DELETE").unwrap(),
            Exr2KeyWire::Gpio {
                pin: Pin { port: 3, pin: 6 },
                active_level: false,
            }
        );
    }

    #[test]
    fn named_adc_keys_resolve_to_their_ladder_channel() {
        let selection = xt1();
        let ids = control_ids(&selection).expect("xt1 control IDs");
        // The four-way pad shares ADC channel 8.
        for name in ["KEY_UP", "KEY_DOWN", "KEY_LEFT", "KEY_RIGHT"] {
            assert_eq!(
                resolve_key(&ids, &selection, name).unwrap(),
                Exr2KeyWire::Adc { channel: 8 },
                "{name}"
            );
        }
        // OK / DISP share channel 9.
        assert_eq!(
            resolve_key(&ids, &selection, "KEY_OK").unwrap(),
            Exr2KeyWire::Adc { channel: 9 }
        );
    }

    #[test]
    fn callback_keys_report_no_direct_drive() {
        let selection = xt1();
        let ids = control_ids(&selection).expect("xt1 control IDs");
        // S2 (the shutter release) is a combined/callback predicate with no
        // single electrical level to drive.
        assert!(resolve_key(&ids, &selection, "KEY_S2").is_err());
    }
}
