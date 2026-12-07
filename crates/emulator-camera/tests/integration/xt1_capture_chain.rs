//! Offline proof that the X-T1 (xt1-552) EXR II capture chain turns an injected
//! scene into a real JPEG, with no firmware and no CPU.
//!
//! WHY THIS TEST EXISTS. The per-block device tests prove each EXR II imaging
//! node in isolation (still processor, scaler, warp, JPEG encoder), and the plan
//! tests prove the xt1 board wires those nodes with the correct windows,
//! interrupts and a shared warp->encoder pixel stream. Nothing chained a single
//! injected scene through those modeled devices all the way to a decodable JPEG.
//! This test does, and asserts the standard SOI/EOI markers plus a successful
//! decode as the capture proof.
//!
//! WHAT IS xt1 HERE. The xt1-552 plan is assembled from the bundled catalog
//! (`fujimod_emulator_boot::prepare`, no firmware bytes). From it this test takes
//! the still processor's color-filter array (the X-Trans reconstruction fact) and
//! the capture nodes' interrupt lines, and asserts that warp and the JPEG encoder
//! share one pixel stream -- the board wiring that makes the streamed capture path
//! the xt1 body's own. The EXR II device models are body-agnostic; the register
//! windows they decode are each body's real MMIO bases (0xfff30000 still,
//! 0xfff47000 scaler, 0xfff62000 encoder, 0xfff65000 warp), which the xt1 catalog
//! construction declares at exactly those addresses.
//!
//! WHAT IS DRIVEN. On one shared RAM host, a deterministic 16x8 RAW CFA scene is
//! placed in DRAM, then the modeled devices are driven with the same register
//! sequences the per-block tests use, chained by shared DRAM and the shared
//! stream: still (RAW CFA -> YCbCr 4:2:2, IRQ 61) -> scaler (identity YCbCr copy,
//! IRQ 67) -> warp (streams YCbCr, IRQ 74 line) -> JPEG encoder (YCbCr -> JPEG,
//! IRQ 77). The completion delays are small test values; they do not change the
//! produced bytes. The run needs no FUJIMOD_FIRMWARE_LIBRARY.

use fujimod_emulator_devices::exr2::irq_routes::Irq;
use fujimod_emulator_devices::test_host::{TestHost, advance, read, write};
use fujimod_emulator_exr2_codecs::jpeg::{Encoder, encoder};
use fujimod_emulator_exr2_isp_output::{Scaler, StillProcessor, Warp};
use fujimod_emulator_imaging::exr2_isp::stream::StreamHandle;
use serde_json::Value;

/// One xt1 capture node, as the bundled plan declares it.
struct PlanNode {
    irq_line: u32,
    stream: Option<String>,
    cfa: Option<Vec<u8>>,
}

/// Find the single xt1 plan node of a given model kind and read the capture
/// facts this test drives: its interrupt line, its shared stream (warp/encoder)
/// and the still processor's color-filter array.
fn plan_node(nodes: &[Value], kind: &str) -> PlanNode {
    let node = nodes
        .iter()
        .find(|node| node["model"]["kind"] == kind)
        .unwrap_or_else(|| panic!("xt1 plan has no {kind} node"));
    let model = &node["model"];
    let irq_line = model["irq"]["line"]
        .as_u64()
        .unwrap_or_else(|| panic!("{kind} declares no interrupt line")) as u32;
    let stream = model["stream"].as_str().map(str::to_owned);
    let cfa = model["options"]["cfa"].as_array().map(|array| {
        array
            .iter()
            .map(|value| value.as_u64().unwrap() as u8)
            .collect()
    });
    PlanNode {
        irq_line,
        stream,
        cfa,
    }
}

#[test]
fn xt1_capture_chain_turns_an_injected_scene_into_a_real_jpeg() {
    // The xt1-552 plan is built from the bundled catalog alone -- no firmware
    // bytes, no CPU -- exactly as the offline plan tests build it.
    let prepared = fujimod_emulator_boot::prepare("xt1-552", &[]).expect("assemble xt1-552 plan");
    let document = prepared.to_json();
    let nodes = document["devices"]["nodes"]
        .as_array()
        .expect("plan declares device nodes");

    let still_facts = plan_node(nodes, "still-processor");
    let scaler_facts = plan_node(nodes, "scaler");
    let warp_facts = plan_node(nodes, "warp");
    let encoder_facts = plan_node(nodes, "jpeg-encoder");

    // The board wiring that defines the xt1 capture path: warp and the JPEG
    // encoder share one pixel stream.
    let stream_name = warp_facts.stream.as_deref().expect("warp declares a stream");
    assert_eq!(
        encoder_facts.stream.as_deref(),
        Some(stream_name),
        "xt1 warp and JPEG encoder must share one capture stream"
    );
    let cfa = still_facts
        .cfa
        .clone()
        .expect("xt1 still processor declares a color-filter array");
    assert_eq!(cfa.len(), 36, "xt1 X-Trans CFA is a 6x6 pattern");

    // One shared DRAM host for the whole chain.
    let mut h = TestHost::new();

    // Image geometry carried end to end: 16 wide, 8 high, YCbCr 4:2:2 (one
    // [Y0,Y1,Cb,Cr] quad per two pixels).
    const WIDTH: u32 = 16;
    const HEIGHT: u32 = 8;
    const RAW: u64 = 0x4000; // injected RAW CFA scene (u16 samples)
    const STILL_OUT: u64 = 0x8000; // still YCbCr output
    const SCALED: u64 = 0x8800; // scaler YCbCr output
    const JPEG: u64 = 0x9000; // JPEG codestream

    // INJECT THE SCENE: a deterministic RAW CFA frame of 16x8 u16 samples.
    for y in 0..HEIGHT as usize {
        for x in 0..WIDTH as usize {
            let sample = (512 + y * 97 + x * 53) as u16 & 0x0fff;
            let at = RAW as usize + (y * WIDTH as usize + x) * 2;
            h.ram[at..at + 2].copy_from_slice(&sample.to_le_bytes());
        }
    }

    // STAGE 1 -- still processor: reconstruct the RAW CFA into YCbCr 4:2:2 using
    // the xt1 X-Trans CFA. Register sequence mirrors the still per-block test.
    let mut still = StillProcessor::new(
        fujimod_emulator_imaging::exr2_isp::options::still::Options {
            completion_ticks: 4,
            cfa: cfa.clone(),
        },
        Irq {
            core: 0,
            line: still_facts.irq_line,
        },
    )
    .expect("build still processor");
    // Black is zero in every slot (default); neutral gains and exposure.
    write(&mut still, &mut h, 0xfff38054, 0x0100_0100);
    write(&mut still, &mut h, 0xfff38058, 0x0100_0100);
    // Neutral film law so the reconstruction is a real, non-degenerate image.
    for (index, value) in fujimod_emulator_devices::test_host::film_words()
        .into_iter()
        .enumerate()
    {
        if let Some(offset) = fujimod_emulator_imaging::film::still_offset(index * 4) {
            write(&mut still, &mut h, 0xfff44000 + offset as u64, value);
        }
    }
    for (offset, value) in [
        (0x38, WIDTH << 16 | HEIGHT),             // color output dimensions
        (0x44, WIDTH),                            // RAW row pitch (samples)
        (0x48, WIDTH),                            // color row pitch
        (0x50, RAW as u32),                       // RAW source address
        (0x58, STILL_OUT as u32),                 // color output address
        (0x64, (WIDTH - 1) << 16 | (HEIGHT - 1)), // RAW dimensions minus one
    ] {
        write(&mut still, &mut h, 0xfff40000 + offset, value);
    }
    write(&mut still, &mut h, 0xfff40004, 1); // START: color window
    advance(&mut still, &mut h, 4);
    assert!(
        h.irqs.contains(&(0, still_facts.irq_line)),
        "still processor did not complete (no IRQ {})",
        still_facts.irq_line
    );
    assert!(
        h.ram[STILL_OUT as usize..STILL_OUT as usize + 256]
            .iter()
            .any(|&b| b != 0),
        "still processor produced no pixels"
    );

    // STAGE 2 -- scaler: identity YCbCr copy, keeping the geometry. Register
    // sequence mirrors the scaler per-block identity test.
    let mut scaler = Scaler::new(
        fujimod_emulator_imaging::exr2_isp::options::scaler::Options { completion_ticks: 4 },
        Irq {
            core: 0,
            line: scaler_facts.irq_line,
        },
    )
    .expect("build scaler");
    for (offset, value) in [
        (0x10, STILL_OUT as u32),
        (0x14, WIDTH),
        (0x18, HEIGHT << 16 | WIDTH),
        (0x20, SCALED as u32),
        (0x24, WIDTH),
        (0x28, HEIGHT << 16 | WIDTH),
        (0x40, 65536),
        (0x54, 65536),
        (0x7c, 0x1000),
        (0x04, 1),
    ] {
        write(&mut scaler, &mut h, 0xfff47000 + offset, value);
    }
    advance(&mut scaler, &mut h, 8);
    assert!(
        h.irqs.contains(&(0, scaler_facts.irq_line)),
        "scaler did not complete (no IRQ {})",
        scaler_facts.irq_line
    );
    assert_eq!(
        &h.ram[SCALED as usize..SCALED as usize + 256],
        &h.ram[STILL_OUT as usize..STILL_OUT as usize + 256],
        "identity scaler must copy the still output unchanged"
    );

    // STAGE 3/4 -- warp streams the scaled YCbCr into the JPEG encoder over the
    // shared stream; the encoder emits the JPEG. Register sequences mirror the
    // warp<->encoder streaming per-block test.
    let stream = StreamHandle::default();
    let mut warp = Warp::new(
        fujimod_emulator_imaging::exr2_isp::options::warp::Options {
            completion_ticks: 5,
            stop_ticks: 2,
        },
        (
            Irq {
                core: 0,
                line: warp_facts.irq_line,
            },
            stream.clone(),
        ),
    )
    .expect("build warp");
    let mut jpeg = Encoder::new(
        encoder::Options {
            completion_ticks: 10,
            reset_ticks: 2,
        },
        (
            Irq {
                core: 0,
                line: encoder_facts.irq_line,
            },
            stream.clone(),
        ),
    )
    .expect("build JPEG encoder");

    // Encoder configuration: 16x8, streamed source, bounded output at JPEG.
    for (offset, value) in [
        (0, 4),
        (0x28, 0xfd0000),
        (0x40, 1),
        (0x44, HEIGHT << 16 | WIDTH),
        (0x80, 4),
        (0x84, 0x100),
    ] {
        write(&mut jpeg, &mut h, 0xfff62000 + offset, value);
    }
    for _ in 0..32 {
        write(&mut jpeg, &mut h, 0xfff6208c, 0x03030303);
    }
    write(&mut jpeg, &mut h, 0xfff62084, 1);
    for (offset, value) in [
        (0x100, STILL_OUT as u32),
        (0x10c, JPEG as u32),
        (0x110, 4096),
        (0x120, 2), // source: streamed pixels
    ] {
        write(&mut jpeg, &mut h, 0xfff62000 + offset, value);
    }

    // Warp streaming configuration over the scaled image.
    for (offset, value) in [
        (0x04, 0x40), // stream mode
        (0x10, SCALED as u32),
        (0x14, WIDTH),
        (0x18, HEIGHT << 16 | WIDTH),
        (0x20, WIDTH),
        (0x28, HEIGHT << 16 | WIDTH),
        (0x40, 4096),
        (0x44, 4096),
        (0x4c, 0x10001),
        (0x50, (HEIGHT - 1) << 16 | (WIDTH - 1)),
        (0x54, (HEIGHT - 1) << 16 | (WIDTH - 1)),
        (0x148, 0x21),
        (0x00, 1), // start: stage the streamed pixels
    ] {
        write(&mut warp, &mut h, 0xfff65000 + offset, value);
    }
    write(&mut jpeg, &mut h, 0xfff62000, 5); // start: claim the stream
    advance(&mut jpeg, &mut h, 18); // encode to completion
    advance(&mut warp, &mut h, 18); // release the warp stream

    // THE PROOF: a real JPEG in DRAM.
    let count = read(&mut jpeg, &mut h, 0xfff62094) as usize;
    assert!(count > 2, "JPEG encoder produced no bytes");
    let bytes = &h.ram[JPEG as usize..JPEG as usize + count];
    assert_eq!(&bytes[..2], &[0xff, 0xd8], "JPEG must begin with the SOI marker");
    assert_eq!(
        &bytes[count - 2..],
        &[0xff, 0xd9],
        "JPEG must end with the EOI marker"
    );
    assert!(
        h.irqs.contains(&(0, encoder_facts.irq_line)),
        "JPEG encoder did not raise completion IRQ {}",
        encoder_facts.irq_line
    );

    // It decodes with a standard third-party decoder to the injected geometry.
    let mut decoder =
        zune_jpeg::JpegDecoder::new(zune_core::bytestream::ZCursor::new(bytes.to_vec()));
    let pixels = decoder.decode().expect("the captured JPEG decodes");
    assert_eq!(
        pixels.len(),
        WIDTH as usize * HEIGHT as usize * 3,
        "decoded JPEG is the injected 16x8 frame"
    );

    eprintln!(
        "xt1 capture: {count}-byte JPEG at {JPEG:#x}, first bytes {:02x?}, last bytes {:02x?}",
        &bytes[..4.min(count)],
        &bytes[count - 2..]
    );
}
