use std::env;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use zeroize::Zeroizing;

use goodix_533c::capture::{
    calibrate, normalize_with_background, wait_and_capture_finger, write_pgm_u12_with_force,
    write_pgm_u8_with_force, CalibrationParams, SENSOR_HEIGHT, SENSOR_WIDTH,
};
use goodix_533c::find_devices;
use goodix_533c::provision::{
    build_framed_app, commit_digest, extract_app_from_tod_so, firmware_chunks, flash_app_to_device,
};
use goodix_533c::tls::{verify_default_psk, GoodixTlsSession, DEFAULT_PSK};
use goodix_533c::usb::GoodixUsb;

const MAX_TIMEOUT_SECS: u64 = 3600;

#[derive(Debug, PartialEq, Eq)]
struct CliError {
    code: u8,
    message: String,
    show_usage: bool,
}

impl CliError {
    fn usage(message: impl Into<String>) -> Self {
        Self {
            code: 2,
            message: message.into(),
            show_usage: true,
        }
    }

    fn runtime(message: impl Into<String>) -> Self {
        Self {
            code: 1,
            message: message.into(),
            show_usage: false,
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum CliAction {
    Help,
    Probe,
    Info {
        device: Option<(u8, u8)>,
        verbose: bool,
    },
    TlsTest {
        device: Option<(u8, u8)>,
        verbose: bool,
    },
    Doctor {
        device: Option<(u8, u8)>,
        verbose: bool,
    },
    Capture {
        device: Option<(u8, u8)>,
        wait_finger: bool,
        raw_12bit: bool,
        timeout_secs: u64,
        out_path: PathBuf,
        verbose: bool,
        force: bool,
    },
    Provision {
        device: Option<(u8, u8)>,
        from_tod_so: PathBuf,
        yes_flash: bool,
        force: bool,
        verbose: bool,
    },
}

struct SleepOnDrop<'a> {
    dev: &'a GoodixUsb,
    verbose: bool,
}

impl Drop for SleepOnDrop<'_> {
    fn drop(&mut self) {
        if let Err(err) = self.dev.sleep_mode() {
            if self.verbose {
                eprintln!("[verbose] Warning: failed to put sensor into sleep mode: {err}");
            }
        }
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_bus_addr(spec: &str) -> Result<(u8, u8), CliError> {
    let (bus_s, addr_s) = spec.split_once(':').ok_or_else(|| {
        CliError::usage(format!(
            "invalid --device '{spec}', expected BUS:ADDR (e.g. 1:3)"
        ))
    })?;
    let bus = bus_s
        .parse::<u8>()
        .map_err(|_| CliError::usage(format!("invalid bus number '{bus_s}'")))?;
    let addr = addr_s
        .parse::<u8>()
        .map_err(|_| CliError::usage(format!("invalid device address '{addr_s}'")))?;
    Ok((bus, addr))
}

fn vlog(verbose: bool, msg: impl std::fmt::Display) {
    if verbose {
        eprintln!("[verbose] {msg}");
    }
}

fn open_device(device: Option<(u8, u8)>, verbose: bool) -> Result<GoodixUsb, CliError> {
    vlog(
        verbose,
        match device {
            Some((bus, addr)) => format!("Opening Goodix 53xc USB device at {bus}:{addr}"),
            None => "Opening first connected Goodix 53xc USB device".to_string(),
        },
    );
    let res = match device {
        Some((bus, addr)) => GoodixUsb::open_bus_addr(bus, addr),
        None => GoodixUsb::open_first(),
    };
    res.map_err(|err| {
        CliError::runtime(format!(
            "Failed to open Goodix sensor: {err}\nHint: install udev/60-goodix-533c.rules or run with sudo."
        ))
    })
}

fn cmd_probe() -> Result<(), CliError> {
    let devices = find_devices()
        .map_err(|err| CliError::runtime(format!("Failed to enumerate USB devices: {err}")))?;
    if devices.is_empty() {
        return Err(CliError::runtime(
            "No supported Goodix 53xc fingerprint sensor found.",
        ));
    }
    for dev in devices {
        println!(
            "Found {:04x}:{:04x} on bus {:03} addr {:03} ({} / {})",
            dev.vendor_id,
            dev.product_id,
            dev.bus_number,
            dev.device_address,
            dev.manufacturer_string.as_deref().unwrap_or("unknown"),
            dev.product_string.as_deref().unwrap_or("unknown"),
        );
    }
    Ok(())
}

fn cmd_info(device: Option<(u8, u8)>, verbose: bool) -> Result<(), CliError> {
    let dev = open_device(device, verbose)?;

    vlog(verbose, "Sending NOP (0x00)");
    dev.nop()
        .map_err(|err| CliError::runtime(format!("NOP failed: {err}")))?;

    match dev.firmware_version() {
        Ok(fw) => {
            println!("Firmware version : {fw}");
            if fw.contains("TESTAPP") {
                eprintln!(
                    "Note             : {fw} is an unprovisioned factory/test firmware; provision once to GF5288_GM168SEC_APP_13016 (see README Troubleshooting)"
                );
            }
        }
        Err(err) => eprintln!("Firmware version : error ({err})"),
    }

    match dev.preset_psk_read(0xbb02_0001, Some(32), Some(0)) {
        Ok(psk) => println!("PSK read (0xbb020001): {} ({} bytes)", hex(&psk), psk.len()),
        Err(err) => eprintln!("PSK read (0xbb020001): error ({err})"),
    }

    match verify_default_psk(&dev) {
        Ok(()) => println!("PSK check        : matches factory all-zero PSK"),
        Err(err) => eprintln!("PSK check        : {err}"),
    }

    match dev.reset_sensor(20) {
        Ok(num) => println!("Sensor reset     : ok=true, id={num:?}"),
        Err(err) => eprintln!("Sensor reset     : error ({err})"),
    }

    match dev.read_sensor_register(0x0000, 4) {
        Ok(reg) => println!("Chip ID reg 0x00 : {}", hex(&reg)),
        Err(err) => eprintln!("Chip ID reg 0x00 : error ({err})"),
    }

    match dev.read_otp() {
        Ok(otp) => println!("OTP ({} bytes)   : {}", otp.len(), hex(&otp)),
        Err(err) => eprintln!("OTP              : error ({err})"),
    }
    Ok(())
}

fn cmd_tls_test(device: Option<(u8, u8)>, verbose: bool) -> Result<(), CliError> {
    let dev = open_device(device, verbose)?;

    vlog(verbose, "Sending NOP + verifying default all-zero PSK hash");
    let _ = dev.nop();
    verify_default_psk(&dev)
        .map_err(|err| CliError::runtime(format!("PSK check failed: {err}")))?;

    vlog(verbose, "Resetting sensor (20ms)");
    dev.reset_sensor(20)
        .map_err(|err| CliError::runtime(format!("Sensor reset failed: {err}")))?;

    vlog(verbose, "Starting in-process TLS 1.2 PSK server handshake");
    let session = GoodixTlsSession::connect(&dev, DEFAULT_PSK).map_err(|err| {
        CliError::runtime(format!(
            "TLS-PSK handshake failed: {err} (if `info` reports `TESTAPP` firmware, the sensor is unprovisioned — see README Troubleshooting)"
        ))
    })?;
    println!("TLS-PSK handshake SUCCEEDED: {}", session.cipher_info());
    Ok(())
}

fn cmd_capture(
    device: Option<(u8, u8)>,
    wait_finger: bool,
    raw_12bit: bool,
    timeout_secs: u64,
    out_path: PathBuf,
    verbose: bool,
    force: bool,
) -> Result<(), CliError> {
    let dev = open_device(device, verbose)?;

    vlog(verbose, "Sending NOP + verifying default all-zero PSK hash");
    let _ = dev.nop();
    verify_default_psk(&dev)
        .map_err(|err| CliError::runtime(format!("PSK check failed: {err}")))?;

    vlog(verbose, "Resetting sensor (20ms)");
    dev.reset_sensor(20)
        .map_err(|err| CliError::runtime(format!("Sensor reset failed: {err}")))?;

    let otp = dev
        .read_otp()
        .map_err(|err| CliError::runtime(format!("OTP read failed: {err}")))?;
    let mut calib = CalibrationParams::from_otp(&otp).map_err(|err| {
        CliError::runtime(format!(
            "OTP calibration failed: {err} (if `info` reports `TESTAPP` firmware, the sensor is unprovisioned — see README Troubleshooting)"
        ))
    })?;
    vlog(
        verbose,
        format!(
            "OTP parsed: tcode={:#x}, dac_h={:#x} ({}), dac_l={:#x} ({}), delta_down={:#x}",
            calib.tcode, calib.dac_h, calib.dac_h, calib.dac_l, calib.dac_l, calib.delta_down
        ),
    );

    let mut tls = GoodixTlsSession::connect(&dev, DEFAULT_PSK)
        .map_err(|err| CliError::runtime(format!("TLS-PSK handshake failed: {err}")))?;
    vlog(verbose, format!("TLS established: {}", tls.cipher_info()));

    // Sensor is now active in capture/TLS state; ensure sleep_mode() runs on every exit path.
    let _sleep_guard = SleepOnDrop { dev: &dev, verbose };

    let bg = Zeroizing::new(
        calibrate(&dev, &mut tls, &mut calib)
            .map_err(|err| CliError::runtime(format!("Calibration failed: {err}")))?,
    );
    vlog(
        verbose,
        format!(
            "Background calibrated: {} pixels (min={}, max={})",
            bg.len(),
            bg.iter().copied().min().unwrap_or(0),
            bg.iter().copied().max().unwrap_or(0)
        ),
    );

    if !wait_finger {
        write_pgm_u12_with_force(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &bg, force).map_err(
            |err| CliError::runtime(format!("Failed to write {}: {err}", out_path.display())),
        )?;
        let min = bg.iter().copied().min().unwrap_or(0);
        let max = bg.iter().copied().max().unwrap_or(0);
        println!(
            "Captured calibration frame ({}x{}, {} pixels, min={min}, max={max}) -> {}",
            SENSOR_WIDTH,
            SENSOR_HEIGHT,
            bg.len(),
            out_path.display()
        );
        return Ok(());
    }

    println!("Place finger on sensor (timeout {timeout_secs}s)...");
    let finger = Zeroizing::new(
        wait_and_capture_finger(&dev, &mut tls, &calib, Duration::from_secs(timeout_secs))
            .map_err(|err| CliError::runtime(format!("Finger capture failed: {err}")))?,
    );
    if raw_12bit {
        write_pgm_u12_with_force(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &finger, force).map_err(
            |err| CliError::runtime(format!("Failed to write {}: {err}", out_path.display())),
        )?;
    } else {
        let normalized = Zeroizing::new(normalize_with_background(&finger, &bg));
        write_pgm_u8_with_force(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &normalized, force)
            .map_err(|err| {
                CliError::runtime(format!("Failed to write {}: {err}", out_path.display()))
            })?;
    }
    eprintln!(
        "Notice: {} contains biometric fingerprint data (written with mode 0600).",
        out_path.display()
    );
    println!(
        "Captured fingerprint ({}x{}, {}) -> {}",
        SENSOR_WIDTH,
        SENSOR_HEIGHT,
        if raw_12bit {
            "raw 12-bit"
        } else {
            "normalized 8-bit"
        },
        out_path.display()
    );
    Ok(())
}

fn print_usage() {
    println!("Usage: goodix-533c-driver [--device BUS:ADDR] <command> [options]");
    println!("Commands:");
    println!("  probe                  List connected Goodix 53xc USB devices (default)");
    println!("  info                   Query firmware, PSK status, chip ID, and OTP");
    println!("  tls-test               Verify PSK and run live TLS 1.2 PSK handshake");
    println!("  doctor                 Run read-only diagnostics on sensor & fprintd setup");
    println!("  capture-cal [OUT.pgm]  Capture background calibration frame (no finger)");
    println!("  capture [OUT.pgm]      Wait for finger and capture fingerprint PGM");
    println!("  provision --from-tod-so PATH");
    println!("                         Extract GF5288_GM168SEC_APP_13016 from a local vendor .so");
    println!("                         (dry-run by default; --yes-flash is experimental, use at own risk)");
    println!("Options:");
    println!("  --device BUS:ADDR      Select a specific USB device (e.g. 1:3)");
    println!("  --timeout SECS         Finger wait timeout in seconds (1..=3600, default: 15)");
    println!("  --raw                  Write raw 12-bit PGM instead of normalized 8-bit");
    println!("  --force                Overwrite an existing output file / allow re-flash");
    println!("  --from-tod-so PATH     Path to local libfprint-tod-goodix-53xc-0.0.6.so");
    println!("  --yes-flash            Actually write firmware to sensor flash (TESTAPP/IAP)");
    println!("  -v, --verbose          Print step-by-step protocol and calibration diagnostics");
}

fn parse_args<I>(args: I) -> Result<CliAction, CliError>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter().peekable();
    let mut device: Option<(u8, u8)> = None;
    let mut timeout_secs: u64 = 15;
    let mut raw_12bit = false;
    let mut verbose = false;
    let mut force = false;
    let mut from_tod_so: Option<PathBuf> = None;
    let mut yes_flash = false;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = iter.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => return Ok(CliAction::Help),
            "-v" | "--verbose" => verbose = true,
            "--device" => {
                if device.is_some() {
                    return Err(CliError::usage("--device specified more than once"));
                }
                let val = iter
                    .next()
                    .ok_or_else(|| CliError::usage("--device requires a BUS:ADDR argument"))?;
                device = Some(parse_bus_addr(&val)?);
            }
            "--timeout" => {
                let val = iter.next().ok_or_else(|| {
                    CliError::usage("--timeout requires an integer number of seconds (1..=3600)")
                })?;
                let secs = val.parse::<u64>().map_err(|_| {
                    CliError::usage(format!(
                        "invalid --timeout '{val}', expected 1..={MAX_TIMEOUT_SECS}"
                    ))
                })?;
                if secs == 0 || secs > MAX_TIMEOUT_SECS {
                    return Err(CliError::usage(format!(
                        "--timeout must be between 1 and {MAX_TIMEOUT_SECS} seconds"
                    )));
                }
                timeout_secs = secs;
            }
            "--raw" => raw_12bit = true,
            "--force" => force = true,
            "--yes-flash" => yes_flash = true,
            "--from-tod-so" => {
                if from_tod_so.is_some() {
                    return Err(CliError::usage("--from-tod-so specified more than once"));
                }
                let val = iter
                    .next()
                    .ok_or_else(|| CliError::usage("--from-tod-so requires a file path"))?;
                from_tod_so = Some(PathBuf::from(val));
            }
            other if other.starts_with('-') => {
                return Err(CliError::usage(format!("Unknown option: {other}")));
            }
            _ => positional.push(arg),
        }
    }

    match positional.first().map(String::as_str) {
        None | Some("probe") => {
            if positional.len() > 1 {
                return Err(CliError::usage(
                    "probe does not accept positional arguments",
                ));
            }
            Ok(CliAction::Probe)
        }
        Some("info") => {
            if positional.len() > 1 {
                return Err(CliError::usage("info does not accept positional arguments"));
            }
            Ok(CliAction::Info { device, verbose })
        }
        Some("tls-test") => {
            if positional.len() > 1 {
                return Err(CliError::usage(
                    "tls-test does not accept positional arguments",
                ));
            }
            Ok(CliAction::TlsTest { device, verbose })
        }
        Some("doctor") => {
            if positional.len() > 1 {
                return Err(CliError::usage(
                    "doctor does not accept positional arguments",
                ));
            }
            Ok(CliAction::Doctor { device, verbose })
        }
        Some("capture-cal") => {
            if positional.len() > 2 {
                return Err(CliError::usage(
                    "capture-cal accepts at most one output path",
                ));
            }
            let out_path = positional
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("clear.pgm"));
            Ok(CliAction::Capture {
                device,
                wait_finger: false,
                raw_12bit: true,
                timeout_secs,
                out_path,
                verbose,
                force,
            })
        }
        Some("capture") => {
            if positional.len() > 2 {
                return Err(CliError::usage("capture accepts at most one output path"));
            }
            let out_path = positional
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("fingerprint.pgm"));
            Ok(CliAction::Capture {
                device,
                wait_finger: true,
                raw_12bit,
                timeout_secs,
                out_path,
                verbose,
                force,
            })
        }
        Some("provision") => {
            if positional.len() > 1 {
                return Err(CliError::usage(
                    "provision does not accept positional arguments",
                ));
            }
            let so_path = from_tod_so.ok_or_else(|| {
                CliError::usage("provision requires --from-tod-so <path-to-tod.so>")
            })?;
            Ok(CliAction::Provision {
                device,
                from_tod_so: so_path,
                yes_flash,
                force,
                verbose,
            })
        }
        Some(other) => Err(CliError::usage(format!("Unknown subcommand: {other}"))),
    }
}

fn run() -> Result<(), CliError> {
    match parse_args(env::args().skip(1))? {
        CliAction::Help => {
            print_usage();
            Ok(())
        }
        CliAction::Probe => cmd_probe(),
        CliAction::Info { device, verbose } => cmd_info(device, verbose),
        CliAction::TlsTest { device, verbose } => cmd_tls_test(device, verbose),
        CliAction::Doctor { device, verbose } => cmd_doctor(device, verbose),
        CliAction::Capture {
            device,
            wait_finger,
            raw_12bit,
            timeout_secs,
            out_path,
            verbose,
            force,
        } => cmd_capture(
            device,
            wait_finger,
            raw_12bit,
            timeout_secs,
            out_path,
            verbose,
            force,
        ),
        CliAction::Provision {
            device,
            from_tod_so,
            yes_flash,
            force,
            verbose,
        } => cmd_provision(device, from_tod_so, yes_flash, force, verbose),
    }
}

fn cmd_doctor(device: Option<(u8, u8)>, verbose: bool) -> Result<(), CliError> {
    let mut failures = 0usize;

    match find_devices() {
        Ok(devices) if devices.is_empty() => {
            println!("[FAIL] USB enumeration: no supported Goodix 53xc device found");
            return Err(CliError::runtime(
                "Doctor failed: no Goodix 53xc sensor detected.",
            ));
        }
        Ok(devices) => {
            println!(
                "[PASS] USB enumeration: found {} device(s) (first {:04x}:{:04x} bus {:03} addr {:03})",
                devices.len(),
                devices[0].vendor_id,
                devices[0].product_id,
                devices[0].bus_number,
                devices[0].device_address
            );
        }
        Err(err) => {
            println!("[FAIL] USB enumeration: {err}");
            return Err(CliError::runtime("Doctor failed during USB enumeration."));
        }
    }

    let dev = match open_device(device, verbose) {
        Ok(dev) => {
            println!("[PASS] USB open: claimed Goodix 53xc interface");
            dev
        }
        Err(err) => {
            println!("[FAIL] USB open: {}", err.message);
            return Err(err);
        }
    };

    if let Err(err) = dev.nop() {
        println!("[FAIL] MCU NOP (0x00): {err}");
        failures += 1;
    } else {
        println!("[PASS] MCU NOP (0x00): ok");
    }

    match dev.firmware_version() {
        Ok(fw) if fw.contains("TESTAPP") => {
            println!("[WARN] Firmware (0xa8): {fw} (unprovisioned factory image; see README Troubleshooting)");
        }
        Ok(fw) => println!("[PASS] Firmware (0xa8): {fw}"),
        Err(err) => {
            println!("[FAIL] Firmware (0xa8): {err}");
            failures += 1;
        }
    }

    match verify_default_psk(&dev) {
        Ok(()) => println!("[PASS] PSK hash (0xe4): matches factory all-zero PSK"),
        Err(err) => {
            println!("[FAIL] PSK hash (0xe4): {err}");
            failures += 1;
        }
    }

    match dev.reset_sensor(20) {
        Ok(id) => println!("[PASS] Sensor reset (0xa2): ok (id={id:?})"),
        Err(err) => {
            println!("[FAIL] Sensor reset (0xa2): {err}");
            failures += 1;
        }
    }

    match dev.read_otp() {
        Ok(otp) => match CalibrationParams::from_otp(&otp) {
            Ok(calib) => println!(
                "[PASS] OTP (0xa6): 32 bytes valid (tcode={:#x}, dac_h={:#x}, dac_l={:#x})",
                calib.tcode, calib.dac_h, calib.dac_l
            ),
            Err(err) => {
                println!("[FAIL] OTP (0xa6): {err}");
                failures += 1;
            }
        },
        Err(err) => {
            println!("[FAIL] OTP (0xa6): {err}");
            failures += 1;
        }
    }

    match GoodixTlsSession::connect(&dev, DEFAULT_PSK) {
        Ok(session) => {
            println!("[PASS] TLS-PSK (0xd0): {}", session.cipher_info());
            let _ = dev.sleep_mode();
        }
        Err(err) => {
            println!("[FAIL] TLS-PSK (0xd0): {err}");
            let _ = dev.sleep_mode();
            failures += 1;
        }
    }

    let fprintd_conf = [
        "/usr/lib/systemd/system/fprintd.service.d/goodix-533c.conf",
        "/etc/systemd/system/fprintd.service.d/goodix-533c.conf",
    ]
    .iter()
    .find(|p| std::path::Path::new(p).exists())
    .copied();
    match fprintd_conf {
        Some(path) => println!("[PASS] fprintd integration: {path}"),
        None => println!(
            "[WARN] fprintd integration: drop-in override not found (CLI-only or not installed)"
        ),
    }

    if failures > 0 {
        Err(CliError::runtime(format!(
            "Doctor completed with {failures} failed check(s)."
        )))
    } else {
        println!("Doctor: all required sensor checks passed.");
        Ok(())
    }
}

fn cmd_provision(
    device: Option<(u8, u8)>,
    from_tod_so: PathBuf,
    yes_flash: bool,
    force: bool,
    verbose: bool,
) -> Result<(), CliError> {
    let so_bytes = std::fs::read(&from_tod_so).map_err(|err| {
        CliError::runtime(format!("Failed to read '{}': {err}", from_tod_so.display()))
    })?;
    let raw_blob = extract_app_from_tod_so(&so_bytes)
        .map_err(|err| CliError::runtime(format!("Failed to extract firmware: {err}")))?;
    let framed = build_framed_app(&raw_blob)
        .map_err(|err| CliError::runtime(format!("Failed to frame firmware: {err}")))?;
    let chunks = firmware_chunks(&framed.framed_bytes);
    let mac = commit_digest(&framed.framed_bytes, &DEFAULT_PSK);

    println!("Extracted firmware : {}", framed.version);
    println!("Payload size       : {} bytes", framed.payload_len);
    println!(
        "CRCs (MPEG-2)      : header=0x{:08x}, payload=0x{:08x}",
        framed.header_crc32, framed.payload_crc32
    );
    println!(
        "Framed image       : {} bytes ({} chunks of <= 256 bytes)",
        framed.framed_bytes.len(),
        chunks.len()
    );
    println!("Commit HMAC (0xf4) : {}", hex(&mac));

    if !yes_flash {
        println!("Dry-run complete (no USB writes performed).");
        println!("WARNING: --yes-flash is experimental (untested on live TESTAPP hardware) — use at your own risk.");
        return Ok(());
    }

    eprintln!("WARNING: Flashing sensor firmware (--yes-flash) is experimental and untested on live TESTAPP hardware. Use at your own risk.");
    let dev = open_device(device, verbose)?;
    let new_fw = flash_app_to_device(&dev, &framed, &mac, force)
        .map_err(|err| CliError::runtime(format!("Provisioning failed: {err}")))?;
    println!("Provisioning complete; sensor now reports: {new_fw}");
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("{}", err.message);
            if err.show_usage {
                print_usage();
            }
            ExitCode::from(err.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<CliAction, CliError> {
        parse_args(args.iter().map(|s| (*s).to_string()))
    }

    #[test]
    fn parses_valid_commands_and_flags() {
        assert_eq!(parse(&[]).unwrap(), CliAction::Probe);
        assert_eq!(
            parse(&["--device", "1:3", "doctor", "-v"]).unwrap(),
            CliAction::Doctor {
                device: Some((1, 3)),
                verbose: true,
            }
        );
        assert_eq!(
            parse(&["--device", "1:3", "info", "-v"]).unwrap(),
            CliAction::Info {
                device: Some((1, 3)),
                verbose: true,
            }
        );
        assert_eq!(
            parse(&["--device", "1:3", "doctor", "-v"]).unwrap(),
            CliAction::Doctor {
                device: Some((1, 3)),
                verbose: true,
            }
        );
        assert_eq!(
            parse(&["capture", "out.pgm", "--timeout", "30", "--raw", "--force"]).unwrap(),
            CliAction::Capture {
                device: None,
                wait_finger: true,
                raw_12bit: true,
                timeout_secs: 30,
                out_path: PathBuf::from("out.pgm"),
                verbose: false,
                force: true,
            }
        );
        assert_eq!(
            parse(&["--device", "1:3", "doctor", "-v"]).unwrap(),
            CliAction::Doctor {
                device: Some((1, 3)),
                verbose: true,
            }
        );
        assert_eq!(
            parse(&[
                "provision",
                "--from-tod-so",
                "/tmp/tod.so",
                "--yes-flash",
                "--force"
            ])
            .unwrap(),
            CliAction::Provision {
                device: None,
                from_tod_so: PathBuf::from("/tmp/tod.so"),
                yes_flash: true,
                force: true,
                verbose: false,
            }
        );
    }

    #[test]
    fn rejects_invalid_flags_values_and_duplicates() {
        assert!(parse(&["provision"]).is_err());
        assert!(parse(&["provision", "--from-tod-so"]).is_err());
        assert!(parse(&["--device"]).is_err());
        assert!(parse(&["--device", "bad"]).is_err());
        assert!(parse(&["--device", "1:3", "--device", "1:4", "info"]).is_err());
        assert!(parse(&["--timeout"]).is_err());
        assert!(parse(&["--timeout", "0"]).is_err());
        assert!(parse(&["--timeout", "99999999999999999999"]).is_err());
        assert!(parse(&["--unknown"]).is_err());
        assert!(parse(&["bogus"]).is_err());
    }
}
