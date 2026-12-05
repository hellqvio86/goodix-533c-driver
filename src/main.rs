use std::env;
use std::path::PathBuf;
use std::time::Duration;

use zeroize::Zeroizing;

use goodix_533c::capture::{
    calibrate, normalize_with_background, wait_and_capture_finger, write_pgm_u12_with_force,
    write_pgm_u8_with_force, CalibrationParams, SENSOR_HEIGHT, SENSOR_WIDTH,
};
use goodix_533c::find_devices;
use goodix_533c::tls::{verify_default_psk, GoodixTlsSession, DEFAULT_PSK};
use goodix_533c::usb::GoodixUsb;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn parse_bus_addr(spec: &str) -> Result<(u8, u8), String> {
    let (bus_s, addr_s) = spec
        .split_once(':')
        .ok_or_else(|| format!("invalid --device '{spec}', expected BUS:ADDR (e.g. 1:3)"))?;
    let bus = bus_s
        .parse::<u8>()
        .map_err(|_| format!("invalid bus number '{bus_s}'"))?;
    let addr = addr_s
        .parse::<u8>()
        .map_err(|_| format!("invalid device address '{addr_s}'"))?;
    Ok((bus, addr))
}

fn vlog(verbose: bool, msg: impl std::fmt::Display) {
    if verbose {
        eprintln!("[verbose] {msg}");
    }
}

fn open_device(device_spec: Option<&str>, verbose: bool) -> GoodixUsb {
    vlog(
        verbose,
        match device_spec {
            Some(spec) => format!("Opening Goodix 53xc USB device at {spec}"),
            None => "Opening first connected Goodix 53xc USB device".to_string(),
        },
    );
    let res = match device_spec {
        Some(spec) => match parse_bus_addr(spec) {
            Ok((bus, addr)) => GoodixUsb::open_bus_addr(bus, addr),
            Err(msg) => {
                eprintln!("{msg}");
                std::process::exit(2);
            }
        },
        None => GoodixUsb::open_first(),
    };
    match res {
        Ok(dev) => dev,
        Err(err) => {
            eprintln!("Failed to open Goodix sensor: {err}");
            eprintln!("Hint: install udev/60-goodix-533c.rules or run with sudo.");
            std::process::exit(1);
        }
    }
}

fn cmd_probe() {
    match find_devices() {
        Ok(devices) if devices.is_empty() => {
            eprintln!("No supported Goodix 53xc fingerprint sensor found.");
            std::process::exit(1);
        }
        Ok(devices) => {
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
        }
        Err(err) => {
            eprintln!("Failed to enumerate USB devices: {err}");
            std::process::exit(1);
        }
    }
}

fn cmd_info(device_spec: Option<&str>, verbose: bool) {
    let dev = open_device(device_spec, verbose);

    vlog(verbose, "Sending NOP (0x00)");
    if let Err(err) = dev.nop() {
        eprintln!("NOP failed: {err}");
        std::process::exit(1);
    }

    match dev.firmware_version() {
        Ok(fw) => println!("Firmware version : {fw}"),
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
}

fn cmd_tls_test(device_spec: Option<&str>, verbose: bool) {
    let dev = open_device(device_spec, verbose);

    vlog(verbose, "Sending NOP + verifying default all-zero PSK hash");
    let _ = dev.nop();
    if let Err(err) = verify_default_psk(&dev) {
        eprintln!("PSK check failed: {err}");
        std::process::exit(1);
    }
    vlog(verbose, "Resetting sensor (20ms)");
    if let Err(err) = dev.reset_sensor(20) {
        eprintln!("Sensor reset failed: {err}");
        std::process::exit(1);
    }

    vlog(verbose, "Starting in-process TLS 1.2 PSK server handshake");
    match GoodixTlsSession::connect(&dev, DEFAULT_PSK) {
        Ok(session) => {
            println!("TLS-PSK handshake SUCCEEDED: {}", session.cipher_info());
        }
        Err(err) => {
            eprintln!("TLS-PSK handshake failed: {err}");
            std::process::exit(1);
        }
    }
}

fn cmd_capture(
    device_spec: Option<&str>,
    wait_finger: bool,
    raw_12bit: bool,
    timeout_secs: u64,
    out_path: PathBuf,
    verbose: bool,
    force: bool,
) {
    let dev = open_device(device_spec, verbose);

    vlog(verbose, "Sending NOP + verifying default all-zero PSK hash");
    let _ = dev.nop();
    if let Err(err) = verify_default_psk(&dev) {
        eprintln!("PSK check failed: {err}");
        std::process::exit(1);
    }
    vlog(verbose, "Resetting sensor (20ms)");
    if let Err(err) = dev.reset_sensor(20) {
        eprintln!("Sensor reset failed: {err}");
        std::process::exit(1);
    }

    let otp = match dev.read_otp() {
        Ok(otp) => otp,
        Err(err) => {
            eprintln!("OTP read failed: {err}");
            std::process::exit(1);
        }
    };
    let mut calib = match CalibrationParams::from_otp(&otp) {
        Ok(c) => c,
        Err(err) => {
            eprintln!("OTP calibration failed: {err}");
            std::process::exit(1);
        }
    };
    vlog(
        verbose,
        format!(
            "OTP parsed: tcode={:#x}, dac_h={:#x} ({}), dac_l={:#x} ({}), delta_down={:#x}",
            calib.tcode, calib.dac_h, calib.dac_h, calib.dac_l, calib.dac_l, calib.delta_down
        ),
    );

    let mut tls = match GoodixTlsSession::connect(&dev, DEFAULT_PSK) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("TLS-PSK handshake failed: {err}");
            std::process::exit(1);
        }
    };
    vlog(verbose, format!("TLS established: {}", tls.cipher_info()));

    let bg = Zeroizing::new(match calibrate(&dev, &mut tls, &mut calib) {
        Ok(bg) => bg,
        Err(err) => {
            eprintln!("Calibration failed: {err}");
            let _ = dev.sleep_mode();
            std::process::exit(1);
        }
    });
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
        if let Err(err) =
            write_pgm_u12_with_force(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &bg, force)
        {
            eprintln!("Failed to write {}: {err}", out_path.display());
            let _ = dev.sleep_mode();
            std::process::exit(1);
        }
        let min = bg.iter().copied().min().unwrap_or(0);
        let max = bg.iter().copied().max().unwrap_or(0);
        println!(
            "Captured calibration frame ({}x{}, {} pixels, min={min}, max={max}) -> {}",
            SENSOR_WIDTH,
            SENSOR_HEIGHT,
            bg.len(),
            out_path.display()
        );
        let _ = dev.sleep_mode();
        return;
    }

    println!("Place finger on sensor (timeout {timeout_secs}s)...");
    let finger = Zeroizing::new(
        match wait_and_capture_finger(&dev, &mut tls, &calib, Duration::from_secs(timeout_secs)) {
            Ok(f) => f,
            Err(err) => {
                eprintln!("Finger capture failed: {err}");
                let _ = dev.sleep_mode();
                std::process::exit(1);
            }
        },
    );
    if raw_12bit {
        if let Err(err) =
            write_pgm_u12_with_force(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &finger, force)
        {
            eprintln!("Failed to write {}: {err}", out_path.display());
            let _ = dev.sleep_mode();
            std::process::exit(1);
        }
    } else {
        let normalized = Zeroizing::new(normalize_with_background(&finger, &bg));
        if let Err(err) =
            write_pgm_u8_with_force(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &normalized, force)
        {
            eprintln!("Failed to write {}: {err}", out_path.display());
            let _ = dev.sleep_mode();
            std::process::exit(1);
        }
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
    let _ = dev.sleep_mode();
}

fn print_usage() {
    println!("Usage: goodix-533c-driver [--device BUS:ADDR] <command> [options]");
    println!("Commands:");
    println!("  probe                  List connected Goodix 53xc USB devices (default)");
    println!("  info                   Query firmware, PSK status, chip ID, and OTP");
    println!("  tls-test               Verify PSK and run live TLS 1.2 PSK handshake");
    println!("  capture-cal [OUT.pgm]  Capture background calibration frame (no finger)");
    println!("  capture [OUT.pgm]      Wait for finger and capture fingerprint PGM");
    println!("Options:");
    println!("  --device BUS:ADDR      Select a specific USB device (e.g. 1:3)");
    println!("  --timeout SECS         Finger wait timeout in seconds (default: 15)");
    println!("  --raw                  Write raw 12-bit PGM instead of normalized 8-bit");
    println!("  --force                Overwrite an existing output file (refuses symlinks)");
    println!("  -v, --verbose          Print step-by-step protocol and calibration diagnostics");
}

fn main() {
    let mut args = env::args().skip(1).peekable();
    let mut device_spec: Option<String> = None;
    let mut timeout_secs: u64 = 15;
    let mut raw_12bit = false;
    let mut verbose = false;
    let mut force = false;
    let mut positional: Vec<String> = Vec::new();

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" | "help" => {
                print_usage();
                return;
            }
            "-v" | "--verbose" => verbose = true,
            "--device" => match args.next() {
                Some(val) => device_spec = Some(val),
                None => {
                    eprintln!("--device requires a BUS:ADDR argument");
                    std::process::exit(2);
                }
            },
            "--timeout" => match args.next().and_then(|v| v.parse::<u64>().ok()) {
                Some(secs) => timeout_secs = secs,
                None => {
                    eprintln!("--timeout requires a positive integer number of seconds");
                    std::process::exit(2);
                }
            },
            "--raw" => raw_12bit = true,
            "--force" => force = true,
            other if other.starts_with('-') => {
                eprintln!("Unknown option: {other}");
                print_usage();
                std::process::exit(2);
            }
            _ => positional.push(arg),
        }
    }

    let cmd = positional.first().map(String::as_str);
    match cmd {
        None | Some("probe") => cmd_probe(),
        Some("info") => cmd_info(device_spec.as_deref(), verbose),
        Some("tls-test") => cmd_tls_test(device_spec.as_deref(), verbose),
        Some("capture-cal") => {
            let out = positional
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("clear.pgm"));
            cmd_capture(
                device_spec.as_deref(),
                false,
                true,
                timeout_secs,
                out,
                verbose,
                force,
            );
        }
        Some("capture") => {
            let out = positional
                .get(1)
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("fingerprint.pgm"));
            cmd_capture(
                device_spec.as_deref(),
                true,
                raw_12bit,
                timeout_secs,
                out,
                verbose,
                force,
            );
        }
        Some(other) => {
            eprintln!("Unknown subcommand: {other}");
            print_usage();
            std::process::exit(2);
        }
    }
}
