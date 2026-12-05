use std::env;
use std::path::PathBuf;
use std::time::Duration;

use goodix_533c::capture::{
    CalibrationParams, SENSOR_HEIGHT, SENSOR_WIDTH, calibrate, normalize_with_background,
    wait_and_capture_finger, write_pgm_u8, write_pgm_u12,
};
use goodix_533c::find_devices;
use goodix_533c::tls::{DEFAULT_PSK, GoodixTlsSession};
use goodix_533c::usb::GoodixUsb;

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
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

fn cmd_info() {
    let dev = match GoodixUsb::open_first() {
        Ok(dev) => dev,
        Err(err) => {
            eprintln!("Failed to open Goodix sensor: {err}");
            eprintln!("Hint: install udev/60-goodix-533c.rules or run with sudo.");
            std::process::exit(1);
        }
    };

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

    match dev.reset_sensor(20) {
        Ok((ok, num)) => println!("Sensor reset     : ok={ok}, id={num:?}"),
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

fn cmd_tls_test() {
    let dev = match GoodixUsb::open_first() {
        Ok(dev) => dev,
        Err(err) => {
            eprintln!("Failed to open Goodix sensor: {err}");
            std::process::exit(1);
        }
    };

    let _ = dev.nop();
    if let Err(err) = dev.reset_sensor(20) {
        eprintln!("Sensor reset failed: {err}");
        std::process::exit(1);
    }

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

fn cmd_capture(wait_finger: bool, out_path: PathBuf) {
    let dev = match GoodixUsb::open_first() {
        Ok(dev) => dev,
        Err(err) => {
            eprintln!("Failed to open Goodix sensor: {err}");
            std::process::exit(1);
        }
    };

    let _ = dev.nop();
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

    let mut tls = match GoodixTlsSession::connect(&dev, DEFAULT_PSK) {
        Ok(session) => session,
        Err(err) => {
            eprintln!("TLS-PSK handshake failed: {err}");
            std::process::exit(1);
        }
    };

    let bg = match calibrate(&dev, &mut tls, &mut calib) {
        Ok(bg) => bg,
        Err(err) => {
            eprintln!("Calibration failed: {err}");
            std::process::exit(1);
        }
    };

    if !wait_finger {
        if let Err(err) = write_pgm_u12(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &bg) {
            eprintln!("Failed to write {}: {err}", out_path.display());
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

    println!("Place finger on sensor (timeout 15s)...");
    let finger = match wait_and_capture_finger(&dev, &mut tls, &calib, Duration::from_secs(15)) {
        Ok(f) => f,
        Err(err) => {
            eprintln!("Finger capture failed: {err}");
            std::process::exit(1);
        }
    };
    let normalized = normalize_with_background(&finger, &bg);
    if let Err(err) = write_pgm_u8(&out_path, SENSOR_WIDTH, SENSOR_HEIGHT, &normalized) {
        eprintln!("Failed to write {}: {err}", out_path.display());
        std::process::exit(1);
    }
    println!(
        "Captured fingerprint ({}x{}) -> {}",
        SENSOR_WIDTH,
        SENSOR_HEIGHT,
        out_path.display()
    );
    let _ = dev.sleep_mode();
}

fn main() {
    let mut args = env::args().skip(1);
    match args.next().as_deref() {
        None | Some("probe") => cmd_probe(),
        Some("info") => cmd_info(),
        Some("tls-test") => cmd_tls_test(),
        Some("capture-cal") => {
            let out = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("clear.pgm"));
            cmd_capture(false, out);
        }
        Some("capture") => {
            let out = args
                .next()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from("fingerprint.pgm"));
            cmd_capture(true, out);
        }
        Some("-h" | "--help" | "help") => {
            println!("Usage: goodix-533c-driver [probe|info|tls-test|capture-cal|capture]");
            println!("  probe                  List connected Goodix 53xc USB devices (default)");
            println!("  info                   Query firmware, PSK status, chip ID, and OTP");
            println!("  tls-test               Run live in-process TLS-PSK handshake");
            println!("  capture-cal [OUT.pgm]  Capture background calibration frame (no finger)");
            println!("  capture [OUT.pgm]      Wait for finger and capture fingerprint PGM");
        }
        Some(other) => {
            eprintln!("Unknown subcommand: {other}");
            eprintln!("Usage: goodix-533c-driver [probe|info|tls-test|capture-cal|capture]");
            std::process::exit(2);
        }
    }
}
