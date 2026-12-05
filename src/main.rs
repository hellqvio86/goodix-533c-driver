use std::env;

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

fn main() {
    let arg = env::args().nth(1);
    match arg.as_deref() {
        None | Some("probe") => cmd_probe(),
        Some("info") => cmd_info(),
        Some("tls-test") => cmd_tls_test(),
        Some("-h" | "--help" | "help") => {
            println!("Usage: goodix-533c-driver [probe|info|tls-test]");
            println!("  probe     List connected Goodix 53xc USB devices (default)");
            println!(
                "  info      Query firmware version, PSK status, chip ID, and OTP (read-only)"
            );
            println!("  tls-test  Run live in-process TLS-PSK handshake against 27c6:533c");
        }
        Some(other) => {
            eprintln!("Unknown subcommand: {other}");
            eprintln!("Usage: goodix-533c-driver [probe|info|tls-test]");
            std::process::exit(2);
        }
    }
}
