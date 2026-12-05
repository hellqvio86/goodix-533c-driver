use std::env;

use goodix_533c::find_devices;
use goodix_533c::usb::GoodixUsb;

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
        Ok(fw) => println!("Firmware version: {fw}"),
        Err(err) => {
            eprintln!("Failed to read firmware version: {err}");
            std::process::exit(1);
        }
    }

    match dev.query_mcu_state() {
        Ok(state) => println!("MCU state raw bytes: {:02x?}", state),
        Err(err) => {
            eprintln!("Failed to query MCU state: {err}");
            std::process::exit(1);
        }
    }
}

fn main() {
    let arg = env::args().nth(1);
    match arg.as_deref() {
        None | Some("probe") => cmd_probe(),
        Some("info") => cmd_info(),
        Some("-h" | "--help" | "help") => {
            println!("Usage: goodix-533c-driver [probe|info]");
            println!("  probe   List connected Goodix 53xc USB devices (default)");
            println!("  info    Query firmware version and MCU state (read-only)");
        }
        Some(other) => {
            eprintln!("Unknown subcommand: {other}");
            eprintln!("Usage: goodix-533c-driver [probe|info]");
            std::process::exit(2);
        }
    }
}
