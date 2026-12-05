use goodix_533c::find_devices;

fn main() {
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
