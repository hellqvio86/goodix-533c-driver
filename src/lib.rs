//! Open-source Rust driver for Goodix 53xc USB fingerprint sensors (`27c6:533c`).

use nusb::MaybeFuture;

pub mod capture;
pub mod ffi;
pub mod protocol;
pub mod provision;
pub mod tls;
pub mod usb;

pub const GOODIX_VID: u16 = 0x27c6;

/// Verified Goodix USB product IDs.
/// Only `27c6:533c` (`GF5288_GM168SEC_APP_13016`) has live protocol and capture validation.
pub const SUPPORTED_PIDS: &[u16] = &[
    0x533c, // Dell XPS 15 9500 (verified)
];

#[derive(Debug, Clone)]
pub struct DeviceSummary {
    pub vendor_id: u16,
    pub product_id: u16,
    pub bus_number: u8,
    pub device_address: u8,
    pub product_string: Option<String>,
    pub manufacturer_string: Option<String>,
}

/// Enumerate connected Goodix 53xc fingerprint sensors via `nusb`.
pub fn find_devices() -> Result<Vec<DeviceSummary>, nusb::Error> {
    let mut matches = Vec::new();
    for dev in nusb::list_devices().wait()? {
        if dev.vendor_id() == GOODIX_VID && SUPPORTED_PIDS.contains(&dev.product_id()) {
            matches.push(DeviceSummary {
                vendor_id: dev.vendor_id(),
                product_id: dev.product_id(),
                bus_number: dev.busnum(),
                device_address: dev.device_address(),
                product_string: dev.product_string().map(str::to_owned),
                manufacturer_string: dev.manufacturer_string().map(str::to_owned),
            });
        }
    }
    Ok(matches)
}
