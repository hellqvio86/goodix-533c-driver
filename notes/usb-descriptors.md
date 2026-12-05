# USB Descriptors — Goodix `27c6:533c`

Captured via `lsusb -v -d 27c6:533c` on Dell XPS 15 9500 (Fedora 45).

## Summary

| Field | Value |
| :--- | :--- |
| VID:PID | `27c6:533c` (`Shenzhen Goodix Technology Co.,Ltd. FingerPrint`) |
| USB Speed | Full Speed (`12 Mbps`), `bcdUSB 2.00`, `bcdDevice 1.00` |
| Device Class | `255` (Vendor Specific) |
| Configurations | `1` (`bConfigurationValue = 1`, Bus Powered + Remote Wakeup, `100 mA`) |
| Interfaces | `1` (`bInterfaceNumber = 0`, `bAlternateSetting = 0`, Class `0xff`) |
| Bulk OUT Endpoint | `0x01` (EP 1 OUT, Bulk, `wMaxPacketSize = 64`) |
| Bulk IN Endpoint | `0x83` (EP 3 IN, Bulk, `wMaxPacketSize = 64`) |
