//! Bulk USB I/O backend for the Tactrix device, via libusb-1.0 (`rusb`).
//!
//! libusb-1.0 is cross-platform: it talks directly to the OS USB stack on
//! Linux/macOS, and on Windows transparently routes through whichever kernel
//! driver is bound to the device interface (`WinUSB.sys`, `libusbK.sys`,
//! `libusb0.sys`, or UsbDk).  That covers every host we care about, so this
//! is the only Tactrix bulk-IO implementation we ship.

use std::time::Duration;

use rusb::{DeviceHandle, GlobalContext};

use crate::error::TransportError;

/// libusb treats a timeout of 0 ms as "wait forever", and `rusb` truncates
/// sub-millisecond durations to 0, so never pass less than this.
const MIN_TIMEOUT: Duration = Duration::from_millis(1);

pub struct BulkIo {
    handle: DeviceHandle<GlobalContext>,
    ep_in: u8,
    ep_out: u8,
}

impl BulkIo {
    pub fn open(vid: u16, pid: u16, _timeout: Duration) -> Result<Self, TransportError> {
        let handle = rusb::open_device_with_vid_pid(vid, pid).ok_or_else(|| {
            TransportError::Io(std::io::Error::other(format!(
                "Tactrix not found (VID={vid:#06x} PID={pid:#06x})"
            )))
        })?;

        // Best-effort: detach kernel driver if any, set active config and
        // alt setting.  Errors are tolerated because the platform may have
        // already done these steps for us (e.g. WinUSB on Windows manages
        // configuration internally; macOS/Linux may need the detach).
        let _ = handle.set_auto_detach_kernel_driver(true);
        let _ = handle.set_active_configuration(1);
        let _ = handle.detach_kernel_driver(0);
        let _ = handle.detach_kernel_driver(1);

        // Openport 2.0 is a CDC composite: bulk endpoints live on
        // interface 1 (the CDC-Data interface), not on the control
        // interface 0.
        handle
            .claim_interface(1)
            .map_err(|e| TransportError::Io(std::io::Error::other(e)))?;
        let _ = handle.set_alternate_setting(1, 0);

        let (ep_in, ep_out) = find_bulk_endpoints(&handle)?;
        Ok(Self {
            handle,
            ep_in,
            ep_out,
        })
    }

    pub fn write_bulk(&mut self, buf: &[u8], timeout: Duration) -> Result<usize, TransportError> {
        let timeout = timeout.max(MIN_TIMEOUT);
        loop {
            match self.handle.write_bulk(self.ep_out, buf, timeout) {
                Err(rusb::Error::Interrupted) => continue,
                Err(e) => return Err(map_rusb_err(e)),
                Ok(n) => return Ok(n),
            }
        }
    }

    pub fn read_bulk(
        &mut self,
        buf: &mut [u8],
        timeout: Duration,
    ) -> Result<usize, TransportError> {
        let timeout = timeout.max(MIN_TIMEOUT);
        loop {
            match self.handle.read_bulk(self.ep_in, buf, timeout) {
                Err(rusb::Error::Interrupted) => continue,
                Err(e) => return Err(map_rusb_err(e)),
                Ok(n) => return Ok(n),
            }
        }
    }
}

impl Drop for BulkIo {
    fn drop(&mut self) {
        let _ = self.handle.release_interface(1);
    }
}

fn find_bulk_endpoints(handle: &DeviceHandle<GlobalContext>) -> Result<(u8, u8), TransportError> {
    let device = handle.device();
    let cfg = device
        .active_config_descriptor()
        .map_err(|e| TransportError::Io(std::io::Error::other(e)))?;
    for iface in cfg.interfaces() {
        for descr in iface.descriptors() {
            if descr.setting_number() != 0 {
                continue;
            }
            let mut in_ep = None;
            let mut out_ep = None;
            for ep in descr.endpoint_descriptors() {
                if ep.transfer_type() == rusb::TransferType::Bulk {
                    match ep.direction() {
                        rusb::Direction::In => in_ep.get_or_insert(ep.address()),
                        rusb::Direction::Out => out_ep.get_or_insert(ep.address()),
                    };
                }
            }
            if let (Some(i), Some(o)) = (in_ep, out_ep) {
                return Ok((i, o));
            }
        }
    }
    Err(TransportError::Io(std::io::Error::other(
        "Tactrix: no bulk IN/OUT endpoint pair on any interface",
    )))
}

fn map_rusb_err(e: rusb::Error) -> TransportError {
    if e == rusb::Error::Timeout {
        TransportError::Timeout
    } else {
        TransportError::Io(std::io::Error::other(e))
    }
}

pub fn count_attached(vid: u16, pid: u16) -> u32 {
    match rusb::DeviceList::new() {
        Ok(list) => list
            .iter()
            .filter(|d| {
                d.device_descriptor()
                    .map(|desc| desc.vendor_id() == vid && desc.product_id() == pid)
                    .unwrap_or(false)
            })
            .count() as u32,
        Err(_) => 0,
    }
}
