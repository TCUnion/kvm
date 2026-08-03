package usbgadget

import (
	"errors"
	"syscall"
)

// isEndpointDown reports whether err means the gadget endpoint was torn down by
// the host (reset, suspend, detach) rather than the write failing transiently.
//
// Reopening /dev/hidgN does not clear this state: the device node still exists
// and opens fine, but every subsequent write keeps failing the same way. Only
// rebinding the gadget to the UDC recovers it, so these errors have to reach the
// recovery callback instead of the plain reopen-on-next-write path.
func isEndpointDown(err error) bool {
	return errors.Is(err, syscall.ESHUTDOWN) ||
		errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ENODEV)
}

// SetOnHidEndpointDown sets the callback invoked when a HID write fails because
// the endpoint is down. This is distinct from SetOnHidDeviceMissing, which fires
// when the device node itself has disappeared and needs a different remedy.
func (u *UsbGadget) SetOnHidEndpointDown(f func(device string, err error)) {
	u.onHidEndpointDown = &f
}

func (u *UsbGadget) notifyHidEndpointDown(device string, err error) {
	if u.onHidEndpointDown == nil {
		return
	}
	(*u.onHidEndpointDown)(device, err)
}
