package kvm

import (
	"fmt"
	"os"
	"strings"
	"sync"
	"time"

	"kvm/internal/usbgadget"
)

var gadget *usbgadget.UsbGadget
var reinitLock sync.Mutex
var isReinitializing bool

const (
	// usbEndpointRecoveryCooldown is measured from the end of the previous
	// recovery: after a rebind the host needs time to re-enumerate, and the
	// writes that fail in the meantime must not trigger another rebind.
	usbEndpointRecoveryCooldown = 30 * time.Second
	// keyboardListenerCheckInterval is how often we make sure the keyboard HID
	// read listener is still alive.
	keyboardListenerCheckInterval = 5 * time.Second
)

var (
	endpointRecoveryLock       sync.Mutex
	isRecoveringEndpoint       bool
	lastEndpointRecoveryFinish time.Time
)

// initUsbGadget initializes the USB gadget.
// call it only after the config is loaded.
func initUsbGadget() {
	resp, _ := rpcGetSDMountStatus()
	if resp.Status == SDMountOK {
		if err := writeUmtprdConfFile(true); err != nil {
			usbLogger.Error().Err(err).Msg("failed to write umtprd conf file")
		}
	} else {
		if err := writeUmtprdConfFile(false); err != nil {
			usbLogger.Error().Err(err).Msg("failed to write umtprd conf file")
		}
	}

	gadget = usbgadget.NewUsbGadget(
		"kvm",
		config.UsbDevices,
		config.UsbConfig,
		usbLogger,
	)

	go func() {
		for {
			checkUSBState()
			time.Sleep(2500 * time.Millisecond)
		}
	}()

	applyGadgetCallbacks()

	// open the keyboard hid file to listen for keyboard events
	if err := gadget.OpenKeyboardHidFile(); err != nil {
		usbLogger.Error().Err(err).Msg("failed to open keyboard hid file")
	}

	// The keyboard listener dies in two ways that nothing else recovers from: a
	// failed write closes the file, and any gadget rebind replaces the hidg0
	// node under the still-open handle. Both leave LED state frozen until the
	// next successful write, if one ever comes.
	go func() {
		for {
			time.Sleep(keyboardListenerCheckInterval)
			if gadget == nil {
				continue
			}
			if err := gadget.EnsureKeyboardHidFile(); err != nil {
				usbLogger.Debug().Err(err).Msg("keyboard hid listener not available yet")
			}
		}
	}()
}

// applyGadgetCallbacks wires the gadget callbacks. Called on first init and
// again whenever rpcReinitializeUsbGadget recreates the gadget instance.
func applyGadgetCallbacks() {
	gadget.SetOnKeyboardStateChange(func(state usbgadget.KeyboardState) {
		if currentSession != nil {
			writeJSONRPCEvent("keyboardLedState", state, currentSession)
		}
	})

	// Set callback for HID device missing errors
	gadget.SetOnHidDeviceMissing(func(device string, err error) {
		usbLogger.Error().
			Str("device", device).
			Err(err).
			Msg("HID device missing, sending notification to client")

		if currentSession != nil {
			writeJSONRPCEvent("hidDeviceMissing", map[string]interface{}{
				"device": device,
				"error":  err.Error(),
			}, currentSession)
		}

		go func() {
			usbLogger.Info().Str("device", device).Msg("Attempting to reinitialize USB gadget due to missing HID device")
			if err := rpcReinitializeUsbGadget(); err != nil {
				usbLogger.Error().Err(err).Msg("Failed to auto-reinitialize USB gadget")
			}
		}()
	})

	gadget.SetOnHidEndpointDown(recoverUsbEndpoint)
}

// recoverUsbEndpoint rebinds the USB gadget after the host tore the endpoint
// down (ESHUTDOWN on a HID write). Reopening the hidg file cannot clear that
// state, so without this the HID devices stay dead until the whole process is
// restarted, which drops every active session.
func recoverUsbEndpoint(device string, cause error) {
	endpointRecoveryLock.Lock()
	if isRecoveringEndpoint || time.Since(lastEndpointRecoveryFinish) < usbEndpointRecoveryCooldown {
		endpointRecoveryLock.Unlock()
		return
	}
	isRecoveringEndpoint = true
	endpointRecoveryLock.Unlock()

	go func() {
		defer func() {
			endpointRecoveryLock.Lock()
			lastEndpointRecoveryFinish = time.Now()
			isRecoveringEndpoint = false
			endpointRecoveryLock.Unlock()
		}()

		usbLogger.Warn().Str("device", device).Err(cause).Msg("HID endpoint down, rebinding USB gadget")

		// Plain rebind rather than a reinit: it re-enumerates the device without
		// rewriting the config or unmounting virtual media, so an in-progress
		// install on the target machine survives the recovery.
		if err := gadget.RebindUsb(true); err != nil {
			usbLogger.Warn().Err(err).Msg("rebind failed, falling back to full USB gadget reinit")
			if err := rpcReinitializeUsbGadget(); err != nil {
				usbLogger.Error().Err(err).Msg("failed to recover USB endpoint")
			}
			return
		}

		// Drop the handles only now that the nodes are back. Resetting them
		// before the rebind, the way the reinit paths do, leaves them nil while
		// /dev/hidg* is missing: a concurrent report then takes the open path,
		// gets ENOENT and triggers the missing-device reinit, which has no rate
		// limit of its own and fights this recovery.
		gadget.ResetHIDFiles()

		// The mouse paths reopen lazily on the next report, but nothing writes to
		// the keyboard unless the user types, and its read listener stays down
		// until the file is open again. Restore it now rather than waiting.
		if err := gadget.OpenKeyboardHidFile(); err != nil {
			usbLogger.Warn().Err(err).Msg("failed to reopen keyboard hid file after rebind")
		}

		usbLogger.Info().Msg("USB endpoint recovered by rebind")
	}()
}

func initSystemInfo() {
	go func() {
		for {
			if !networkState.HasIPAssigned() {
				vpnLogger.Warn().Msg("waiting for network get IPv4 address, will retry in 3 seconds")
				time.Sleep(3 * time.Second)
				continue
			} else {
				break
			}
		}
		err := writeSystemInfoImg()
		if err != nil {
			usbLogger.Error().Err(err).Msg("failed to create system_info.img")
		}
	}()
}

func initAutoMountImage() {
	if config.AutoMountImage == nil || config.AutoMountImage.Filename == "" {
		return
	}

	go func() {
		// Wait for network to be ready (max 30s)
		for i := 0; i < 10; i++ {
			if !networkState.HasIPAssigned() {
				vpnLogger.Warn().Msg("waiting for network for auto-mount, will retry in 3 seconds")
				time.Sleep(3 * time.Second)
				continue
			}
			break
		}

		// If source is SD, wait for SD card to be available (max 30s)
		if config.AutoMountImage.Source == "sd" {
			sdReady := false
			for i := 0; i < 10; i++ {
				sdStatus, err := rpcGetSDMountStatus()
				if err == nil && sdStatus.Status == SDMountOK {
					sdReady = true
					break
				}
				usbLogger.Warn().Int("attempt", i+1).Msg("waiting for SD card for auto-mount")
				time.Sleep(3 * time.Second)
			}
			if !sdReady {
				usbLogger.Warn().Msg("SD card not available for auto-mount after 30s, skipping")
				return
			}
		}

		// Check if there's already a mounted image
		mediaState, _ := rpcGetVirtualMediaState()
		if mediaState != nil && mediaState.Filename != "" {
			usbLogger.Info().Msgf("auto-mount skipped: %s is already mounted", mediaState.Filename)
			return
		}

		// Determine mode from file extension
		mode := Disk
		if strings.HasSuffix(strings.ToLower(config.AutoMountImage.Filename), ".iso") {
			mode = CDROM
		}

		var err error
		if config.AutoMountImage.Source == "sd" {
			err = rpcMountWithSDStorage(config.AutoMountImage.Filename, mode)
		} else {
			err = rpcMountWithStorage(config.AutoMountImage.Filename, mode)
		}
		if err != nil {
			usbLogger.Error().Err(err).Msgf("failed to auto-mount %s", config.AutoMountImage.Filename)
			// Clear auto-mount config if file not found
			if strings.Contains(err.Error(), "file does not exist") || strings.Contains(err.Error(), "no such file") {
				usbLogger.Warn().Msg("auto-mount image not found, clearing auto-mount config")
				config.AutoMountImage = nil
				SaveConfig()
			}
		} else {
			usbLogger.Info().Msgf("auto-mounted %s as %s from %s", config.AutoMountImage.Filename, mode, config.AutoMountImage.Source)
		}
	}()
}
func rpcKeyboardReport(modifier uint8, keys []uint8) error {
	return gadget.KeyboardReport(modifier, keys)
}

func rpcKeypressReport(key uint8, press bool) error {
	return gadget.KeypressReport(key, press)
}

func rpcKeypressKeepAlive() error {
	return gadget.KeypressKeepAlive()
}

func rpcAbsMouseReport(x, y int, buttons uint8) error {
	return gadget.AbsMouseReport(x, y, buttons)
}

func rpcRelMouseReport(dx, dy int8, buttons uint8) error {
	return gadget.RelMouseReport(dx, dy, buttons, 0)
}

func rpcWheelReport(wheelY int8, mouseMode string) error {
	if mouseMode == "relative" {
		return gadget.RelMouseReport(0, 0, 0, wheelY)
	}
	return gadget.AbsMouseWheelReport(wheelY)
}

func rpcGetKeyboardLedState() (state usbgadget.KeyboardState) {
	return gadget.GetKeyboardState()
}

var usbState = "unknown"

func rpcGetUSBState() (state string) {
	return gadget.GetUsbState(config.UsbEnhancedDetection)
}

func triggerUSBStateUpdate() {
	go func() {
		if currentSession == nil {
			usbLogger.Info().Msg("No active RPC session, skipping update state update")
			return
		}
		writeJSONRPCEvent("usbState", usbState, currentSession)
	}()
}

func checkUSBState() {
	newState := gadget.GetUsbState(config.UsbEnhancedDetection)
	if newState == usbState {
		return
	}
	usbState = newState

	usbLogger.Info().Str("from", usbState).Str("to", newState).Msg("USB state changed")
	requestDisplayUpdate(true)
	triggerUSBStateUpdate()
}

func rpcSendUsbWakeupSignal() error {
	err := os.WriteFile("/sys/class/udc/ffb00000.usb/srp", []byte("1"), 0644)
	if err != nil {
		return err
	}
	return nil
}

// rpcReinitializeUsbGadget reinitializes the USB gadget
func rpcReinitializeUsbGadget() error {
	reinitLock.Lock()
	if isReinitializing {
		reinitLock.Unlock()
		usbLogger.Warn().Msg("USB gadget reinitialization already in progress, skipping")
		return nil
	}
	isReinitializing = true
	reinitLock.Unlock()

	defer func() {
		reinitLock.Lock()
		isReinitializing = false
		reinitLock.Unlock()
	}()

	usbLogger.Info().Msg("reinitializing USB gadget (hard)")

	if gadget == nil {
		return fmt.Errorf("USB gadget not initialized")
	}

	mediaState, _ := rpcGetVirtualMediaState()
	if mediaState != nil && (mediaState.Filename != "" || mediaState.URL != "") {
		usbLogger.Info().Interface("mediaState", mediaState).Msg("virtual media mounted, unmounting before USB reinit")
		if err := rpcUnmountImage(); err != nil {
			usbLogger.Warn().Err(err).Msg("failed to unmount virtual media before USB reinit")
		}
	}

	// Close stale HID file descriptors before recreating the gadget.
	// Backported from upstream jetkvm/kvm commit 15dc380.
	gadget.ResetHIDFiles()

	// Recreate the gadget instance similar to program restart
	gadget = usbgadget.NewUsbGadget(
		"kvm",
		config.UsbDevices,
		config.UsbConfig,
		usbLogger,
	)

	// Reapply callbacks
	applyGadgetCallbacks()

	// Reopen keyboard HID file
	if err := gadget.OpenKeyboardHidFile(); err != nil {
		usbLogger.Warn().Err(err).Msg("failed to open keyboard hid file after reinit")
	}

	// Force a USB state update notification
	triggerUSBStateUpdate()

	initSystemInfo()
	initAutoMountImage()

	usbLogger.Info().Msg("USB gadget reinitialized successfully")
	return nil
}

// rpcReinitializeUsbGadgetSoft performs a lightweight refresh:
// reapply configuration and rebind without recreating the gadget instance.
func rpcReinitializeUsbGadgetSoft() error {
	usbLogger.Info().Msg("reinitializing USB gadget (soft)")

	if gadget == nil {
		return fmt.Errorf("USB gadget not initialized")
	}

	mediaState, _ := rpcGetVirtualMediaState()
	if mediaState != nil && (mediaState.Filename != "" || mediaState.URL != "") {
		usbLogger.Info().Interface("mediaState", mediaState).Msg("virtual media mounted, unmounting before USB soft reinit")
		if err := rpcUnmountImage(); err != nil {
			usbLogger.Warn().Err(err).Msg("failed to unmount virtual media before USB soft reinit")
		}
	}

	// Close stale HID file descriptors before rebinding USB.
	// Backported from upstream jetkvm/kvm commit 15dc380.
	gadget.ResetHIDFiles()

	// Update gadget configuration (will rebind USB inside)
	if err := gadget.UpdateGadgetConfig(); err != nil {
		usbLogger.Error().Err(err).Msg("failed to soft reinitialize USB gadget")
		return fmt.Errorf("failed to soft reinitialize USB gadget: %w", err)
	}

	// Reopen keyboard HID file
	if err := gadget.OpenKeyboardHidFile(); err != nil {
		usbLogger.Warn().Err(err).Msg("failed to reopen keyboard hid file after soft reinit")
	}

	// Force a USB state update notification
	triggerUSBStateUpdate()

	usbLogger.Info().Msg("USB gadget soft reinitialized successfully")
	return nil
}
