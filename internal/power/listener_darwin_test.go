//go:build cgo

package power

import (
	"runtime/cgo"
	"testing"
)

func TestPowerExportedCallbacks(t *testing.T) {
	var registered bool
	var capability uint32
	handle := cgo.NewHandle(listenerCallbacks{
		registered: func() { registered = true },
		changed:    func(bits uint32) { capability = bits },
	})
	defer handle.Delete()

	netgatePowerRegistered(powerHandle(handle))
	netgatePowerChanged(powerHandle(handle), 0x11)
	if !registered || capability != 0x11 {
		t.Fatalf("registered = %t, capabilities = %#x", registered, capability)
	}
}
