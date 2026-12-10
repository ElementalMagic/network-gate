package power

/*
#cgo LDFLAGS: -framework IOKit -framework CoreFoundation
#include <CoreFoundation/CoreFoundation.h>
#include <stdint.h>

int netgate_power_listen(uintptr_t handle, CFRunLoopRef loop);
void netgate_power_stop(CFRunLoopRef loop);
*/
import "C"

import (
	"context"
	"fmt"
	"runtime"
	"runtime/cgo"
)

type listenerCallbacks struct {
	changed    func(uint32)
	registered func()
}

func listen(ctx context.Context, notify func(Event), registered func()) error {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	loop := C.CFRunLoopGetCurrent()
	transition := powerTransition{}
	handle := cgo.NewHandle(listenerCallbacks{registered: registered, changed: func(capabilities uint32) {
		if event := transition.next(capabilities); event != 0 && ctx.Err() == nil {
			notify(event)
		}
	}})
	defer handle.Delete()
	done, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			C.netgate_power_stop(loop)
		case <-done:
		}
	}()
	code := C.netgate_power_listen(powerHandle(handle), loop)
	close(done)
	<-stopped
	return fmt.Errorf("IOPMConnection stopped (0x%08x)", uint32(code))
}

// An alias lets ordinary Go tests call the cgo entry points.
type powerHandle = C.uintptr_t

//export netgatePowerChanged
func netgatePowerChanged(handle C.uintptr_t, capabilities C.uint32_t) {
	cgo.Handle(handle).Value().(listenerCallbacks).changed(uint32(capabilities))
}

//export netgatePowerRegistered
func netgatePowerRegistered(handle C.uintptr_t) {
	cgo.Handle(handle).Value().(listenerCallbacks).registered()
}
