//go:build cgo

#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOReturn.h>
#include "_cgo_export.h"

// These IOKit framework entry points are exported but their declarations are
// private (Apple's IOPMLibPrivate.h). IORegisterForSystemPower does not report
// DarkWake capabilities to ordinary clients.
typedef const struct __IOPMConnection *IOPMConnection;
typedef void (*power_callback)(void *, IOPMConnection, uint32_t, uint32_t);
extern IOReturn IOPMConnectionCreate(CFStringRef, uint32_t, IOPMConnection *);
extern IOReturn IOPMConnectionSetNotification(IOPMConnection, void *, power_callback);
extern IOReturn IOPMConnectionScheduleWithRunLoop(IOPMConnection, CFRunLoopRef, CFStringRef);
extern IOReturn IOPMConnectionUnscheduleFromRunLoop(IOPMConnection, CFRunLoopRef, CFStringRef);
extern IOReturn IOPMConnectionAcknowledgeEvent(IOPMConnection, uint32_t);
extern IOReturn IOPMConnectionRelease(IOPMConnection);

static void power_changed(void *handle, IOPMConnection conn, uint32_t token, uint32_t capabilities) {
    netgatePowerChanged((uintptr_t)handle, capabilities);
    IOPMConnectionAcknowledgeEvent(conn, token);
}

int netgate_power_listen(uintptr_t handle, CFRunLoopRef loop) {
    IOPMConnection conn;
    const uint32_t sleep_wake_interest = 0x1f; // kIOPMSleepWakeInterest
    IOReturn result = IOPMConnectionCreate(CFSTR("netgate"), sleep_wake_interest, &conn);
    if (result != kIOReturnSuccess) {
        return result;
    }
    result = IOPMConnectionSetNotification(conn, (void *)handle, power_changed);
    if (result == kIOReturnSuccess) {
        result = IOPMConnectionScheduleWithRunLoop(conn, loop, kCFRunLoopDefaultMode);
        if (result == kIOReturnSuccess) {
            netgatePowerRegistered(handle);
            CFRunLoopRun();
            IOPMConnectionUnscheduleFromRunLoop(conn, loop, kCFRunLoopDefaultMode);
        }
    }
    IOPMConnectionRelease(conn);
    return result;
}

void netgate_power_stop(CFRunLoopRef loop) {
    // Also works when cancellation arrives before CFRunLoopRun starts.
    CFRunLoopPerformBlock(loop, kCFRunLoopDefaultMode, ^{
        CFRunLoopStop(loop);
    });
    CFRunLoopWakeUp(loop);
}
