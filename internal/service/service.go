// Package service installs netgate as a system service that starts at boot
// (launchd on macOS, the Service Control Manager on Windows) and runs it
// under the service manager.
//
// Every platform implements:
//
//	func Install(exe string, args []string) error // register exe+args to run at boot as root/LocalSystem, and start it
//	func Uninstall() error                        // stop and remove the service
//	func IsService() bool                         // true when running under the service manager
//	func Run(run func(ctx context.Context) error) error // run under the manager; ctx is cancelled on stop
package service

// Name is the service identifier.
const Name = "netgate"
