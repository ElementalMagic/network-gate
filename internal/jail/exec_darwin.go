package jail

import (
	"fmt"
	"os"
	"os/exec"
	"syscall"
)

const sandboxExec = "/usr/bin/sandbox-exec"

// Command builds the sandboxed command without running it.
func Command(argv []string, proxyPort int, allowLocalhost bool, localPorts []int) (*exec.Cmd, error) {
	if len(argv) == 0 {
		return nil, fmt.Errorf("jail: no command")
	}
	prog, err := exec.LookPath(argv[0])
	if err != nil {
		return nil, err
	}
	args := append([]string{"-p", Profile(proxyPort, allowLocalhost, localPorts), prog}, argv[1:]...)
	cmd := exec.Command(sandboxExec, args...)
	cmd.Env = Env(os.Environ(), proxyPort)
	return cmd, nil
}

// Exec replaces the current process with argv running inside the jail.
func Exec(argv []string, proxyPort int, allowLocalhost bool, localPorts []int) error {
	cmd, err := Command(argv, proxyPort, allowLocalhost, localPorts)
	if err != nil {
		return err
	}
	return syscall.Exec(sandboxExec, append([]string{"sandbox-exec"}, cmd.Args[1:]...), cmd.Env)
}
