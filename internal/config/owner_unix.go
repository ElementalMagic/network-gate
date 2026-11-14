//go:build !windows

package config

import (
	"os"
	"syscall"
)

func keepOwner(path string, like os.FileInfo) {
	if st, ok := like.Sys().(*syscall.Stat_t); ok && os.Geteuid() == 0 {
		_ = os.Chown(path, int(st.Uid), int(st.Gid))
	}
}
