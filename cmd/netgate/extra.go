package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"netgate/internal/jail"
	"netgate/internal/service"
)

func cmdUI(args []string) error {
	fs, cfgPath := newFlags("ui")
	printOnly := fs.Bool("print", false, "only print the link")
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.UI.Listen == "off" {
		return errors.New("the web UI is disabled (ui.listen: off)")
	}
	tokenFile := cfg.Resolve("data/ui-token")
	token, err := os.ReadFile(tokenFile)
	if err != nil {
		if errors.Is(err, os.ErrPermission) {
			return fmt.Errorf("%s is readable by administrators only: run `sudo netgate ui`", tokenFile)
		}
		return fmt.Errorf("%v (is `netgate run` running?)", err)
	}
	url := fmt.Sprintf("http://%s/?token=%s", cfg.UI.Listen, strings.TrimSpace(string(token)))
	fmt.Println(url)
	if *printOnly {
		return nil
	}
	switch runtime.GOOS {
	case "darwin":
		return exec.Command("open", url).Run()
	case "windows":
		return exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Run()
	}
	return nil
}

func cmdJail(args []string) error {
	fs, cfgPath := newFlags("jail")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: netgate jail [-config netgate.yaml] -- command [args...]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() == 0 {
		fs.Usage()
		os.Exit(2)
	}
	return execJail(*cfgPath, fs.Args())
}

func cmdShell(args []string) error {
	fs, cfgPath := newFlags("shell")
	fs.Parse(args)
	sh := os.Getenv("SHELL")
	if sh == "" {
		sh = "/bin/zsh"
	}
	return execJail(*cfgPath, []string{sh, "-l"})
}

func execJail(cfgPath string, argv []string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	_, portStr, err := net.SplitHostPort(cfg.Listen)
	if err != nil {
		return fmt.Errorf("listen %q: %w", cfg.Listen, err)
	}
	port, _ := strconv.Atoi(portStr)
	if c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", portStr), time.Second); err != nil {
		fmt.Fprintf(os.Stderr, "netgate jail: warning: netgate is not listening on 127.0.0.1:%s, programs in the jail will have no network\n", portStr)
	} else {
		c.Close()
	}
	fmt.Fprintf(os.Stderr, "netgate jail: network only through netgate (127.0.0.1:%d); direct connections, UDP and QUIC are blocked\n", port)
	return jail.Exec(argv, port, cfg.Jail.AllowLocalhost, cfg.Jail.AllowLocalPorts)
}

func cmdService(args []string) error {
	if len(args) == 0 {
		return errors.New("usage: netgate service install|uninstall [-config netgate.yaml]")
	}
	fs, cfgPath := newFlags("service " + args[0])
	fs.Parse(args[1:])
	switch args[0] {
	case "install":
		cfg, err := loadConfig(*cfgPath)
		if err != nil {
			return err
		}
		absCfg, err := filepath.Abs(cfg.Path)
		if err != nil {
			return err
		}
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		if exe, err = filepath.EvalSymlinks(exe); err != nil {
			return err
		}
		if exe, err = installBinary(exe); err != nil {
			return fmt.Errorf("copy the program for the service: %w", err)
		}
		if err := service.Install(exe, []string{"run", "-config", absCfg}); err != nil {
			return err
		}
		removeOldBinaries(exe)
		fmt.Printf("installed: %s run -config %s\nit starts at boot; open the UI with `netgate ui -config %s`\n", exe, absCfg, absCfg)
		if !cfg.Firewall.Enabled {
			fmt.Println("note: firewall.enabled is false, so only proxy/jail traffic is checked")
		}
		return nil
	case "uninstall":
		if err := service.Uninstall(); err != nil {
			return err
		}
		afterUninstall()
		fmt.Println("service removed")
		return nil
	}
	return fmt.Errorf("unknown service command %q", args[0])
}
