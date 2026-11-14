//go:build darwin

package pfgate

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const (
	pfctlPath    = "/sbin/pfctl"
	pfConfPath   = "/etc/pf.conf"
	pfctlTimeout = 30 * time.Second
)

func (b *Backend) run(ctx context.Context) error {
	h := hooks{interfaces: systemInterfaces, resolver: net.DefaultResolver}
	conf, confErr := os.ReadFile(pfConfPath)
	if confErr == nil && !anchorEvaluated(string(conf), b.anchor) {
		confErr = fmt.Errorf("%s does not evaluate anchor %q (the default file has `anchor \"com.apple/*\"`); restore it or choose an anchor it evaluates", pfConfPath, b.anchor)
	}
	if confErr == nil && b.opts.Redirect.Port != 0 && !anchorEvaluatedBy(string(conf), b.anchor, "rdr-anchor") {
		b.log.Warn("pf: "+pfConfPath+" has no `rdr-anchor \"com.apple/*\"` (the default file has it), so connections cannot be redirected: rules limited to apps apply only to proxied and jailed programs",
			"anchor", b.anchor)
		b.opts.Redirect.Port = 0
	}
	if b.opts.DryRun {
		if confErr != nil {
			b.log.Warn("pf dry-run: a real run would fail", "err", confErr)
		}
		h.pf = &dryRun{log: b.log, anchor: b.anchor}
		return newSession(b, h).run(ctx)
	}
	if os.Geteuid() != 0 {
		return errors.New("pf backend needs root: run netgate with sudo or install it as a service")
	}
	if confErr != nil {
		return fmt.Errorf("pf: %w", confErr)
	}
	h.pf = &pfctl{anchor: b.anchor}
	s := newSession(b, h)
	s.h.sniff, s.h.pflog = s.sniffDNS, s.readPflog
	return s.run(ctx)
}

// pfctl changes pf by running pfctl(8).
type pfctl struct{ anchor string }

func (p *pfctl) run(ctx context.Context, stdin string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, pfctlTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, pfctlPath, args...)
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("pfctl %s: %w: %s", strings.Join(args, " "), err, pfctlNoise(string(out)))
	}
	return string(out), nil
}

// pfctlNoise drops the ALTQ notices macOS pfctl prints on every run.
func pfctlNoise(out string) string {
	var keep []string
	for _, l := range strings.Split(out, "\n") {
		if l = strings.TrimSpace(l); l != "" && !strings.Contains(l, "ALTQ") {
			keep = append(keep, l)
		}
	}
	return strings.Join(keep, "; ")
}

var tokenRE = regexp.MustCompile(`Token\s*:\s*(\d+)`)

func (p *pfctl) Enable(ctx context.Context) (string, error) {
	out, err := p.run(ctx, "", "-E")
	if err != nil {
		return "", err
	}
	m := tokenRE.FindStringSubmatch(out)
	if m == nil {
		return "", fmt.Errorf("pfctl -E printed no enable token: %s", pfctlNoise(out))
	}
	return m[1], nil
}

func (p *pfctl) Release(ctx context.Context, token string) error {
	_, err := p.run(ctx, "", "-X", token)
	return err
}

func (p *pfctl) LoadRules(ctx context.Context, ruleset string) error {
	// -o none: no optimizer, so pf rule numbers match the generated lines.
	_, err := p.run(ctx, ruleset, "-a", p.anchor, "-o", "none", "-f", "-")
	return err
}

func (p *pfctl) ReplaceTable(ctx context.Context, table string, entries []string) error {
	return p.table(ctx, "replace", table, entries)
}

func (p *pfctl) AddTable(ctx context.Context, table string, entries []string) error {
	return p.table(ctx, "add", table, entries)
}

func (p *pfctl) table(ctx context.Context, cmd, table string, entries []string) error {
	// Addresses go through stdin: tables can be far larger than argv allows.
	in := strings.Join(entries, "\n") + "\n"
	_, err := p.run(ctx, in, "-a", p.anchor, "-t", table, "-T", cmd, "-f", "-")
	return err
}

func (p *pfctl) KillTable(ctx context.Context, table string) error {
	_, err := p.run(ctx, "", "-a", p.anchor, "-t", table, "-T", "kill")
	return err
}

func (p *pfctl) Verify(ctx context.Context) error {
	info, err := p.run(ctx, "", "-s", "info")
	if err != nil {
		return err
	}
	if !strings.Contains(info, "Status: Enabled") {
		return errPFDisabled
	}
	main, err := p.run(ctx, "", "-s", "rules") // prints `anchor "com.apple/*" all`
	if err != nil {
		return err
	}
	if !anchorEvaluated(main, p.anchor) {
		return fmt.Errorf("the main ruleset no longer evaluates anchor %q (another program replaced it)", p.anchor)
	}
	return nil
}

func (p *pfctl) Flush(ctx context.Context) error {
	_, err := p.run(ctx, "", "-a", p.anchor, "-F", "all")
	return err
}
