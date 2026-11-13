package pfgate

import (
	"context"
	"log/slog"
	"strings"
)

// dryRun logs the pfctl commands the backend would run.
type dryRun struct {
	log    *slog.Logger
	anchor string
}

const dryRunPreview = 50 // table entries shown at info level

func (d *dryRun) Enable(context.Context) (string, error) {
	d.log.Info("pf dry-run: would enable pf", "cmd", "pfctl -E")
	return "<token>", nil
}

func (d *dryRun) Release(_ context.Context, token string) error {
	d.log.Info("pf dry-run: would release pf", "cmd", "pfctl -X "+token)
	return nil
}

func (d *dryRun) LoadRules(_ context.Context, ruleset string) error {
	d.log.Info("pf dry-run: would load the anchor ruleset", "cmd", "pfctl -a "+d.anchor+" -o none -f -", "ruleset", "\n"+ruleset)
	return nil
}

func (d *dryRun) ReplaceTable(_ context.Context, table string, entries []string) error {
	d.table("replace", table, entries)
	return nil
}

func (d *dryRun) AddTable(_ context.Context, table string, entries []string) error {
	d.table("add", table, entries)
	return nil
}

func (d *dryRun) table(cmd, table string, entries []string) {
	shown := entries
	if len(shown) > dryRunPreview {
		shown = shown[:dryRunPreview]
	}
	d.log.Info("pf dry-run: would "+cmd+" table entries", "cmd", "pfctl -a "+d.anchor+" -t "+table+" -T "+cmd+" -f -",
		"entries", len(entries), "content", strings.Join(shown, " "))
	if len(shown) < len(entries) {
		d.log.Debug("pf dry-run: full table content", "table", table, "content", strings.Join(entries, " "))
	}
}

func (d *dryRun) KillTable(_ context.Context, table string) error {
	d.log.Info("pf dry-run: would remove table", "cmd", "pfctl -a "+d.anchor+" -t "+table+" -T kill")
	return nil
}

func (d *dryRun) Verify(context.Context) error { return nil }

func (d *dryRun) Flush(context.Context) error {
	d.log.Info("pf dry-run: would remove the anchor's rules and tables", "cmd", "pfctl -a "+d.anchor+" -F all")
	return nil
}
