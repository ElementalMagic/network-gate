// Package geo maps IP addresses to ISO 3166-1 alpha-2 country codes using an
// offline MaxMind-format database (DB-IP Country Lite or GeoLite2-Country).
package geo

import (
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/oschwald/maxminddb-golang"
)

// CountryDB resolves an IP address to an upper-case ISO alpha-2 country code.
type CountryDB interface {
	Country(ip netip.Addr) (string, bool)
}

// MMDB is a CountryDB backed by a .mmdb file.
type MMDB struct {
	r *maxminddb.Reader
}

func OpenMMDB(path string) (*MMDB, error) {
	r, err := maxminddb.Open(path)
	if err != nil {
		return nil, err
	}
	return &MMDB{r: r}, nil
}

func (m *MMDB) Close() error { return m.r.Close() }

// BuildInfo returns the database type and build date, for status output.
func (m *MMDB) BuildInfo() string {
	md := m.r.Metadata
	return fmt.Sprintf("%s, built %s", md.DatabaseType, time.Unix(int64(md.BuildEpoch), 0).UTC().Format("2006-01-02"))
}

func (m *MMDB) Country(ip netip.Addr) (string, bool) {
	if m == nil || !ip.IsValid() {
		return "", false
	}
	var rec struct {
		Country struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"country"`
		RegisteredCountry struct {
			ISOCode string `maxminddb:"iso_code"`
		} `maxminddb:"registered_country"`
	}
	if err := m.r.Lookup(net.IP(ip.Unmap().AsSlice()), &rec); err != nil {
		return "", false
	}
	cc := rec.Country.ISOCode
	if cc == "" {
		cc = rec.RegisteredCountry.ISOCode
	}
	if cc == "" {
		return "", false
	}
	return strings.ToUpper(cc), true
}

// DownloadDBIP fetches the free DB-IP "IP to Country Lite" database
// (CC BY 4.0, https://db-ip.com) for the current month, falling back to the
// previous month, and atomically writes it to dest.
func DownloadDBIP(ctx context.Context, dest string) (string, error) {
	now := time.Now().UTC()
	var lastErr error
	for _, t := range []time.Time{now, now.AddDate(0, -1, 0)} {
		url := fmt.Sprintf("https://download.db-ip.com/free/dbip-country-lite-%04d-%02d.mmdb.gz", t.Year(), int(t.Month()))
		if err := download(ctx, url, dest); err != nil {
			lastErr = fmt.Errorf("%s: %w", url, err)
			continue
		}
		return url, nil
	}
	return "", lastErr
}

func download(ctx context.Context, url, dest string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return err
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %s", resp.Status)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(dest), ".mmdb-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, gz); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	db, err := OpenMMDB(tmp.Name())
	if err != nil {
		return fmt.Errorf("downloaded file is not a valid mmdb: %w", err)
	}
	db.Close()
	return os.Rename(tmp.Name(), dest)
}
