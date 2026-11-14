package localproxy

import (
	"strings"

	"golang.org/x/sys/windows/registry"
)

const internetSettings = `Software\Microsoft\Windows\CurrentVersion\Internet Settings`

// System returns the local proxies set in the Windows proxy settings of
// every signed-in user (their registry hives are loaded under HKEY_USERS;
// netgate runs as a service, whose own HKEY_CURRENT_USER is not theirs) and
// in the machine-wide settings.
func System() ([]Proxy, error) {
	users, err := registry.OpenKey(registry.USERS, "", registry.ENUMERATE_SUB_KEYS)
	if err != nil {
		return nil, err
	}
	sids, err := users.ReadSubKeyNames(-1)
	users.Close()
	if err != nil {
		return nil, err
	}
	var out []Proxy
	for _, sid := range sids {
		if strings.HasSuffix(sid, "_Classes") {
			continue
		}
		out = Merge(out, fromKey(registry.USERS, sid+`\`+internetSettings)...)
	}
	return Merge(out, fromKey(registry.LOCAL_MACHINE, internetSettings)...), nil
}

func fromKey(root registry.Key, path string) []Proxy {
	k, err := registry.OpenKey(root, path, registry.QUERY_VALUE)
	if err != nil {
		return nil
	}
	defer k.Close()
	if enabled, _, err := k.GetIntegerValue("ProxyEnable"); err != nil || enabled == 0 {
		return nil
	}
	server, _, err := k.GetStringValue("ProxyServer")
	if err != nil {
		return nil
	}
	return ParseWinINet(server)
}
