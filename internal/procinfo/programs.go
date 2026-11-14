package procinfo

import (
	"cmp"
	"os"
	"slices"
	"strings"
)

// Running is one process in a ListRunning snapshot.
type Running struct {
	PID, PPID   int
	Name        string // executable base name
	Path        string // full executable path, "" if unknown
	User        bool   // started by a logged-in user rather than the system
	TTY         bool   // has a controlling terminal (macOS)
	Sockets     int    // connections to other hosts
	Description string // Windows: FileDescription from the version resource
}

// Program is what the rule editor offers to pick: an app bundle with all its
// helper processes, or an executable with all its running copies.
type Program struct {
	Entry     string   `json:"entry"` // goes into rule "apps" as is
	Name      string   `json:"name"`  // for people
	Path      string   `json:"path,omitempty"`
	Kind      string   `json:"kind"` // "app" (macOS bundle) or "exe"
	Category  string   `json:"category"`
	Processes int      `json:"processes"`
	Names     []string `json:"names"` // distinct process names, the main one first
	Sockets   int      `json:"sockets"`
	User      bool     `json:"user"`
	// Via lists the programs every process of this one was started from,
	// nearest first ("zsh", "Terminal"): a rule for any of them already
	// covers it. From also lists programs that started only some of them.
	Via  []string `json:"via,omitempty"`
	From []string `json:"from,omitempty"`
}

// Categories, in the order the picker shows them.
const (
	CatBrowser    = "browser"
	CatAI         = "ai"
	CatChat       = "chat"
	CatDev        = "dev"
	CatCLI        = "cli"
	CatApp        = "app"
	CatVPN        = "vpn"
	CatBackground = "background"
	CatSystem     = "system"
)

var catOrder = []string{CatBrowser, CatAI, CatChat, CatDev, CatCLI, CatApp, CatVPN, CatBackground, CatSystem}

// ListPrograms lists the running programs, netgate itself excluded.
func ListPrograms() ([]Program, error) {
	procs, err := ListRunning()
	if err != nil {
		return nil, err
	}
	return Programs(procs, os.Getpid()), nil
}

type group struct {
	Program
	key      string
	names    map[string]int
	tty      bool
	shell    bool // started from a shell or a terminal
	matchers []string
}

// Programs groups processes into programs, classifies them and works out
// which programs started which. Processes of netgate (self and anything
// named netgate*) are left out.
func Programs(procs []Running, self int) []Program {
	byPID := make(map[int]*Running, len(procs))
	for i := range procs {
		byPID[procs[i].PID] = &procs[i]
	}
	groups := map[string]*group{}
	groupOf := map[int]*group{}
	for i := range procs {
		p := &procs[i]
		if p.PID == self || isNetgate(p) {
			continue
		}
		key, kind, name, path := identify(p)
		g := groups[key]
		if g == nil {
			g = &group{key: key, names: map[string]int{}}
			g.Kind, g.Name, g.Path = kind, name, path
			groups[key] = g
		}
		if g.Path == "" {
			g.Path = path
		}
		g.Processes++
		g.Sockets += p.Sockets
		g.User = g.User || p.User
		g.tty = g.tty || p.TTY
		g.shell = g.shell || fromShell(p, byPID)
		if p.Description != "" && kind == "exe" && g.Name == trimExe(p.Name) && len(p.Description) <= 60 {
			g.Name = strings.TrimSpace(p.Description)
		}
		g.names[p.Name]++
		// Classify by the names people know: the bundle name and its main
		// executables (not helpers deep inside Frameworks), or the
		// executable name and its description.
		if kind == "exe" || strings.EqualFold(p.Path, path+"/Contents/MacOS/"+p.Name) {
			g.matchers = appendUnique(g.matchers, strings.ToLower(trimExe(p.Name)), strings.ToLower(strings.TrimSpace(p.Description)))
		}
		groupOf[p.PID] = g
	}

	list := make([]*group, 0, len(groups))
	for _, g := range groups {
		list = append(list, g)
	}
	setEntries(list)
	for _, g := range list {
		g.Category = classify(g)
		g.Names = mainFirst(g.names, g.Name)
	}

	// Via and From: walk each process's ancestors, skipping its own program
	// and the system (launchd, login, explorer.exe, services.exe).
	seenGroup := map[*group]bool{}
	for i := range procs {
		pid := procs[i].PID
		g := groupOf[pid]
		if g == nil {
			continue
		}
		var chain []string
		seen := map[int]bool{pid: true}
		for p := byPID[procs[i].PPID]; p != nil && !seen[p.PID] && len(seen) < 32; p = byPID[p.PPID] {
			seen[p.PID] = true
			if a := groupOf[p.PID]; a != nil && a != g && a.Category != CatSystem && !slices.Contains(chain, a.Entry) {
				chain = append(chain, a.Entry)
			}
		}
		if !seenGroup[g] {
			seenGroup[g] = true
			g.Via = chain
		} else {
			g.Via = slices.DeleteFunc(g.Via, func(e string) bool { return !slices.Contains(chain, e) })
		}
		for _, e := range chain {
			if !slices.Contains(g.From, e) && len(g.From) < 6 {
				g.From = append(g.From, e)
			}
		}
	}
	for _, g := range list {
		if len(g.Via) == 0 {
			g.Via = nil
		}
		if len(g.Via) > 4 {
			g.Via = g.Via[:4]
		}
	}

	slices.SortFunc(list, func(a, b *group) int {
		return cmp.Or(
			cmp.Compare(slices.Index(catOrder, a.Category), slices.Index(catOrder, b.Category)),
			cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)),
			cmp.Compare(a.key, b.key))
	})
	out := make([]Program, len(list))
	for i, g := range list {
		out[i] = g.Program
	}
	return out
}

// identify returns the program a process belongs to: the outermost app
// bundle that contains the executable (Chrome helpers belong to Google
// Chrome.app), or else the executable name.
func identify(p *Running) (key, kind, name, path string) {
	// Bundles inside frameworks (Python.framework/…/Python.app) are not apps.
	lower := strings.ToLower(p.Path)
	if i := strings.Index(lower, ".app/"); i >= 0 && strings.HasPrefix(p.Path, "/") && !strings.Contains(lower[:i], ".framework/") {
		bundle := p.Path[:i+len(".app")]
		return "app:" + strings.ToLower(bundle), "app", strings.TrimSuffix(baseName(bundle), ".app"), bundle
	}
	n := p.Name
	if n == "" {
		n = baseName(p.Path)
	}
	return "exe:" + strings.ToLower(n), "exe", trimExe(n), p.Path
}

// setEntries picks what goes into a rule: the bundle name ("Telegram") or
// the executable name ("curl", "chrome.exe"). Two bundles with the same name
// in different folders get their full paths so the choice stays exact.
func setEntries(list []*group) {
	count := map[string]int{}
	for _, g := range list {
		if g.Kind == "app" {
			count[strings.ToLower(g.Name)]++
		}
	}
	for _, g := range list {
		switch {
		case g.Kind == "app" && count[strings.ToLower(g.Name)] > 1:
			g.Entry = g.Path
		case g.Kind == "app":
			g.Entry = g.Name
		default:
			g.Entry = mostCommon(g.names)
		}
	}
}

func classify(g *group) string {
	lower := strings.ToLower(strings.ReplaceAll(g.Path, `\`, "/"))
	if slices.ContainsFunc(g.matchers, func(m string) bool { return slices.Contains(systemNames, m) }) {
		return CatSystem
	}
	// Short generic names ("session", "mail") are trusted only outside the
	// system folders or for the user's own processes.
	if g.User || !isSystemPath(lower) {
		names := appendUnique([]string{strings.ToLower(g.Name)}, g.matchers...)
		for _, c := range known {
			if slices.ContainsFunc(names, c.matches) {
				return c.cat
			}
		}
	}
	switch {
	case g.Kind == "exe" && (g.tty || g.shell) && g.User:
		return CatCLI
	case isSystemPath(lower):
		return CatSystem
	case g.Kind == "app" && (g.User || isAppsFolder(lower)):
		return CatApp
	case !g.User:
		return CatSystem
	case g.Kind == "app":
		return CatApp
	case looksLikeApp(lower):
		return CatApp
	}
	return CatBackground
}

func isSystemPath(p string) bool {
	if strings.Contains(p, "/system/applications/") {
		return false // Terminal, Mail, Messages… are ordinary apps
	}
	for _, pre := range []string{"/system/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/usr/bin/", "/bin/", "/library/apple/", "/private/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	// C:\Windows\…
	return len(p) > 3 && p[1] == ':' && strings.HasPrefix(p[2:], "/windows/")
}

// isAppsFolder: /Applications or ~/Applications.
func isAppsFolder(p string) bool { return strings.Contains(p, "/applications/") }

// systemNames are Windows shell and service processes that run in the
// user's session (and from a console, for conhost) but are not programs
// anyone writes rules for.
var systemNames = []string{"conhost", "console window host", "openconsole", "dllhost", "svchost", "runtimebroker",
	"backgroundtaskhost", "taskhostw", "sihost", "ctfmon", "searchhost", "searchapp", "explorer", "dwm", "csrss",
	"winlogon", "fontdrvhost", "smartscreen", "securityhealthsystray", "textinputhost", "startmenuexperiencehost",
	"shellexperiencehost", "applicationframehost", "lockapp", "useroobebroker", "crossdeviceresume", "widgets",
	"phoneexperiencehost", "gamebar", "gamebarftserver", "msedgewebview2"}

// looksLikeApp: Windows programs installed for people, not services.
func looksLikeApp(p string) bool {
	return strings.Contains(p, "/program files") || strings.Contains(p, "/appdata/local/") ||
		strings.Contains(p, "/appdata/roaming/") || strings.Contains(p, "/windowsapps/")
}

var shells = []string{"zsh", "bash", "sh", "fish", "nu", "tcsh", "csh", "ksh", "dash", "login",
	"cmd.exe", "powershell.exe", "pwsh.exe", "bash.exe", "wsl.exe", "windowsterminal.exe", "openconsole.exe"}

// fromShell reports whether a shell or a terminal started the process.
func fromShell(p *Running, byPID map[int]*Running) bool {
	seen := map[int]bool{}
	for a := byPID[p.PPID]; a != nil && !seen[a.PID] && len(seen) < 32; a = byPID[a.PPID] {
		seen[a.PID] = true
		if slices.Contains(shells, strings.ToLower(a.Name)) {
			return true
		}
	}
	return false
}

func isNetgate(p *Running) bool {
	n := strings.ToLower(trimExe(p.Name))
	return n == "netgate" || strings.HasPrefix(n, "netgate-")
}

func mainFirst(names map[string]int, main string) []string {
	out := make([]string, 0, len(names))
	for n := range names {
		out = append(out, n)
	}
	m := strings.ToLower(main)
	slices.SortFunc(out, func(a, b string) int {
		am, bm := strings.ToLower(trimExe(a)) == m, strings.ToLower(trimExe(b)) == m
		switch {
		case am && !bm:
			return -1
		case bm && !am:
			return 1
		}
		return cmp.Or(cmp.Compare(names[b], names[a]), cmp.Compare(a, b))
	})
	if len(out) > 8 {
		out = out[:8]
	}
	return out
}

func mostCommon(names map[string]int) string {
	best, n := "", -1
	for k, v := range names {
		if v > n || (v == n && k < best) {
			best, n = k, v
		}
	}
	return best
}

func appendUnique(list []string, items ...string) []string {
	for _, s := range items {
		if s != "" && !slices.Contains(list, s) {
			list = append(list, s)
		}
	}
	return list
}

func trimExe(n string) string {
	if strings.HasSuffix(strings.ToLower(n), ".exe") {
		return n[:len(n)-4]
	}
	return n
}

func baseName(p string) string { return p[strings.LastIndexAny(p, `/\`)+1:] }

// ---------- well-known programs ----------

type knownCat struct {
	cat      string
	exact    []string
	prefixes []string
}

func (c knownCat) matches(name string) bool {
	return slices.Contains(c.exact, name) ||
		slices.ContainsFunc(c.prefixes, func(p string) bool { return strings.HasPrefix(name, p) })
}

// Names are lower-case bundle names, executable names without ".exe" or
// Windows file descriptions. VPN comes first: "Cloudflare WARP" is a VPN,
// the "Warp" terminal is not.
var known = []knownCat{
	{CatVPN, []string{
		"happ", "hiddify", "hiddifycli", "v2rayn", "v2rayng", "v2raytun", "v2box", "nekoray", "nekobox",
		"throne", "sing-box", "xray", "v2ray", "clash", "clashx", "clashx pro", "clash verge", "clash-verge",
		"clash for windows", "clash nyanpasu", "flclash", "mihomo", "verge-mihomo", "wireguard", "wireguard-go",
		"openvpn", "openvpn connect", "outline", "amneziavpn", "amneziawg", "tunnelblick", "streisand", "foxray",
		"shadowrocket", "karing", "tailscale", "tailscaled", "protonvpn", "proton vpn", "nordvpn", "expressvpn",
		"mullvad vpn", "windscribe", "cloudflare warp", "warp-svc", "warp-taskbar", "surfshark", "adguard vpn",
		"adguardvpn", "lantern", "psiphon", "psiphon3", "tun2socks", "hysteria", "naive", "trojan",
		"shadowsocks", "ss-local", "sslocal", "privoxy", "outline client",
	}, []string{"happ", "hiddify", "v2ray", "clash", "nekoray", "amnezia", "wireguard", "openvpn", "sing-box", "xray", "protonvpn", "proton vpn"}},
	{CatBrowser, []string{
		"safari", "firefox", "chrome", "chromium", "msedge", "brave", "opera", "vivaldi", "arc", "yandex",
		"browser", "tor browser", "orion", "zen", "zen browser", "librewolf", "waterfox", "thorium",
		"duckduckgo", "dia", "comet", "floorp", "mullvad browser", "sidekick", "iexplore", "chatgpt atlas",
		"яндекс браузер", "yandex browser",
	}, []string{"google chrome", "microsoft edge", "firefox", "brave browser", "opera ", "vivaldi ", "chromium ", "safari technology"}},
	{CatAI, []string{
		"chatgpt", "claude", "perplexity", "copilot", "microsoft copilot", "ollama", "lm studio", "jan", "msty",
		"gemini", "deepseek", "grok", "codex", "le chat", "poe", "gigachat",
	}, nil},
	{CatChat, []string{
		"telegram", "telegram desktop", "whatsapp", "slack", "discord", "zoom.us", "zoom", "skype", "viber",
		"signal", "microsoft teams", "ms-teams", "teams", "messages", "facetime", "mattermost", "element",
		"wechat", "weixin", "line", "kakaotalk", "vk messenger", "max", "mail", "spark", "spark desktop",
		"outlook", "microsoft outlook", "olk", "thunderbird", "airmail", "mimestream", "canary mail",
		"rocket.chat", "webex", "tamtam", "icq", "threema", "session", "dingtalk", "lark", "feishu",
		"яндекс телемост", "телемост", "почта mail.ru",
	}, []string{"telegram", "whatsapp", "microsoft teams", "cisco webex", "discord", "zoom"}},
	{CatDev, []string{
		"terminal", "iterm2", "iterm", "warp", "ghostty", "alacritty", "kitty", "wezterm", "wezterm-gui",
		"hyper", "tabby", "rio", "windowsterminal", "windows terminal", "wt", "visual studio code", "code",
		"code - insiders", "cursor", "windsurf", "zed", "sublime text", "sublime_text", "xcode",
		"android studio", "studio64", "idea64", "goland64", "pycharm64", "webstorm64", "rider64", "clion64",
		"fleet", "nova", "bbedit", "github desktop", "githubdesktop", "sourcetree", "fork", "tower", "docker",
		"docker desktop", "postman", "insomnia", "bruno", "powershell", "pwsh", "cmd", "windows powershell",
		"windows command processor", "devenv", "kiro", "trae", "void", "antigravity", "tableplus",
	}, []string{"intellij idea", "visual studio", "android studio", "jetbrains", "pycharm", "goland", "webstorm", "rider", "clion", "phpstorm", "rubymine", "datagrip", "dataspell", "docker"}},
}
