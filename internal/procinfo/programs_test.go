package procinfo

import (
	"os"
	"runtime"
	"slices"
	"testing"
)

const chromeApp = "/Applications/Google Chrome.app"

var macProcs = []Running{
	{PID: 1, Name: "launchd", Path: "/sbin/launchd"},
	{PID: 100, PPID: 1, Name: "Google Chrome", Path: chromeApp + "/Contents/MacOS/Google Chrome", User: true, Sockets: 3},
	{PID: 101, PPID: 100, Name: "Google Chrome Helper", Path: chromeApp + "/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper", User: true, Sockets: 5},
	{PID: 102, PPID: 100, Name: "Google Chrome Helper", Path: chromeApp + "/Contents/Frameworks/Google Chrome Framework.framework/Versions/1/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper", User: true},
	{PID: 200, PPID: 1, Name: "Terminal", Path: "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", User: true},
	{PID: 201, PPID: 200, Name: "login", Path: "/usr/bin/login", TTY: true},
	{PID: 202, PPID: 201, Name: "zsh", Path: "/bin/zsh", User: true, TTY: true},
	{PID: 203, PPID: 202, Name: "curl", Path: "/usr/bin/curl", User: true, TTY: true, Sockets: 1},
	{PID: 204, PPID: 202, Name: "Python", Path: "/opt/homebrew/Cellar/python@3.13/3.13.3/Frameworks/Python.framework/Versions/3.13/Resources/Python.app/Contents/MacOS/Python", User: true, TTY: true},
	{PID: 300, PPID: 1, Name: "Happ", Path: "/Applications/Happ.app/Contents/MacOS/Happ", User: true, Sockets: 40},
	{PID: 400, PPID: 1, Name: "mDNSResponder", Path: "/usr/sbin/mDNSResponder"},
	{PID: 500, PPID: 1, Name: "Notes", Path: "/Applications/Notes.app/Contents/MacOS/Notes", User: true},
	{PID: 501, PPID: 1, Name: "Notes", Path: "/Users/me/Downloads/Notes.app/Contents/MacOS/Notes", User: true},
	{PID: 600, PPID: 1, Name: "netgate-0123456789ab", Path: "/Library/Application Support/netgate/netgate-0123456789ab"},
	{PID: 601, PPID: 1, Name: "agent", Path: "/Users/me/.local/bin/agent", User: true},
	{PID: 700, PPID: 1, Name: "Spotify", Path: "/Applications/Spotify.app/Contents/MacOS/Spotify", User: true},
	{PID: 999, PPID: 1, Name: "self", Path: "/tmp/self", User: true},
}

func byEntry(list []Program) map[string]Program {
	m := map[string]Program{}
	for _, p := range list {
		if _, dup := m[p.Entry]; dup {
			panic("duplicate entry " + p.Entry)
		}
		m[p.Entry] = p
	}
	return m
}

func TestProgramsMac(t *testing.T) {
	list := Programs(slices.Clone(macProcs), 999)
	m := byEntry(list)

	chrome := m["Google Chrome"]
	if chrome.Kind != "app" || chrome.Category != CatBrowser || chrome.Processes != 3 || chrome.Sockets != 8 ||
		chrome.Path != chromeApp || chrome.Names[0] != "Google Chrome" || len(chrome.Names) != 2 || !chrome.User {
		t.Errorf("chrome = %+v", chrome)
	}
	for entry, cat := range map[string]string{
		"Terminal": CatDev, "zsh": CatCLI, "curl": CatCLI, "Python": CatCLI, "Happ": CatVPN,
		"mDNSResponder": CatSystem, "login": CatSystem, "agent": CatBackground, "Spotify": CatApp,
		"launchd": CatSystem,
	} {
		if got := m[entry].Category; got != cat {
			t.Errorf("%s: category %q, want %q (%+v)", entry, got, cat, m[entry])
		}
	}
	if m["Python"].Kind != "exe" {
		t.Errorf("a bundle inside a framework is not an app: %+v", m["Python"])
	}
	// login is part of the system, so it is skipped in the chain.
	if got := m["curl"].Via; !slices.Equal(got, []string{"zsh", "Terminal"}) {
		t.Errorf("curl via %v", got)
	}
	if got := m["Terminal"].Via; len(got) != 0 {
		t.Errorf("Terminal via %v", got)
	}
	// One Chrome runs from the Dock, a test one from a terminal: Terminal
	// does not cover Chrome, it only started some of it.
	mixed := append(slices.Clone(macProcs), Running{PID: 800, PPID: 202, Name: "Google Chrome", Path: chromeApp + "/Contents/MacOS/Google Chrome", User: true})
	mc := byEntry(Programs(mixed, 999))["Google Chrome"]
	if len(mc.Via) != 0 || !slices.Equal(mc.From, []string{"zsh", "Terminal"}) {
		t.Errorf("mixed chrome via %v from %v", mc.Via, mc.From)
	}
	// Same bundle name twice: full paths keep the choice exact.
	if _, ok := m["/Applications/Notes.app"]; !ok {
		t.Errorf("no path entry for the first Notes: %v", keys(m))
	}
	if _, ok := m["/Users/me/Downloads/Notes.app"]; !ok {
		t.Errorf("no path entry for the second Notes: %v", keys(m))
	}
	for e := range m {
		if e == "self" || e == "netgate-0123456789ab" {
			t.Errorf("netgate itself listed: %s", e)
		}
	}
	// Categories come in picker order.
	last := -1
	for _, p := range list {
		i := slices.Index(catOrder, p.Category)
		if i < last {
			t.Fatalf("not sorted by category: %s after %s", p.Category, catOrder[last])
		}
		last = i
	}

	// What the picker offers must match the processes in rules.
	helper := &Process{Ref: Ref{Name: macProcs[2].Name, Path: macProcs[2].Path}}
	if !helper.Matches([]string{chrome.Entry}) {
		t.Errorf("rule %q does not cover the Chrome helper", chrome.Entry)
	}
	downloaded := &Process{Ref: Ref{Name: "Notes", Path: macProcs[12].Path}}
	if downloaded.Matches([]string{"/Applications/Notes.app"}) || !downloaded.Matches([]string{"/Users/me/Downloads/Notes.app"}) {
		t.Error("path entries must tell the two Notes apart")
	}
	curl := &Process{Ref: Ref{Name: "curl", Path: "/usr/bin/curl"}, Ancestors: []Ref{
		{Name: "zsh", Path: "/bin/zsh"}, {Name: "login", Path: "/usr/bin/login"},
		{Name: "Terminal", Path: macProcs[4].Path},
	}}
	for _, v := range m["curl"].Via {
		if !curl.Matches([]string{v}) {
			t.Errorf("via entry %q does not cover curl", v)
		}
	}
}

func TestProgramsWindows(t *testing.T) {
	procs := []Running{
		{PID: 4, Name: "System"},
		{PID: 700, PPID: 4, Name: "services.exe", Path: `C:\Windows\System32\services.exe`},
		{PID: 800, PPID: 700, Name: "svchost.exe", Path: `C:\Windows\System32\svchost.exe`},
		{PID: 900, Name: "explorer.exe", Path: `C:\Windows\explorer.exe`, User: true},
		{PID: 1000, PPID: 900, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, Description: "Google Chrome", User: true, Sockets: 7},
		{PID: 1001, PPID: 1000, Name: "chrome.exe", Path: `C:\Program Files\Google\Chrome\Application\chrome.exe`, Description: "Google Chrome", User: true, Sockets: 2},
		{PID: 1100, PPID: 900, Name: "cmd.exe", Path: `C:\Windows\System32\cmd.exe`, Description: "Windows Command Processor", User: true},
		{PID: 1101, PPID: 1100, Name: "conhost.exe", Path: `C:\Windows\System32\conhost.exe`, Description: "Console Window Host", User: true},
		{PID: 1102, PPID: 1100, Name: "curl.exe", Path: `C:\Windows\System32\curl.exe`, Description: "curl executable", User: true},
		{PID: 1200, PPID: 900, Name: "Telegram.exe", Path: `C:\Users\me\AppData\Roaming\Telegram Desktop\Telegram.exe`, Description: "Telegram Desktop", User: true},
		{PID: 1300, PPID: 900, Name: "Notepad++.exe", Path: `C:\Program Files\Notepad++\notepad++.exe`, Description: "Notepad++", User: true},
		{PID: 1400, PPID: 700, Name: "AcmeUpdater.exe", Path: `C:\Program Files\Acme\AcmeUpdater.exe`},
		{PID: 1500, PPID: 900, Name: "tool.exe", Path: `D:\tools\tool.exe`, User: true},
		{PID: 1600, PPID: 700, Name: "netgate-0123456789ab.exe", Path: `C:\Program Files\netgate\netgate-0123456789ab.exe`},
	}
	m := byEntry(Programs(procs, 0))
	chrome := m["chrome.exe"]
	if chrome.Name != "Google Chrome" || chrome.Category != CatBrowser || chrome.Processes != 2 || chrome.Sockets != 9 || chrome.Kind != "exe" {
		t.Errorf("chrome = %+v", chrome)
	}
	if len(chrome.Via) != 0 {
		t.Errorf("explorer.exe is the system and must not be listed in via: %v", chrome.Via)
	}
	for entry, cat := range map[string]string{
		"cmd.exe": CatDev, "conhost.exe": CatSystem, "curl.exe": CatCLI, "Telegram.exe": CatChat,
		"Notepad++.exe": CatApp, "AcmeUpdater.exe": CatSystem, "tool.exe": CatBackground,
		"explorer.exe": CatSystem, "svchost.exe": CatSystem, "System": CatSystem,
	} {
		if got := m[entry].Category; got != cat {
			t.Errorf("%s: category %q, want %q (%+v)", entry, got, cat, m[entry])
		}
	}
	if got := m["curl.exe"].Via; !slices.Equal(got, []string{"cmd.exe"}) {
		t.Errorf("curl.exe via %v", got)
	}
	if _, ok := m["netgate-0123456789ab.exe"]; ok {
		t.Error("netgate itself listed")
	}
	p := &Process{Ref: Ref{Name: "chrome.exe", Path: procs[4].Path}}
	if !p.Matches([]string{chrome.Entry}) {
		t.Errorf("rule %q does not cover chrome.exe", chrome.Entry)
	}
}

func TestListRunningSelf(t *testing.T) {
	if runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("not supported")
	}
	procs, err := ListRunning()
	if err != nil {
		t.Fatal(err)
	}
	i := slices.IndexFunc(procs, func(r Running) bool { return r.PID == os.Getpid() })
	if i < 0 {
		t.Fatalf("own process missing among %d", len(procs))
	}
	if me := procs[i]; me.Path == "" || me.Name == "" || me.PPID == 0 {
		t.Errorf("own process: %+v", me)
	}
	if len(procs) < 10 {
		t.Errorf("only %d processes", len(procs))
	}
}

func keys(m map[string]Program) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	slices.Sort(out)
	return out
}
