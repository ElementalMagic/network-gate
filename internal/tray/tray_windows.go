package tray

import (
	"errors"
	"fmt"
	"image"
	"runtime"
	"strings"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Item is a context menu entry. An Item without Text is a separator.
type Item struct {
	ID       int // passed to Options.Choose; unused for submenus
	Text     string
	Default  bool // shown in bold: what a click on the icon does
	Disabled bool
	Sub      []Item // makes the entry a submenu
}

// State is what the icon shows.
type State struct {
	Icon func(size int) *image.NRGBA // drawn at the size the taskbar needs
	Tip  string                      // tooltip; longer than 127 characters is cut
}

// Balloon is a notification from the icon (a toast on Windows 10 and 11).
type Balloon struct {
	Title string                      // up to 63 characters
	Text  string                      // up to 255 characters
	Icon  func(size int) *image.NRGBA // nil: the system "info" icon
}

type Options struct {
	// Class names the hidden window that owns the icon, and the mutex that
	// keeps one icon per user session. Find and Close locate it by Class.
	Class string
	// Open runs on a click on the icon or a notification, or Enter.
	Open func()
	// Menu returns the context menu; it runs on the window's thread, so it
	// must return quickly.
	Menu func() []Item
	// Choose runs with the ID of the chosen menu item.
	Choose func(id int)
}

// ErrRunning: another process already shows this icon in the session.
var ErrRunning = errors.New("tray: the icon is already shown by another process")

// Tray is a running icon. Its methods may be called from any goroutine.
type Tray struct {
	opt            Options
	hwnd           windows.HWND
	taskbarCreated uint32

	mu       sync.Mutex
	state    State
	balloons []Balloon
	quit     bool

	// Used only on the window's thread.
	added       bool
	icon        windows.Handle
	balloonIcon windows.Handle
	lastOpen    time.Time
}

// Set changes the icon and tooltip.
func (t *Tray) Set(s State) {
	t.mu.Lock()
	t.state = s
	t.mu.Unlock()
	t.post()
}

// Notify shows a notification.
func (t *Tray) Notify(b Balloon) {
	t.mu.Lock()
	t.balloons = append(t.balloons, b)
	t.mu.Unlock()
	t.post()
}

// Quit removes the icon; Run returns.
func (t *Tray) Quit() {
	t.mu.Lock()
	t.quit = true
	t.mu.Unlock()
	t.post()
}

func (t *Tray) post() { procPostMessageW.Call(uintptr(t.hwnd), msgUpdate, 0, 0) }

// Find returns the process that shows the icon of class in this session.
func Find(class string) (pid uint32, ok bool) {
	hwnd := findWindow(class)
	if hwnd == 0 {
		return 0, false
	}
	if _, err := windows.GetWindowThreadProcessId(hwnd, &pid); err != nil || pid == 0 {
		return 0, false
	}
	return pid, true
}

// Close asks the process that shows the icon of class to remove it and exit.
func Close(class string) bool {
	hwnd := findWindow(class)
	if hwnd == 0 {
		return false
	}
	r, _, _ := procPostMessageW.Call(uintptr(hwnd), wmClose, 0, 0)
	return r != 0
}

func findWindow(class string) windows.HWND {
	cls, err := windows.UTF16PtrFromString(class)
	if err != nil {
		return 0
	}
	hwnd, _, _ := procFindWindowW.Call(uintptr(unsafe.Pointer(cls)), 0)
	return windows.HWND(hwnd)
}

// current is the process's tray: the window procedure has no other way to
// reach it.
var current *Tray

var wndProcCallback = sync.OnceValue(func() uintptr { return windows.NewCallback(wndProc) })

// Run shows the icon and runs the window's message loop on the calling
// goroutine until Quit, or until the window is closed (also by Close from
// another process). started is called once the tray exists; set its first
// State there. Run returns ErrRunning if another process keeps showing the
// icon for 5 seconds (one that is exiting is waited for).
func Run(opt Options, started func(*Tray)) error {
	if current != nil {
		return errors.New("tray: already running in this process")
	}
	runtime.LockOSThread() // a window belongs to the thread that created it
	defer runtime.UnlockOSThread()

	// One icon per session. The mutex is owned by this (locked) thread
	// until Run returns, or abandoned if the process dies.
	mutexName, err := windows.UTF16PtrFromString(`Local\` + opt.Class)
	if err != nil {
		return err
	}
	mutex, err := windows.CreateMutex(nil, true, mutexName)
	if mutex == 0 {
		return fmt.Errorf("tray: mutex: %w", err)
	}
	defer windows.CloseHandle(mutex)
	if errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		ev, _ := windows.WaitForSingleObject(mutex, 5000)
		if ev != windows.WAIT_OBJECT_0 && ev != windows.WAIT_ABANDONED {
			return ErrRunning
		}
	}
	defer windows.ReleaseMutex(mutex)

	// Crisp icons and menus on high-DPI screens (Windows 10 1703+; older
	// systems scale the window up, which only blurs it).
	if procSetProcessDpiAwarenessContext.Find() == nil {
		procSetProcessDpiAwarenessContext.Call(dpiAwarenessPerMonitorV2)
	}

	t := &Tray{opt: opt}
	tbc, _ := windows.UTF16PtrFromString("TaskbarCreated")
	r, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbc)))
	t.taskbarCreated = uint32(r)
	current = t
	defer func() { current = nil }()

	inst, _, _ := procGetModuleHandleW.Call(0)
	cls, err := windows.UTF16PtrFromString(opt.Class)
	if err != nil {
		return err
	}
	wc := wndClassEx{WndProc: wndProcCallback(), Instance: windows.Handle(inst), ClassName: cls}
	wc.Size = uint32(unsafe.Sizeof(wc))
	if r, _, err := procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc))); r == 0 {
		return fmt.Errorf("tray: RegisterClassEx: %w", err)
	}
	defer procUnregisterClassW.Call(uintptr(unsafe.Pointer(cls)), inst)
	title, _ := windows.UTF16PtrFromString(opt.Class)
	// A hidden top-level window (not message-only): only top-level windows
	// receive TaskbarCreated when Explorer restarts.
	hwnd, _, err := procCreateWindowExW.Call(wsExToolWindow, uintptr(unsafe.Pointer(cls)), uintptr(unsafe.Pointer(title)),
		0, 0, 0, 0, 0, 0, 0, inst, 0)
	if hwnd == 0 {
		return fmt.Errorf("tray: CreateWindowEx: %w", err)
	}
	t.hwnd = windows.HWND(hwnd)
	if started != nil {
		started(t)
	}
	t.apply()

	var m msg
	for {
		r, _, err := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
		switch int32(r) {
		case -1:
			return fmt.Errorf("tray: GetMessage: %w", err)
		case 0: // WM_QUIT
			return nil
		}
		procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
		procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
	}
}

func wndProc(hwnd windows.HWND, msg uint32, wParam, lParam uintptr) uintptr {
	if t := current; t != nil && t.hwnd == hwnd {
		switch {
		case msg == msgNotify:
			t.onIcon(uint16(lParam), wParam)
			return 0
		case msg == msgUpdate:
			t.apply()
			return 0
		case msg == wmTimer && wParam == retryTimer:
			t.apply()
			return 0
		case msg == t.taskbarCreated && msg != 0:
			// Explorer (re)started, or the DPI changed: add the icon again.
			t.added = false
			t.apply()
			return 0
		case msg == wmDestroy:
			t.remove()
			procPostQuitMessage.Call(0)
			return 0
		}
	}
	r, _, _ := procDefWindowProcW.Call(uintptr(hwnd), uintptr(msg), wParam, lParam)
	return r
}

// onIcon handles a mouse or keyboard event on the icon (NOTIFYICON_VERSION_4:
// the event is in the low word of lParam, the anchor point in wParam).
func (t *Tray) onIcon(event uint16, wParam uintptr) {
	switch uint32(event) {
	case ninSelect, ninKeySelect, ninBalloonUserClick:
		// Enter may report both select events: one Open per half second.
		if time.Since(t.lastOpen) > 500*time.Millisecond && t.opt.Open != nil {
			t.lastOpen = time.Now()
			go t.opt.Open()
		}
	case wmContextMenu:
		t.showMenu(int32(int16(uint16(wParam))), int32(int16(uint16(wParam>>16))))
	}
}

func (t *Tray) showMenu(x, y int32) {
	if t.opt.Menu == nil {
		return
	}
	menu := buildMenu(t.opt.Menu())
	defer procDestroyMenu.Call(menu) // and its submenus
	// Without this the menu does not close when the user clicks elsewhere.
	procSetForegroundWindow.Call(uintptr(t.hwnd))
	id, _, _ := procTrackPopupMenu.Call(menu, tpmRightButton|tpmReturnCmd|tpmNoNotify,
		uintptr(x), uintptr(y), 0, uintptr(t.hwnd), 0)
	procPostMessageW.Call(uintptr(t.hwnd), wmNull, 0, 0)
	if id != 0 && t.opt.Choose != nil {
		go t.opt.Choose(int(id))
	}
}

func buildMenu(items []Item) uintptr {
	menu, _, _ := procCreatePopupMenu.Call()
	for _, it := range items {
		if it.Text == "" {
			procAppendMenuW.Call(menu, mfSeparator, 0, 0)
			continue
		}
		// "&" marks a keyboard shortcut in menu text.
		text, err := windows.UTF16PtrFromString(strings.ReplaceAll(it.Text, "&", "&&"))
		if err != nil {
			continue
		}
		flags := uintptr(mfString)
		if it.Disabled {
			flags |= mfGrayed
		}
		id := uintptr(it.ID)
		if len(it.Sub) > 0 {
			flags |= mfPopup
			id = buildMenu(it.Sub)
		}
		procAppendMenuW.Call(menu, flags, id, uintptr(unsafe.Pointer(text)))
		if it.Default && len(it.Sub) == 0 {
			procSetMenuDefaultItem.Call(menu, uintptr(it.ID), 0)
		}
	}
	return menu
}

// apply shows the latest state and pending notifications. Shell_NotifyIcon
// fails while Explorer starts (at logon): a timer retries until it works.
func (t *Tray) apply() {
	t.mu.Lock()
	s, quit := t.state, t.quit
	t.mu.Unlock()
	if quit {
		procDestroyWindow.Call(uintptr(t.hwnd))
		return
	}
	if s.Icon == nil {
		return
	}
	icon := makeIcon(s.Icon(systemMetric(smCxSmIcon)))
	nid := t.nid()
	nid.Flags = nifMessage | nifIcon | nifTip | nifShowTip
	nid.CallbackMessage = msgNotify
	nid.Icon = icon
	copyUTF16(nid.Tip[:], s.Tip)
	ok := false
	if t.added {
		ok = shellNotify(nimModify, &nid)
	}
	if !ok {
		shellNotify(nimDelete, &nid) // in case only the modify failed
		if ok = shellNotify(nimAdd, &nid); ok {
			nid.Version = notifyIconVersion4
			shellNotify(nimSetVersion, &nid)
		}
	}
	t.added = ok
	if ok {
		destroyIcon(t.icon)
		t.icon = icon
		procKillTimer.Call(uintptr(t.hwnd), retryTimer)
	} else {
		destroyIcon(icon)
		procSetTimer.Call(uintptr(t.hwnd), retryTimer, 2000, 0)
		return
	}

	t.mu.Lock()
	balloons := t.balloons
	t.balloons = nil
	t.mu.Unlock()
	for _, b := range balloons {
		t.showBalloon(b)
	}
}

func (t *Tray) showBalloon(b Balloon) {
	nid := t.nid()
	nid.Flags = nifInfo
	copyUTF16(nid.InfoTitle[:], b.Title)
	copyUTF16(nid.Info[:], b.Text)
	nid.InfoFlags = niifInfo
	var icon windows.Handle
	if b.Icon != nil {
		if icon = makeIcon(b.Icon(systemMetric(smCxIcon))); icon != 0 {
			nid.InfoFlags = niifUser | niifLargeIcon
			nid.BalloonIcon = icon
		}
	}
	shellNotify(nimModify, &nid)
	// The notification may still be showing the previous balloon icon.
	destroyIcon(t.balloonIcon)
	t.balloonIcon = icon
}

func (t *Tray) remove() {
	nid := t.nid()
	shellNotify(nimDelete, &nid)
	t.added = false
	procKillTimer.Call(uintptr(t.hwnd), retryTimer)
	destroyIcon(t.icon)
	destroyIcon(t.balloonIcon)
	t.icon, t.balloonIcon = 0, 0
}

func (t *Tray) nid() notifyIconData {
	n := notifyIconData{Wnd: t.hwnd, ID: 1}
	n.Size = uint32(unsafe.Sizeof(n))
	return n
}

func shellNotify(op uintptr, nid *notifyIconData) bool {
	r, _, _ := procShellNotifyIconW.Call(op, uintptr(unsafe.Pointer(nid)))
	return r != 0
}

// copyUTF16 fills dst with s, cut to fit with its terminating zero.
func copyUTF16(dst []uint16, s string) {
	u, err := windows.UTF16FromString(strings.ReplaceAll(s, "\x00", ""))
	if err != nil {
		return
	}
	u = u[:len(u)-1] // drop the terminator
	if len(u) > len(dst)-1 {
		u = u[:len(dst)-2]
		if n := len(u); n > 0 && u[n-1] >= 0xD800 && u[n-1] < 0xDC00 {
			u = u[:n-1] // do not split a surrogate pair
		}
		u = append(u, '…')
	}
	n := copy(dst, u)
	dst[n] = 0
}

func systemMetric(index uintptr) int {
	r, _, _ := procGetSystemMetrics.Call(index)
	if int32(r) <= 0 {
		return 16
	}
	return int(int32(r))
}

// makeIcon converts img into an icon with an alpha channel.
func makeIcon(img *image.NRGBA) windows.Handle {
	if img == nil {
		return 0
	}
	w, h := img.Rect.Dx(), img.Rect.Dy()
	bi := bitmapV5Header{
		Width: int32(w), Height: int32(h), // positive: rows go bottom-up
		Planes: 1, BitCount: 32, Compression: biBitfields,
		RedMask: 0x00ff0000, GreenMask: 0x0000ff00, BlueMask: 0x000000ff, AlphaMask: 0xff000000,
	}
	bi.Size = uint32(unsafe.Sizeof(bi))
	var bits unsafe.Pointer
	color, _, _ := procCreateDIBSection.Call(0, uintptr(unsafe.Pointer(&bi)), dibRGBColors, uintptr(unsafe.Pointer(&bits)), 0, 0)
	if color == 0 || bits == nil {
		return 0
	}
	defer procDeleteObject.Call(color)
	px := unsafe.Slice((*byte)(bits), w*h*4)
	// The AND mask, for drawing without alpha: 1 = transparent. Monochrome
	// bitmap rows are padded to 16 bits and go top-down.
	stride := (w + 15) / 16 * 2
	mask := make([]byte, stride*h)
	for y := 0; y < h; y++ {
		row := px[(h-1-y)*w*4:]
		for x := 0; x < w; x++ {
			c := img.NRGBAAt(img.Rect.Min.X+x, img.Rect.Min.Y+y)
			row[x*4], row[x*4+1], row[x*4+2], row[x*4+3] = c.B, c.G, c.R, c.A
			if c.A == 0 {
				mask[y*stride+x/8] |= 0x80 >> (x % 8)
			}
		}
	}
	maskBM, _, _ := procCreateBitmap.Call(uintptr(w), uintptr(h), 1, 1, uintptr(unsafe.Pointer(&mask[0])))
	if maskBM == 0 {
		return 0
	}
	defer procDeleteObject.Call(maskBM)
	ii := iconInfo{IsIcon: 1, Mask: windows.Handle(maskBM), Color: windows.Handle(color)}
	icon, _, _ := procCreateIconIndirect.Call(uintptr(unsafe.Pointer(&ii)))
	return windows.Handle(icon)
}

func destroyIcon(h windows.Handle) {
	if h != 0 {
		procDestroyIcon.Call(uintptr(h))
	}
}
