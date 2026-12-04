package app

import (
	"context"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/Microsoft/go-winio"
	"github.com/Microsoft/go-winio/pkg/guid"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"github.com/lxn/walk"
)

var (
	vmWildCard, _ = guid.FromString("00000000-0000-0000-0000-000000000000")
)

// https://docs.microsoft.com/en-us/virtualization/hyper-v-on-windows/user-guide/make-integration-service
//$friendlyName = "WinCryptSSHAgent"
//$service = New-Item -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Virtualization\GuestCommunicationServices" -Name "22223333-facb-11e6-bd58-64006a7986d3"
//$service.SetValue("ElementName", $friendlyName)

type VSock struct {
	baseApp
	// stop closes to take down a running serveHvsock (service uninstalled
	// while the agent runs); rebuilt for the next start. Guarded by mu —
	// Run/wsl2Watcher poll on background goroutines, tray clicks run on the
	// UI thread.
	mu      sync.Mutex
	stop    chan struct{}
	running bool
}

type vSockWorker struct {
	l       net.Listener
	handler func(conn io.ReadWriteCloser)
}

func newVSockWorker(vmid string, handler func(conn io.ReadWriteCloser)) (*vSockWorker, error) {
	vmidGUID, err := guid.FromString(vmid)
	if err != nil {
		return nil, err
	}
	pipe, err := winio.ListenHvsock(&winio.HvsockAddr{
		VMID:      vmidGUID,
		ServiceID: utils.HyperVServiceGUID,
	})
	if err != nil {
		return nil, err
	}
	return &vSockWorker{
		l:       pipe,
		handler: handler,
	}, nil
}

func (s *vSockWorker) Run() {
	for {
		conn, err := s.l.Accept()
		if err != nil {
			return
		}
		go func() {
			s.handler(conn)
		}()
	}
}

func (s *vSockWorker) Close() {
	s.l.Close()
}

func vmidDiff(old, new []string) (add, del []string) {
	add = make([]string, 0)
	del = make([]string, 0)
	oldIDS := make(map[string]interface{})
	newIDS := make(map[string]interface{})
	for _, v := range old {
		oldIDS[v] = 0
	}
	for _, v := range new {
		newIDS[v] = 0
	}
	for _, v := range new {
		if _, ok := oldIDS[v]; !ok {
			add = append(add, v)
		}
	}
	for _, v := range old {
		if _, ok := newIDS[v]; !ok {
			del = append(del, v)
		}
	}
	return
}

func (s *VSock) wsl2Watcher(ctx context.Context, handler func(conn io.ReadWriteCloser)) {
	timeout := time.Second * 60
	ch := make(chan *utils.ProcessEvent, 1)
	pn, err := utils.NewProcessNotify("wslhost.exe", ch)
	if err != nil {
		// fallback to polling mode
		timeout = time.Second * 15
		println("ProcessNotify error:", err.Error())
	} else {
		pn.Start()
		defer pn.Stop()
	}
	lastVMIDs := make([]string, 0)
	workers := make(map[string]*vSockWorker)
	for {
		vmids := utils.GetVMIDs()
		add, del := vmidDiff(lastVMIDs, vmids)
		for _, v := range add {
			w, err := newVSockWorker(v, handler)
			if err != nil {
				continue
			}
			workers[v] = w
			go w.Run()
		}
		for _, v := range del {
			w := workers[v]
			if w != nil {
				w.Close()
				delete(workers, v)
			}
		}
		lastVMIDs = vmids
		select {
		case <-ctx.Done():
			return
		case <-ch:
		case <-time.After(timeout):
		}
	}
}

func (s *VSock) serveHvsock(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	s.mu.Lock()
	s.stop = make(chan struct{})
	stop := s.stop
	s.mu.Unlock()

	pipe, err := winio.ListenHvsock(&winio.HvsockAddr{
		VMID:      vmWildCard,
		ServiceID: utils.HyperVServiceGUID,
	})
	if err != nil {
		return err
	}

	s.running = true
	defer func() {
		pipe.Close()
		s.running = false
	}()

	go s.wsl2Watcher(ctx, handler)

	wg := new(sync.WaitGroup)
	// close the listener on agent exit OR on service uninstall (stop channel
	// closed by stopServing from the tray/CLI uninstall flow) — either
	// unblocks Accept below
	go func() {
		select {
		case <-ctx.Done():
		case <-stop:
		}
		pipe.Close()
	}()
	// loop
	for {
		conn, err := pipe.Accept()
		if err != nil {
			// go-winio's HvsockListener surfaces listener Close() during
			// shutdown as ErrFileClosed ("acceptex: file has already been
			// closed") wrapped in net.OpError — net.ErrClosed never matches.
			// Treat it as clean shutdown, same as pipe.go does with
			// ErrPipeListenerClosed; otherwise exit shows a bogus
			// "vsock Error" MsgBox.
			if errors.Is(err, net.ErrClosed) || errors.Is(err, winio.ErrFileClosed) {
				wg.Wait()
				return nil
			}
			return err
		}
		wg.Add(1)
		go func() {
			handler(conn)
			wg.Done()
		}()
	}
}

// Run starts the vsock listener once the Hyper-V Guest Communication Service
// is present and blocks until the agent exits. The service is checked at
// startup AND re-polled while the agent runs: installing it afterwards (tray
// offer or `agent -i`) makes the listener come up automatically, and
// uninstalling takes the listener down (stopServing) the same way — no agent
// restart needed in either direction.
func (s *VSock) Run(ctx context.Context, handler func(conn io.ReadWriteCloser)) error {
	isHV := ctx.Value("hv").(bool)
	if isHV {
		return nil
	}

	if !utils.CheckHvSocket() {
		return nil
	}

	const servicePollInterval = 15 * time.Second
	// Restart the listener whenever the service toggles away and back;
	// serveHvsock returns on uninstall (stop) or agent exit (ctx).
	for {
		if utils.CheckHVService() {
			if err := s.serveHvsock(ctx, handler); err != nil {
				return err
			}
			// serveHvsock returned: either the agent is exiting
			// (ctx cancelled -> final return) or the service was
			// uninstalled (stop closed -> fall through and wait
			// for it to come back).
			select {
			case <-ctx.Done():
				return nil
			default:
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(servicePollInterval):
		}
	}
}

// stopServing takes down a running vsock listener without touching the agent
// context (the agent keeps running). Called when the service is uninstalled
// while the agent is up; Run's poll loop will restart the listener if the
// service comes back.
func (s *VSock) stopServing() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stop != nil {
		close(s.stop)
		s.stop = nil
	}
}

func (s *VSock) Menu(ni *walk.NotifyIcon) {
	if !utils.CheckHvSocket() {
		return
	}

	laction := walk.NewAction()
	ni.ContextMenu().Actions().Add(laction)
	// vsock is THE WSL2 transport: the "wsl" unix socket on /mnt/c cannot be
	// connected from WSL2 (no AF_UNIX interop over drvfs, microsoft/WSL#5961).
	laction.SetText("Show WSL2 / " + s.Name() + " Settings")
	laction.Triggered().Attach(func() {
		s.onClick()
	})

	lcheckaction := walk.NewAction()
	ni.ContextMenu().Actions().Add(lcheckaction)
	lcheckaction.SetText("Check WSL2 / " + s.Name() + " Agent Status")
	lcheckaction.Triggered().Attach(func() {
		s.onCheckClick()
	})

	// The three items above are only meaningful with the service installed;
	// the toggle item below is always present and mirrors the service state
	// live (watcher below re-evaluates the key): Uninstall when present,
	// Install when absent, while Show/Check hide until installation. walk's
	// Action.SetText/SetVisible → raiseChanged → Menu.onActionChanged →
	// win.SetMenuItemInfo updates the popup menu in place; the menu is built
	// once at startup, no restart needed after install/uninstall from tray
	// or CLI.
	luninstall := walk.NewAction()
	ni.ContextMenu().Actions().Add(luninstall)
	luninstall.Triggered().Attach(func() {
		s.onServiceToggleClick()
	})
	s.syncServiceToggle(laction, lcheckaction, luninstall)
	// watcher lives for the whole process lifetime (the agent is a singleton
	// that runs until the user exits it)
	go func() {
		t := time.NewTicker(5 * time.Second)
		defer t.Stop()
		for range t.C {
			s.syncServiceToggle(laction, lcheckaction, luninstall)
		}
	}()
}

// syncServiceToggle brings the vsock menu items in line with the service
// state: service present -> Show/Check visible + "Uninstall" label;
// absent -> Show/Check hidden + "Install" label.
func (s *VSock) syncServiceToggle(lshow, lcheck, ltoggle *walk.Action) {
	installed := utils.CheckHVService()
	lshow.SetVisible(installed)
	lcheck.SetVisible(installed)
	if installed {
		ltoggle.SetText("Uninstall WSL2 / " + s.Name() + " Service")
	} else {
		ltoggle.SetText("Install WSL2 / " + s.Name() + " Service")
	}
}

func (s *VSock) onClick() {
	if !s.running {
		s.checkHvService()
		return
	}

	// WSL2: no AF_UNIX interop over /mnt/c (microsoft/WSL#5961) — the guest
	// reaches the agent over AF_VSOCK (CID 2 = host, port 0x22223333) and a
	// socat relay binds /tmp/wincrypt-hv.sock for SSH_AUTH_SOCK.
	// socat >= 1.7.4 is REQUIRED (VSOCK-CONNECT); no python fallback — keep
	// the setup honest: if socat is missing, the check at the end says so
	// plainly instead of silently degrading.
	help := `export SSH_AUTH_SOCK=/tmp/wincrypt-hv.sock
if ! ss -lnx | grep -q $SSH_AUTH_SOCK; then
  rm -f $SSH_AUTH_SOCK
  nohup socat UNIX-LISTEN:$SSH_AUTH_SOCK,fork VSOCK-CONNECT:2:0x22223333 >/tmp/wincrypt-relay.log 2>&1 &
  sleep 1
fi
ss -lnx | grep -q $SSH_AUTH_SOCK && echo "agent socket: $SSH_AUTH_SOCK" || { echo "FAILED: socat relay did not start. Install socat (sudo apt install socat) and rerun; details: /tmp/wincrypt-relay.log"; cat /tmp/wincrypt-relay.log 2>/dev/null >&2; }`
	if walk.MsgBox(nil, s.Name()+" (WSL2) (OK to copy):", help, walk.MsgBoxOKCancel) == utils.IDOK {
		utils.SetClipBoard(help)
	}
}

func (s *VSock) onCheckClick() {
	if !s.running {
		s.checkHvService()
		return
	}

	walk.MsgBox(nil, s.Name()+":", s.Name()+" agent is working (WSL2 transport)!", walk.MsgBoxOK)
}

// onServiceToggleClick handles the "Uninstall/Install WSL2 / vsock Service"
// menu item. The menu is built once, so the CURRENT service state decides the
// action at click time: present -> offer removal (-u), absent -> offer
// installation (-i). After -u the running listener is taken down immediately
// (stopServing) — Run's poll loop restarts it if the service comes back.
// The item label is kept in sync by the watcher in Menu().
func (s *VSock) onServiceToggleClick() {
	if !utils.CheckHVService() {
		if walk.MsgBox(nil, s.Name()+":", s.Name()+" service is not installed! Install it now?", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) == utils.IDOK {
			if err := utils.RunMeElevatedWithArgs("-i"); err != nil {
				walk.MsgBox(nil, "Install Service Error:", err.Error(), walk.MsgBoxIconError)
			}
		}
		return
	}

	if walk.MsgBox(nil, s.Name()+":", "Remove the "+s.Name()+" service (undo -i)?", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) == utils.IDOK {
		if err := utils.RunMeElevatedWithArgs("-u"); err != nil {
			walk.MsgBox(nil, "Uninstall Service Error:", err.Error(), walk.MsgBoxIconError)
			return
		}
		// The elevated -u copy removed the registry key; the listener in
		// THIS process must stop now, not on the next 15s poll tick.
		s.stopServing()
		walk.MsgBox(nil, s.Name()+":", s.Name()+" service removed and vsock listener stopped. It will restart automatically if the service is installed again.", walk.MsgBoxOK)
	}
}

func (s *VSock) checkHvService() {
	if utils.CheckHVService() {
		walk.MsgBox(nil, "Info:", s.Name()+" service is installed. The vsock listener starts automatically (polled every 15s); if it is not up yet, it will come up shortly.", walk.MsgBoxIconInformation)
		return
	}

	if walk.MsgBox(nil, s.Name()+":", s.Name()+" service is not installed! Install it now?", walk.MsgBoxOKCancel|walk.MsgBoxIconWarning) == utils.IDOK {
		if err := utils.RunMeElevatedWithArgs("-i"); err != nil {
			walk.MsgBox(nil, "Install Service Error:", err.Error(), walk.MsgBoxIconError)
		}
	}
}
