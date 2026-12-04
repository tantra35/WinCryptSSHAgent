package main

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/buptczq/WinCryptSSHAgent/capi"

	"github.com/Microsoft/go-winio"
	"github.com/buptczq/WinCryptSSHAgent/app"
	"github.com/buptczq/WinCryptSSHAgent/config"
	"github.com/buptczq/WinCryptSSHAgent/sshagent"
	"github.com/buptczq/WinCryptSSHAgent/utils"
	"github.com/kayrus/putty"
	"github.com/lxn/walk"
	"github.com/spf13/cobra"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
)

const agentTitle = "WinCrypt SSH Agent v1.1.9"

var (
	flagVerbose            int
	flagInstallHVService   bool
	flagUninstallHVService bool
	flagDisableCapi        bool
	flagDisablePINCache    bool
	flagAllowMultiple      bool
	flagListSockets        bool
	flagKeys               []string
	rootCmd                *cobra.Command
)

const instanceMutexName = `Local\WinCryptSSHAgent.Mutex`

// acquireInstanceMutex tries to take ownership of the per-session instance
// mutex. allowMultiple permits running alongside the owner (the handle is
// still kept open so the process keeps a reference for its whole lifetime).
func acquireInstanceMutex(allowMultiple bool) (windows.Handle, error) {
	name, err := windows.UTF16PtrFromString(instanceMutexName)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateMutex(nil, false, name)
	if h == 0 {
		return 0, err
	}
	if allowMultiple {
		return h, nil
	}
	event, waitErr := windows.WaitForSingleObject(h, 0)
	if waitErr != nil {
		windows.CloseHandle(h)
		return 0, fmt.Errorf("failed to check instance mutex: %v", waitErr)
	}
	switch event {
	case windows.WAIT_OBJECT_0:
		return h, nil
	case uint32(windows.WAIT_TIMEOUT):
		windows.CloseHandle(h)
		return 0, fmt.Errorf("another %s instance is already running (use --allow-multiple to override)", agentTitle)
	default:
		windows.CloseHandle(h)
		return 0, fmt.Errorf("failed to check instance mutex: unexpected wait event %d", event)
	}
}

func installService() {
	if !utils.IsAdmin() {
		err := utils.RunMeElevated()
		if err != nil {
			walk.MsgBox(nil, "Install Service Error:", err.Error(), walk.MsgBoxIconError)
		}
		return
	}

	err := winio.RunWithPrivilege(winio.SeRestorePrivilege, func() error {
		gcs, err := registry.OpenKey(registry.LOCAL_MACHINE, utils.HyperVServiceRegPath, registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		defer gcs.Close()
		agentSrv, _, err := registry.CreateKey(gcs, utils.HyperVServiceGUID.String(), registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		err = agentSrv.SetStringValue("ElementName", "WinCryptSSHAgent")
		if err != nil {
			return err
		}
		return nil
	})
	if err != nil {
		walk.MsgBox(nil, "Install Service Error:", err.Error(), walk.MsgBoxIconError)
	} else {
		walk.MsgBox(nil, "Install Service Success:", "Please reboot your computer to take effect!", walk.MsgBoxIconInformation)
	}
}

// uninstallService removes the Hyper-V Guest Communication Services registry
// key created by installService (-i). Mirror of the install path: same
// privilege handling (SeRestorePrivilege), same registry location.
// Success is silent: the elevated copy runs with -u from the tray flow, which
// shows its own single confirmation (vsock.go onServiceToggleClick), and a
// bare `agent -u` from a console needs no popup at all. Duplicate MsgBoxes
// (one from here, one from the caller) were reported as annoying.
func uninstallService() {
	if !utils.IsAdmin() {
		err := utils.RunMeElevated()
		if err != nil {
			walk.MsgBox(nil, "Uninstall Service Error:", err.Error(), walk.MsgBoxIconError)
		}
		return
	}

	err := winio.RunWithPrivilege(winio.SeRestorePrivilege, func() error {
		gcs, err := registry.OpenKey(registry.LOCAL_MACHINE, utils.HyperVServiceRegPath, registry.ALL_ACCESS)
		if err != nil {
			return err
		}
		defer gcs.Close()
		return registry.DeleteKey(gcs, utils.HyperVServiceGUID.String())
	})
	if err != nil {
		walk.MsgBox(nil, "Uninstall Service Error:", err.Error(), walk.MsgBoxIconError)
	}
}

func initDebugLog() {
	home, err := os.UserHomeDir()
	if err != nil {
		return
	}
	f, err := os.OpenFile(filepath.Join(home, "WCSA_DEBUG.log"), os.O_WRONLY|os.O_CREATE|os.O_SYNC|os.O_APPEND, 0664)
	if err != nil {
		return
	}
	err = windows.SetStdHandle(windows.STD_OUTPUT_HANDLE, windows.Handle(f.Fd()))
	if err != nil {
		return
	}
	err = windows.SetStdHandle(windows.STD_ERROR_HANDLE, windows.Handle(f.Fd()))
	if err != nil {
		return
	}
	os.Stdout = f
	os.Stderr = f
}

func main() {
	rootCmd = &cobra.Command{
		Use:   "WinCryptSSHAgent [keys.ppk...]",
		Short: agentTitle,
		CompletionOptions: cobra.CompletionOptions{
			DisableDefaultCmd: true,
		},
		SilenceUsage:  true,
		SilenceErrors: true,
		RunE: func(cmd *cobra.Command, args []string) error {
			flagKeys = args
			return runAgent()
		},
	}
	// GUI binary: cobra's mousetrap prints help and os.Exit(1) after 5s when
	// launched by double-click from explorer - the agent IS meant to be
	// started that way, so disable the trap entirely.
	cobra.MousetrapHelpText = ""
	rootCmd.Flags().CountVarP(&flagVerbose, "verbose", "v", "verbosity (-vvv enables debug log)")
	rootCmd.Flags().BoolVarP(&flagInstallHVService, "install-hv-service", "i", false,
		"Install Hyper-V Guest Communication Services")
	rootCmd.Flags().BoolVarP(&flagUninstallHVService, "uninstall-hv-service", "u", false,
		"Remove Hyper-V Guest Communication Services (undo -i)")
	rootCmd.Flags().StringArrayP("agent", "a", nil,
		"external agent: launch|pipe (launch optional; bare pipe = agent already running; repeatable)")
	rootCmd.Flags().BoolVar(&flagDisableCapi, "disable-capi", false, "Disable Windows Crypto API")
	rootCmd.Flags().BoolVar(&flagDisablePINCache, "disable-pin-cache", false,
		"Clear the Smart Card PIN Cache after each operation")
	rootCmd.Flags().BoolVar(&flagAllowMultiple, "allow-multiple", false, "Allow multiple agent instances")
	rootCmd.Flags().StringArray("socket", nil, "add/override a socket: type=name|path (repeatable)")
	rootCmd.Flags().StringArray("no-socket", nil, "disable a socket by name (repeatable)")
	rootCmd.Flags().StringP("config", "c", "", "path to config file (default: WinCryptSSHAgent.yaml next to the executable)")
	rootCmd.Flags().BoolVar(&flagListSockets, "list-sockets", false, "print resolved socket configuration and exit")

	if err := rootCmd.Execute(); err != nil {
		if err == errExitSilently {
			return
		}
		walk.MsgBox(nil, agentTitle, err.Error(), walk.MsgBoxIconError)
		log.Fatal(err)
	}
}

// errExitSilently is returned when a helper mode (--list-sockets etc.)
// already printed its output and the agent must not start.
var errExitSilently = fmt.Errorf("exit silently")

const (
	externalAgentStartTimeout = 10 * time.Second
	externalAgentPollInterval = 300 * time.Millisecond
	// CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS: the child must survive
	// the agent exit and not flash a console window.
	procCreateDetached = 0x00000008 | 0x00000200
	// single request/response roundtrip budget
	externalAgentOpTimeout = 5 * time.Second
)

// ensureExternalAgent verifies the external agent pipe exists, launching
// the agent first when configured. The pipe is NEVER opened here: probing
// with connect+close poisons a pipe instance of one-shot servers like vkey
// (client vanished without a request) and the next real request hangs.
// os.Stat detects the pipe without connecting to it.
func ensureExternalAgent(ea config.ExternalAgent) error {
	pipeUp := func() bool {
		_, err := os.Stat(ea.Socket)
		return err == nil
	}
	if pipeUp() {
		return nil
	}
	if ea.Launch == "" {
		return fmt.Errorf("pipe %s: not found (agent not running?)", ea.Socket)
	}
	if lerr := launchAgent(ea); lerr != nil {
		return fmt.Errorf("pipe %s: launch %q: %w", ea.Socket, ea.Launch, lerr)
	}
	deadline := time.Now().Add(externalAgentStartTimeout)
	for {
		if pipeUp() {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("pipe %s: not found within %v after launching %q",
				ea.Socket, externalAgentStartTimeout, ea.Launch)
		}
		time.Sleep(externalAgentPollInterval)
	}
}

// pipeAgent forwards every request over a FRESH pipe connection: external
// agents like vkey serve exactly one request per connection and hang on
// reuse. Each operation has a deadline; a hung connection is closed and
// retried on a new one.
type pipeAgent struct {
	socket string
}

// withConn opens a fresh connection and runs fn inside it. Max 2 attempts:
// a wedged one-shot server (vkey) keeps the pipe instance of every timed-out
// connection dead, so each extra retry poisons another instance and deepens
// the wedge.
func (p *pipeAgent) withConn(fn func(c agent.ExtendedAgent) error) error {
	var lastErr error
	for attempt := 0; attempt < 2; attempt++ {
		f, err := os.OpenFile(p.socket, os.O_RDWR, os.ModeNamedPipe)
		if err != nil {
			lastErr = err
			time.Sleep(150 * time.Millisecond)
			continue
		}
		done := make(chan error, 1)
		go func() {
			defer f.Close()
			done <- fn(agent.NewClient(f).(agent.ExtendedAgent))
		}()
		select {
		case err := <-done:
			if err == nil {
				return nil
			}
			lastErr = err
		case <-time.After(externalAgentOpTimeout):
			f.Close() // unblocks the goroutine, kills the hung connection
			lastErr = fmt.Errorf("no response within %v", externalAgentOpTimeout)
		}
	}
	return lastErr
}

func (p *pipeAgent) List() ([]*agent.Key, error) {
	var keys []*agent.Key
	err := p.withConn(func(c agent.ExtendedAgent) error {
		var e error
		keys, e = c.List()
		return e
	})
	return keys, err
}

func (p *pipeAgent) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return p.SignWithFlags(key, data, 0)
}

func (p *pipeAgent) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	var sig *ssh.Signature
	err := p.withConn(func(c agent.ExtendedAgent) error {
		var e error
		sig, e = c.SignWithFlags(key, data, flags)
		return e
	})
	return sig, err
}

func (p *pipeAgent) Signers() ([]ssh.Signer, error) {
	var signers []ssh.Signer
	err := p.withConn(func(c agent.ExtendedAgent) error {
		var e error
		signers, e = c.Signers()
		return e
	})
	return signers, err
}

func (p *pipeAgent) Add(k agent.AddedKey) error {
	return p.withConn(func(c agent.ExtendedAgent) error { return c.Add(k) })
}

func (p *pipeAgent) Remove(key ssh.PublicKey) error {
	return p.withConn(func(c agent.ExtendedAgent) error { return c.Remove(key) })
}

func (p *pipeAgent) RemoveAll() error {
	return p.withConn(func(c agent.ExtendedAgent) error { return c.RemoveAll() })
}

func (p *pipeAgent) Lock(passphrase []byte) error {
	return p.withConn(func(c agent.ExtendedAgent) error { return c.Lock(passphrase) })
}

func (p *pipeAgent) Unlock(passphrase []byte) error {
	return p.withConn(func(c agent.ExtendedAgent) error { return c.Unlock(passphrase) })
}

func (p *pipeAgent) Extension(extensionType string, contents []byte) ([]byte, error) {
	var out []byte
	err := p.withConn(func(c agent.ExtendedAgent) error {
		var e error
		out, e = c.Extension(extensionType, contents)
		return e
	})
	return out, err
}

// launchAgent starts the external agent detached from this process
// (no console window, survives our exit, no handle inheritance).
func launchAgent(ea config.ExternalAgent) error {
	argv, err := splitCommandLine(ea.Launch)
	if err != nil {
		return err
	}
	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: procCreateDetached,
	}
	return cmd.Start()
}

// splitCommandLine splits a Windows command line into argv using the
// OS rules (CommandLineToArgvW), so quoted paths with spaces work.
func splitCommandLine(line string) ([]string, error) {
	ptr, err := windows.UTF16PtrFromString(line)
	if err != nil {
		return nil, err
	}
	var argc int32
	argvRaw, err := windows.CommandLineToArgv(ptr, &argc)
	if err != nil || argc == 0 {
		return nil, fmt.Errorf("can't parse command line %q: %w", line, err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(argvRaw)))
	argv := make([]string, 0, argc)
	for _, p := range argvRaw[:argc] {
		argv = append(argv, windows.UTF16ToString(p[:]))
	}
	return argv, nil
}

func runAgent() error {
	switch flagVerbose {
	case 3:
		os.Setenv("WCSA_DEBUG", "1")
	}

	if os.Getenv("WCSA_DEBUG") == "1" {
		initDebugLog()
	}

	if flagInstallHVService {
		installService()
		return nil
	}

	if flagUninstallHVService {
		uninstallService()
		return nil
	}

	// sockets + external agents: config file + CLI overrides
	configPath, _ := rootCmd.Flags().GetString("config")
	socketFlags, _ := rootCmd.Flags().GetStringArray("socket")
	noSocketFlags, _ := rootCmd.Flags().GetStringArray("no-socket")
	agentFlags, _ := rootCmd.Flags().GetStringArray("agent")
	sockets, agents, err := config.Resolve(configPath, socketFlags, noSocketFlags, agentFlags)
	if err != nil {
		walk.MsgBox(nil, agentTitle, err.Error(), walk.MsgBoxIconError)
		return errExitSilently
	}
	if os.Getenv("WCSA_DEBUG") == "1" || flagVerbose >= 2 {
		lf, _ := os.OpenFile("wcsa-resolved.log", os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0664)
		fmt.Fprintf(lf, "raw flags: config=%q sockets=%q no-sockets=%q agents=%q\n", configPath, socketFlags, noSocketFlags, agentFlags)
		fmt.Fprint(lf, config.FormatSockets(sockets))
		fmt.Fprint(lf, config.FormatAgents(agents))
		lf.Close()
	}
	if flagListSockets {
		walk.MsgBox(nil, agentTitle, config.FormatSockets(sockets)+config.FormatAgents(agents), walk.MsgBoxIconInformation)
		return errExitSilently
	}

	mutex, err := acquireInstanceMutex(flagAllowMultiple)
	if err != nil {
		walk.MsgBox(nil, agentTitle, err.Error(), walk.MsgBoxIconWarning)
		return errExitSilently
	}
	defer windows.CloseHandle(mutex)

	// hyper-v
	hvClient := false
	hvConn, err := utils.ConnectHyperV()
	if err == nil {
		hvConn.Close()
		hvClient = true
	}

	capi.SetDisablePINCache(flagDisablePINCache)

	// agent
	var ag agent.Agent
	if hvClient {
		ag = sshagent.NewHVAgent()
	} else if flagDisableCapi {
		ag = sshagent.NewKeyRingAgent()
	} else {
		cag := new(sshagent.CAPIAgent)
		defer cag.Close()
		defaultAgent := sshagent.NewKeyRingAgent()
		ag = sshagent.NewWrappedAgent(defaultAgent, []agent.Agent{agent.Agent(cag)})
	}

	for _, keyFile := range flagKeys {
		puttyKey, err := putty.NewFromFile(keyFile)
		if err != nil {
			continue
		}

		if puttyKey.Encryption != "none" {
			continue
		}

		privkey, err := puttyKey.ParseRawPrivateKey(nil)
		if err != nil {
			continue
		}

		ag.Add(agent.AddedKey{PrivateKey: privkey, Comment: puttyKey.Comment})
	}

	lexternalAgents := make([]agent.Agent, 0, len(agents))
	for _, ea := range agents {
		if lerr := ensureExternalAgent(ea); lerr != nil {
			walk.MsgBox(nil, "External agent: "+ea.DisplayName(), lerr.Error(), walk.MsgBoxIconWarning)
			continue
		}

		lexternalAgents = append(lexternalAgents, &pipeAgent{socket: ea.Socket})
	}

	if len(lexternalAgents) > 0 {
		ag = sshagent.NewWrappedAgent(ag, lexternalAgents)
	}

	// Key visibility filter ("Too many authentication failures" mitigation):
	// the server serves only enabled keys, while the keys dialog keeps seeing
	// the full list plus the filter to toggle keys on/off.
	var kf *sshagent.KeyFilter
	kf, err = sshagent.NewKeyFilter(sshagent.DefaultKeyFilterPath())
	if err != nil {
		walk.MsgBox(nil, agentTitle, err.Error(), walk.MsgBoxIconWarning)
		kf = nil
	}
	servingAgent := ag
	if kf != nil {
		servingAgent = sshagent.NewKeyFilterAgent(ag, kf)
	}

	// systray
	ico, _ := walk.NewIconFromResourceId(2)
	mw, err := walk.NewMainWindow()
	if err != nil {
		log.Fatal(err)
	}

	// Create the notify icon and make sure we clean it up on exit.
	ni, err := walk.NewNotifyIcon(mw)
	if err != nil {
		log.Fatal(err)
	}
	defer ni.Dispose()
	utils.SetNotifier(ni)

	// Set the icon and a tool tip text.
	if err := ni.SetIcon(ico); err != nil {
		log.Fatal(err)
	}

	title := agentTitle
	if hvClient {
		title += " (Hyper-V)"
	}

	ni.SetToolTip(title)

	ctx, cancel := context.WithCancel(context.Background()) // context
	ctx = context.WithValue(ctx, "agent", ag)
	ctx = context.WithValue(ctx, "keyfilter", kf)
	ctx = context.WithValue(ctx, "hv", hvClient)
	server := &sshagent.Server{Agent: servingAgent}

	// application
	apps := make([]app.App, 0, len(sockets)+1)
	apps = append(apps, new(app.PubKeyView))
	for _, sc := range sockets {
		a, err := app.NewSocket(sc)
		if err != nil {
			walk.MsgBox(nil, agentTitle, err.Error(), walk.MsgBoxIconWarning)
			continue
		}
		apps = append(apps, a)
	}

	wg := new(sync.WaitGroup)
	for _, v := range apps {
		v.Menu(ni)
		wg.Add(1)
		go func(application app.App) {
			err := application.Run(ctx, server.SSHAgentHandler)
			if err != nil {
				walk.MsgBox(nil, application.Name()+" Error:", err.Error(), walk.MsgBoxIconWarning)
			}
			wg.Done()
		}(v)
	}

	// show systray
	// We put an exit action into the context menu.
	ni.ContextMenu().Actions().Add(walk.NewSeparatorAction())
	exitAction := walk.NewAction()
	ni.ContextMenu().Actions().Add(exitAction)
	exitAction.SetText("E&xit")
	exitAction.Triggered().Attach(func() {
		walk.App().Exit(0)
	})

	ni.SetVisible(true)
	mw.Run() // Run the message loop.

	cancel()
	done := make(chan struct{})
	go func() {
		wg.Wait()
		done <- struct{}{}
	}()
	select {
	case <-time.After(time.Second * 5):
	case <-done:
	}
	return nil
}
