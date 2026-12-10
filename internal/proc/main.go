// Copyright 2025-2026 Jan Wrobel <jan@mixedbit.org>
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package proc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
	"golang.org/x/term"

	"github.com/wrr/drop/internal/config"
	"github.com/wrr/drop/internal/dns"
	"github.com/wrr/drop/internal/firewall"
	"github.com/wrr/drop/internal/ipc"
	"github.com/wrr/drop/internal/jailfs"
	"github.com/wrr/drop/internal/log"
	"github.com/wrr/drop/internal/pasta"
	"github.com/wrr/drop/internal/pty"
)

// Main handles main process logic for the 'drop run' command.
func Main() error {
	argsReceiver := ipc.NewArgsReceiver(3)

	args, err := argsReceiver.Recv()
	argsReceiver.Close()
	if err != nil {
		return err
	}
	paths := args.Paths
	cfg := args.Config

	if err := ensureCapSysAdmin(); err != nil {
		return err
	}

	// Created early, so an invalid rule fails early.
	var rules *firewall.RuleSet
	if cfg.Net.IsFirewallEnabled() {
		configDir := jailfs.ConfigDir(args.Paths.HostHome)
		if err := firewall.CreateMissingPresets(cfg.Net.Firewall, configDir); err != nil {
			return err
		}
		envSavedRuleFilePath := jailfs.EnvSavedRuleFilePath(args.Paths.HostHome, args.EnvId)
		rules, err = firewall.NewRuleSet(cfg.Net.Firewall, envSavedRuleFilePath)
		if err != nil {
			return err
		}
	}

	cmd := nsCommand(ProcInit)
	defer cmd.cleanup()

	// 1) For each stdin|out|err which is a terminal, we pass it as-is
	// to the init process, so it is also able to detect that fd is a
	// terminal. The terminal is then replaced with a new PTY created in
	// the sandbox.
	//
	// 2) For each stdin|out|err which is not a terminal, a pipe is
	// created and passed to the sandboxed process and a goroutine is
	// started to pass data between the original descriptor and this
	// pipe. This way, the original file is not passed directly to the
	// sandboxed process, and the sandboxed process cannot access and
	// modify it via /proc/self/fd/0|1|2.
	//
	// For stdout and stderr this is done by wrapping the original file
	// with the io.Writer interface, which makes cmd replace it with a
	// pipe and copy from it in a goroutine.
	//
	// Stdin is not wrapped this way, instead the copying is done by a
	// goroutine started by nsCmd. The reason is that cmd.Wait waits for
	// each goroutine it created before returning. If sandboxed process
	// terminates, we want drop to also terminate, not to wait for its
	// stdin to be closed first (for stdout|err we actually need to
	// wait, these descriptors are for sure closed when program
	// terminates and we want Drop to show any pending output).
	if !term.IsTerminal(0) {
		cmd.pipeStdin = true
	}
	if !term.IsTerminal(1) {
		cmd.stdout = struct{ io.Writer }{os.Stdout}
	}
	if !term.IsTerminal(2) {
		cmd.stderr = struct{ io.Writer }{os.Stderr}
	}
	cmd.beRoot = args.BeRoot
	cmd.killAfter = initKillAfter
	cmd.namespaces = syscall.CLONE_NEWNS |
		syscall.CLONE_NEWIPC |
		syscall.CLONE_NEWPID |
		syscall.CLONE_NEWCGROUP |
		syscall.CLONE_NEWNET

	// CAP_DAC_OVERRIDE and CAP_FOWNER are needed to mount overlayfs
	cmd.ambientCaps = []uintptr{
		unix.CAP_SYS_ADMIN,
		unix.CAP_DAC_OVERRIDE,
		unix.CAP_FOWNER,
	}
	if err := cmd.start(); err != nil {
		return err
	}

	var ptyReceiver *ipc.PtyReceiver
	if pty.PtyNeeded() {
		ptyReceiver, err = ipc.NewPtyReceiver(paths.PtySocket)
		if err != nil {
			return err
		}
		defer ptyReceiver.Close()
	}

	// Start pasta to provide network connectivity to the sandboxed process
	// in isolated network mode
	if cfg.Net.Mode == config.NetModeIsolated {
		// Don't pass extra capabilities to pasta. This process keeps
		// them for the DNS setup below.
		if err := clearAmbientCaps(); err != nil {
			return err
		}
		// Store Pasta pid and log files in tmp run dir, not in the main
		// paths.Run, because the default AppArmor policy shipped with pasta
		// and used on AppArmor-enabled Debian and openSUSE, as well as
		// SELinux policy on Fedora, allow write access to /tmp but do not
		// allow access to the user home.
		cleanPasta, err := pasta.Start(cmd.pid(), cfg.Net, paths.RunInTmp)
		if err != nil {
			return err
		}
		defer cleanPasta()
	}

	var fw *firewall.Firewall
	if cfg.Net.IsFirewallEnabled() {
		var logger *slog.Logger
		if cfg.Net.Firewall.IsLogEnabled() {
			logFile, err := log.OpenFile(filepath.Join(paths.LogDir, "firewall.log"))
			if err != nil {
				return err
			}
			defer logFile.Close()
			logger = log.New(logFile).With("pid", os.Getpid())
		} else {
			logger = slog.New(slog.DiscardHandler)
		}
		fw, err = firewall.New(cmd.pid(), cfg.Net.Firewall, rules, upstreamResolver(), logger)
		if err != nil {
			return err
		}
		defer fw.Stop()
		if ptyReceiver == nil {
			fw.DisablePrompts()
		}

		// Bind after pasta has brought up the loopback interface in the
		// sandbox.
		conn, err := dns.ListenLoopbackUDP(cmd.pid(), 53)
		if err != nil {
			return err
		}
		shutdown, err := dns.StartServer(conn, fw, logger)
		if err != nil {
			return err
		}
		defer shutdown()
	}

	// Only the firewall and DNS setup above need extra capabilities.
	if err := dropAllCaps(); err != nil {
		return err
	}

	// This must be done after network setup is finished. Args sending
	// is used inform the init process that the network setup is done
	// and a sandboxed program can be executed.
	if err := cmd.sendArgs(*args); err != nil {
		return err
	}

	type ptyResult struct {
		parentPty *os.File
		err       error
	}

	ptyCh := make(chan ptyResult, 1)
	if ptyReceiver != nil {
		// Run concurrently because it can block in case the child dies
		// before sending the pty.
		go func() {
			parentPty, err := ptyReceiver.Recv()
			ptyCh <- ptyResult{parentPty, err}
		}()
	}

	var ptyError error
	childCh := cmd.waitCh()

	for {
		select {
		case err := <-childCh:
			if ptyError != nil && !errors.Is(ptyError, io.EOF) {
				// EOF means child terminated, most likely due to some non
				// pty related reason, in all other cases ptyError takes
				// priority as it likely was the cause of the child failure.
				return fmt.Errorf("pty setup: %v", ptyError)
			}
			return err
		case result := <-ptyCh:
			ptyError = result.err
			var prompter *pty.Prompter
			if ptyError == nil {
				var cleanForwardPty func()
				prompter, cleanForwardPty, ptyError = pty.ForwardPty(result.parentPty)
				if cleanForwardPty != nil {
					defer cleanForwardPty()
				}
			}
			if fw != nil {
				if prompter != nil {
					fw.SetPrompter(prompter)
				} else {
					fw.DisablePrompts()
				}
			}
			if ptyError != nil {
				// We continue to wait for the child to exit in this select
				// loop.
				cmd.kill()
			}
		}
	}
}

// upstreamResolver returns the resolver the firewall uses for allowed
// DNS queries. End to end tests can point it at a test DNS server
// with DROP_TEST_FIREWALL_UPSTREAM_DNS=host:port.
func upstreamResolver() *net.Resolver {
	r := &net.Resolver{PreferGo: true}
	if addr := os.Getenv("DROP_TEST_FIREWALL_UPSTREAM_DNS"); addr != "" {
		r.Dial = func(ctx context.Context, network, _ string) (net.Conn, error) {
			var d net.Dialer
			return d.DialContext(ctx, network, addr)
		}
	}
	return r
}
