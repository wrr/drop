// Copyright 2026 Jan Wrobel <jan@mixedbit.org>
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

package pty

import (
	"io"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
	"golang.org/x/term"
)

// testForwarder is a forwarder connected to a real PTY, with another
// PTY as the host output terminal and a pipe as the host input.
type testForwarder struct {
	fwd *forwarder
	// The sandboxed process side of the PTY.
	sandboxPty *os.File
	// Reads what the forwarder writes to the host terminal.
	hostOutputReader *os.File
	// Writes the user input. Nil without an input terminal.
	hostInputWriter *os.File
	// Sends resize events to the forwarder.
	resized chan os.Signal
}

func newTestForwarder(t *testing.T, withInput bool) *testForwarder {
	t.Helper()
	parent, child, err := NewPty()
	if err != nil {
		t.Fatal(err)
	}
	makeRaw(t, child)

	outputReader, outputWriter, err := NewPty()
	if err != nil {
		t.Fatal(err)
	}
	makeRaw(t, outputWriter)
	var inputReader, inputWriter *os.File
	if withInput {
		inputReader, inputWriter, err = os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
	}

	resized := make(chan os.Signal, 1)
	fwd, err := newForwarder(parent, outputWriter, inputReader, resized)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		// Close output, so stop doesn't wait for the output drain
		// timeout.
		child.Close()
		select {
		case <-fwd.stopStarted:
		default:
			fwd.stop()
		}
		if withInput {
			// Ends forwardInput with EOF.
			inputWriter.Close()
			inputReader.Close()
		}
		outputWriter.Close()
		outputReader.Close()
	})
	return &testForwarder{
		fwd:              fwd,
		sandboxPty:       child,
		hostOutputReader: outputReader,
		hostInputWriter:  inputWriter,
		resized:          resized,
	}
}

// makeRaw switches the terminal to raw mode (no input echo and
// no changing of \n into \r\n). Fd() isn't used, because it switches
// the descriptor to blocking mode, in which read deadlines used by the
// tests don't work.
func makeRaw(t *testing.T, terminal *os.File) {
	t.Helper()
	conn, err := terminal.SyscallConn()
	if err != nil {
		t.Fatal(err)
	}
	var rawErr error
	err = conn.Control(func(fd uintptr) {
		_, rawErr = term.MakeRaw(int(fd))
	})
	if err != nil {
		t.Fatal(err)
	}
	if rawErr != nil {
		t.Fatal(rawErr)
	}
}

// readFull reads exactly n bytes from the file.
func readFull(t *testing.T, file *os.File, n int) string {
	t.Helper()
	// so a broken forwarder fails the test instead of hanging it.
	file.SetReadDeadline(time.Now().Add(2 * time.Second))
	got := make([]byte, n)
	read, err := io.ReadFull(file, got)
	if err != nil {
		t.Fatalf("read %q: %v", got[:read], err)
	}
	return string(got)
}

func write(t *testing.T, file *os.File, data string) {
	t.Helper()
	if _, err := file.WriteString(data); err != nil {
		t.Fatal(err)
	}
}

// noInputDiscard lets the input reach waitEvent right after pause.
func noInputDiscard(f *forwarder) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.discard = false
	f.discardTimer.Stop()
}

func TestForwardOutput(t *testing.T) {
	tf := newTestForwarder(t, false)
	s := "sandbox output\n"
	write(t, tf.sandboxPty, s)
	got := readFull(t, tf.hostOutputReader, len(s))
	if got != s {
		t.Errorf("Expected %q, got %q", s, got)
	}
}

func TestForwardInput(t *testing.T) {
	tf := newTestForwarder(t, true)
	s := "user input"
	write(t, tf.hostInputWriter, s)
	got := readFull(t, tf.sandboxPty, len(s))
	if got != s {
		t.Errorf("Expected %q, got %q", s, got)
	}
}

func TestPauseWithholdsOutputUntilResume(t *testing.T) {
	tf := newTestForwarder(t, true)
	if err := tf.fwd.pause(); err != nil {
		t.Fatal(err)
	}
	sandboxOut := "hello world"
	write(t, tf.sandboxPty, sandboxOut)

	// Drop prompt written while firewall is paused.
	promptOut := "firewall prompt"
	// TODO: change this when forwarder exposes API for writing.
	write(t, tf.fwd.hostOutput, promptOut)

	got := readFull(t, tf.hostOutputReader, len(promptOut))
	if got != promptOut {
		t.Errorf("Expected %q, got %q", promptOut, got)
	}

	tf.fwd.resume()
	// Only when forwarder is resumed the initial sandbox output is
	// written to the host terminal.
	got = readFull(t, tf.hostOutputReader, len(sandboxOut))
	if got != sandboxOut {
		t.Errorf("Expected %q, got %q", sandboxOut, got)
	}
}

// Simulates a sandboxed process that wrote output while a prompt was
// shown, and exited before the prompt was answered.
func TestStopWritesWithheldOutput(t *testing.T) {
	tf := newTestForwarder(t, true)
	if err := tf.fwd.pause(); err != nil {
		t.Fatal(err)
	}
	sandboxOut := "output written during the prompt"
	write(t, tf.sandboxPty, sandboxOut)
	tf.sandboxPty.Close()

	// The prompt, like Prompter.Ask, fails when the forwarder stops
	// and resumes it.
	promptDone := make(chan struct{})
	go func() {
		defer close(promptDone)
		if _, _, err := tf.fwd.waitEvent(); err == nil {
			t.Error("waitEvent: expected an error after stop")
		}
		tf.fwd.resume()
	}()
	start := time.Now()
	tf.fwd.stop()
	<-promptDone
	if elapsed := time.Since(start); elapsed >= tf.fwd.outputDrainTimeout {
		t.Errorf("stop took %v, expected to return before the %v timeout", elapsed, tf.fwd.outputDrainTimeout)
	}
	got := readFull(t, tf.hostOutputReader, len(sandboxOut))
	if got != sandboxOut {
		t.Errorf("Expected %q, got %q", sandboxOut, got)
	}
}

func TestStopDrainTimeout(t *testing.T) {
	tf := newTestForwarder(t, false)
	tf.fwd.outputDrainTimeout = 50 * time.Millisecond
	// The sandbox side stays open, so the forwarding goroutine doesn't
	// terminate.
	done := make(chan struct{})
	go func() {
		tf.fwd.stop()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatal("stop did not return after the drain timeout")
	}
}

func TestPauseAfterStop(t *testing.T) {
	tf := newTestForwarder(t, true)
	tf.sandboxPty.Close()
	tf.fwd.stop()
	if err := tf.fwd.pause(); err == nil || !strings.Contains(err.Error(), "stopped") {
		t.Errorf("expected an error for pause after stop, got %v", err)
	}
}

func TestPauseRoutesInput(t *testing.T) {
	tf := newTestForwarder(t, true)
	write(t, tf.hostInputWriter, "a")
	if got := readFull(t, tf.sandboxPty, 1); got != "a" {
		t.Errorf("Expected %q, got %q", "a", got)
	}
	if err := tf.fwd.pause(); err != nil {
		t.Fatal(err)
	}
	noInputDiscard(tf.fwd)
	write(t, tf.hostInputWriter, "b")
	if _, key, err := tf.fwd.waitEvent(); err != nil || key != 'b' {
		t.Errorf("waitEvent = %q, %v, want b", key, err)
	}

	tf.fwd.resume()
	write(t, tf.hostInputWriter, "c")
	if got := readFull(t, tf.sandboxPty, 1); got != "c" {
		t.Errorf("Expected %q, got %q", "c", got)
	}
}

func TestRouteInput(t *testing.T) {
	tf := newTestForwarder(t, true)
	f := tf.fwd
	if !f.routeInput([]byte("a")) {
		t.Error("input not forwarded when not paused")
	}
	if err := f.pause(); err != nil {
		t.Fatal(err)
	}
	if f.routeInput([]byte("b")) {
		t.Error("input forwarded when paused")
	}
	if n := len(f.capturedKey); n != 0 {
		t.Errorf("%d bytes captured during the discard period", n)
	}

	noInputDiscard(f)
	// Up arrow, X10 mouse click at column 33, pastes.
	for _, input := range []string{"\x1b[A", "\x1b[M A!", "ad", "aab"} {
		if f.routeInput([]byte(input)) {
			t.Errorf("input %q forwarded while paused", input)
		}
	}
	if n := len(f.capturedKey); n != 0 {
		t.Errorf("%d keys captured from multi-byte input", n)
	}

	f.routeInput([]byte("aaa"))
	if n := len(f.capturedKey); n != 1 {
		t.Fatalf("captured %d keys from repeated presses, want 1", n)
	}
	if _, key, err := f.waitEvent(); err != nil || key != 'a' {
		t.Errorf("waitEvent = %q, %v, want a", key, err)
	}

	for range maxCapturedKeys {
		f.routeInput([]byte("c"))
	}
	if f.routeInput([]byte("d")) {
		t.Error("input forwarded while paused")
	}
	if n := len(f.capturedKey); n != maxCapturedKeys {
		t.Errorf("captured %d keys, want %d", n, maxCapturedKeys)
	}
	if _, key, err := f.waitEvent(); err != nil || key != 'c' {
		t.Errorf("waitEvent = %q, %v, want c", key, err)
	}

	f.resume()
	if !f.routeInput([]byte("e")) {
		t.Error("input not forwarded after resume")
	}
}

func TestPausedCtrlC(t *testing.T) {
	tf := newTestForwarder(t, true)
	f := tf.fwd
	if err := f.pause(); err != nil {
		t.Fatal(err)
	}
	// Captured during the discard period and while waiting for the
	// cursor position.
	f.routeInput([]byte{ctrlC, ctrlC})
	f.mu.Lock()
	f.cursorReport = make(chan []byte, 1)
	f.mu.Unlock()
	f.routeInput([]byte{ctrlC})
	if n := len(f.capturedKey); n != 2 {
		t.Errorf("captured %d keys, want 2", n)
	}
	if event, key, err := f.waitEvent(); err != nil || event != eventKey || key != ctrlC {
		t.Errorf("waitEvent = %v, %q, %v, want Ctrl-C", event, key, err)
	}

	f.resume()
	if got := readFull(t, tf.sandboxPty, 1); got != "\x03" {
		t.Errorf("sandbox got %q, want Ctrl-C", got)
	}
	// Passed only once.
	f.mu.Lock()
	pending := f.ctrlCPending
	f.mu.Unlock()
	if pending {
		t.Error("Ctrl-C still pending after resume")
	}
}

func TestInputDiscardEnds(t *testing.T) {
	tf := newTestForwarder(t, true)
	f := tf.fwd
	f.pausedInputDiscard = 20 * time.Millisecond
	if err := f.pause(); err != nil {
		t.Fatal(err)
	}
	f.routeInput([]byte("a"))
	if n := len(f.capturedKey); n != 0 {
		t.Errorf("%d keys captured during the discard period", n)
	}
	if event, _, err := f.waitEvent(); err != nil || event != eventKeyDiscardEnd {
		t.Fatalf("waitEvent = %v, %v, want eventKeyDiscardEnd", event, err)
	}
	f.routeInput([]byte("b"))
	if event, key, err := f.waitEvent(); err != nil || event != eventKey || key != 'b' {
		t.Errorf("waitEvent = %v, %q, %v, want eventKey b", event, key, err)
	}
}

func TestKeyRestartsInputDiscard(t *testing.T) {
	tf := newTestForwarder(t, true)
	f := tf.fwd
	f.pausedInputDiscard = 50 * time.Millisecond
	if err := f.pause(); err != nil {
		t.Fatal(err)
	}
	time.Sleep(f.pausedInputDiscard / 2)
	lastKey := time.Now()
	f.routeInput([]byte("a"))
	if event, _, err := f.waitEvent(); err != nil || event != eventKeyDiscardEnd {
		t.Fatalf("waitEvent = %v, %v, want eventKeyDiscardEnd", event, err)
	}
	// Only the lower bound is checked, the timer should never fire early.
	if elapsed := time.Since(lastKey); elapsed < f.pausedInputDiscard {
		t.Errorf("discard ended %v after the last key, want at least %v", elapsed, f.pausedInputDiscard)
	}
}

func TestPauseErrors(t *testing.T) {
	tf := newTestForwarder(t, false)
	if err := tf.fwd.pause(); err == nil || !strings.Contains(err.Error(), "not a terminal") {
		t.Errorf("expected an error without an input terminal, got %v", err)
	}
	tf = newTestForwarder(t, true)
	if err := tf.fwd.pause(); err != nil {
		t.Fatal(err)
	}
	if err := tf.fwd.pause(); err == nil || !strings.Contains(err.Error(), "already paused") {
		t.Errorf("expected an error for a second pause, got %v", err)
	}
}

func TestForwardResizes(t *testing.T) {
	tf := newTestForwarder(t, false)
	want := &unix.Winsize{Row: 30, Col: 100}
	if err := setWinsize(tf.hostOutputReader, want); err != nil {
		t.Fatal(err)
	}
	tf.resized <- syscall.SIGWINCH
	deadline := time.Now().Add(2 * time.Second)
	for {
		got, err := getWinsize(tf.sandboxPty)
		if err != nil {
			t.Fatal(err)
		}
		if got.Row == want.Row && got.Col == want.Col {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("sandbox size %dx%d, want %dx%d", got.Col, got.Row, want.Col, want.Row)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestWaitEventReportsResize(t *testing.T) {
	tf := newTestForwarder(t, true)
	if err := tf.fwd.pause(); err != nil {
		t.Fatal(err)
	}
	tf.resized <- syscall.SIGWINCH
	if event, _, err := tf.fwd.waitEvent(); err != nil || event != eventResize {
		t.Errorf("waitEvent = %v, %v, want eventResize", event, err)
	}
}

func TestCursorRow(t *testing.T) {
	tf := newTestForwarder(t, true)
	if _, err := tf.fwd.cursorRow(); err == nil || !strings.Contains(err.Error(), "not paused") {
		t.Errorf("expected an error when not paused, got %v", err)
	}
	if err := tf.fwd.pause(); err != nil {
		t.Fatal(err)
	}
	go func() {
		readFull(t, tf.hostOutputReader, len(cursorPositionQuery))
		// A key pressed while waiting and the reply split between reads.
		write(t, tf.hostInputWriter, "a\x1b[12")
		time.Sleep(10 * time.Millisecond)
		write(t, tf.hostInputWriter, ";40R")
	}()
	if row, err := tf.fwd.cursorRow(); err != nil || row != 11 {
		t.Errorf("cursorRow = %d, %v, want 11", row, err)
	}

	tf.fwd.cursorQueryTimeout = 5 * time.Millisecond
	if _, err := tf.fwd.cursorRow(); err == nil || !strings.Contains(err.Error(), "no cursor position report") {
		t.Errorf("expected an error without a reply, got %v", err)
	}
}
