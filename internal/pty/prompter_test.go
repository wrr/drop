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
	"errors"
	"fmt"
	"os"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestSanitize(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"", ""},
		{"allow example.com?", "allow example.com?"},
		{"bücher.de", "bücher.de"},
		{"a\x1b[31mb", "a[31mb"},
		{"a\nb\rc\td\x00e", "abcde"},
		{"a\x7fb", "ab"},
	}
	for _, c := range cases {
		if got := sanitize(c.in); got != c.want {
			t.Errorf("sanitize(%q) = %q, want %q", c.in, got, c.want)
		}
	}
}

func TestPad(t *testing.T) {
	cases := []struct {
		text  string
		width int
		want  string
	}{
		{"", 0, ""},
		{"", 3, "   "},
		{"ab", 5, "ab   "},
		{"abc", 3, "abc"},
		{"abcd", 3, "abcd"},
		{"bü", 4, "bü  "},
	}
	for _, c := range cases {
		if got := pad(c.text, c.width); got != c.want {
			t.Errorf("pad(%q, %d) = %q, want %q", c.text, c.width, got, c.want)
		}
	}
}

func TestVisibleWidth(t *testing.T) {
	cases := []struct {
		text string
		want int
	}{
		{"", 0},
		{"abc", 3},
		{"zażółć", 6},
		{reverseVideo + "[y]es" + reverseVideoOff, 5},
		{accentColor + "a" + defaultColor + "b", 2},
		// Unterminated sequence.
		{"a" + csi + "1;", 1},
	}
	for _, c := range cases {
		if got := visibleWidth(c.text); got != c.want {
			t.Errorf("visibleWidth(%q) = %d, want %d", c.text, got, c.want)
		}
	}
}

func plainLines(texts ...string) []Line {
	var lines []Line
	for _, s := range texts {
		lines = append(lines, Line{{Text: s}})
	}
	return lines
}

func TestCursorLine(t *testing.T) {
	cases := []struct {
		question []Line
		want     int
	}{
		{plainLines(""), 0},
		{plainLines("first", "second?", "thi?rd"), 1},
		{plainLines("first?", "second?", "thi?rd"), 1},
		{plainLines("first", "second", "thi?rd"), 2},
		// "?" in its own span, after a strong span.
		{[]Line{{{Text: "Allow "}, {Text: "a.com", Strong: true}, {Text: "?"}}, {{Text: "next"}}}, 0},
	}
	for _, c := range cases {
		if got := cursorLine(c.question); got != c.want {
			t.Errorf("cursorLine(%+v) = %d, want %d", c.question, got, c.want)
		}
	}
}

func TestScrollRows(t *testing.T) {
	cases := []struct {
		cursorRow, want int
	}{
		{0, 0},
		{5, 0},
		{6, 1},
		{9, 4},
		// Rows are 0-based, a reply out of range scrolls at most the
		// box height.
		{12, 4},
	}
	for _, c := range cases {
		if got := scrollRows(10, c.cursorRow, 4); got != c.want {
			t.Errorf("cursor row %d: scroll %d, want %d", c.cursorRow, got, c.want)
		}
	}
}

func TestFormatChoices(t *testing.T) {
	choices := []Choice{
		{Key: 'a', Label: "allow"},
		{Key: 'd', Label: "deny"},
		{Key: 'A', Label: "always allow"},
		{Key: 'D', Label: "always deny"},
		{Key: 'x', Label: ""},
	}
	highlight := func(label string) string {
		return reverseVideo + label + reverseVideoOff
	}
	key := func(k string) string {
		return accentColor + "[" + defaultColor + bold + k + boldOff +
			accentColor + "]" + defaultColor + " "
	}
	allow := key("a") + "allow"
	deny := key("d") + "deny"
	alwaysAllow := key("A") + "always allow"
	alwaysDeny := key("D") + "always deny"
	x := key("x")
	cases := []struct {
		selected int
		want     []string
	}{
		{-1, []string{
			allow + "          " + deny,
			alwaysAllow + "   " + alwaysDeny,
			x,
		}},
		{0, []string{
			highlight(allow) + "          " + deny,
			alwaysAllow + "   " + alwaysDeny,
			x,
		}},
		{3, []string{
			allow + "          " + deny,
			alwaysAllow + "   " + highlight(alwaysDeny),
			x,
		}},
		{4, []string{
			allow + "          " + deny,
			alwaysAllow + "   " + alwaysDeny,
			highlight(x),
		}},
	}
	for _, c := range cases {
		if got := formatChoices(choices, c.selected); !slices.Equal(got, c.want) {
			t.Errorf("formatChoices(%d) = %q, want %q", c.selected, got, c.want)
		}
	}
}

func TestQuestionBoxFits(t *testing.T) {
	lines := plainLines("Allow example.com?")
	choiceLines := []string{"[a]llow"}
	// 18 columns of text plus the frame, 2 lines plus the empty line
	// between them, plus the top and bottom border.
	cases := []struct {
		rows, cols int
		want       bool
	}{
		{5, 22, true},
		{10, 80, true},
		{4, 22, false},
		{5, 21, false},
	}
	for _, c := range cases {
		_, boxRows, fits := questionBox(lines, choiceLines, c.rows, c.cols)
		if fits != c.want {
			t.Errorf("%dx%d: fits = %v, want %v", c.cols, c.rows, fits, c.want)
		}
		if fits && boxRows != 5 {
			t.Errorf("%dx%d: box rows = %d, want 5", c.cols, c.rows, boxRows)
		}
	}
}

func TestQuestionBoxHighlightedChoice(t *testing.T) {
	lines := plainLines("Allow example.com?")
	choiceLines := []string{reverseVideo + "[a]llow" + reverseVideoOff}
	// The same size as the smallest fitting box in TestQuestionBoxFits,
	// the highlight takes no columns.
	box, boxRows, fits := questionBox(lines, choiceLines, 5, 22)
	if !fits {
		t.Fatal("box doesn't fit")
	}
	// Each box row should fill the whole width
	totalVisible := boxRows * 22
	if got := visibleWidth(box); got != totalVisible {
		t.Errorf("box width = %d columns, want %d", got, totalVisible)
	}
}

func TestQuestionBoxFrameColor(t *testing.T) {
	lines := plainLines("Allow example.com?")
	box, _, fits := questionBox(lines, []string{"[a]llow"}, 5, 22)
	if !fits {
		t.Fatal("box doesn't fit")
	}
	for _, want := range []string{
		accentColor + "┌" + boxTitle,
		accentColor + "│" + defaultColor + " Allow example.com?",
		accentColor + "└",
	} {
		if !strings.Contains(box, want) {
			t.Errorf("box %q doesn't contain %q", box, want)
		}
	}
	// The question and choices are in the default color.
	if strings.Count(box, accentColor) != strings.Count(box, defaultColor) {
		t.Errorf("box %q leaves the accent color on", box)
	}
}

func TestRenderLine(t *testing.T) {
	cases := []struct {
		line Line
		want string
	}{
		{Line{}, ""},
		{Line{{Text: "Allow "}, {Text: "a.com", Strong: true}, {Text: "?"}},
			"Allow " + bold + "a.com" + boldOff + "?"},
		// Control characters are removed from all spans.
		{Line{{Text: "a\x1b[2Jb"}, {Text: "c\x07d", Strong: true}},
			"a[2Jb" + bold + "cd" + boldOff},
		// A strong span that is empty after sanitizing is not styled.
		{Line{{Text: "\x1b", Strong: true}}, ""},
	}
	for _, c := range cases {
		if got := renderLine(c.line); got != c.want {
			t.Errorf("renderLine(%+v) = %q, want %q", c.line, got, c.want)
		}
	}
}

func TestQuestionBoxCursorAfterQuestion(t *testing.T) {
	question := []Line{
		{{Text: "Allow connections to "}, {Text: "a.com", Strong: true}, {Text: "?"}},
		{{Text: "  Address of: "}, {Text: "b.com", Strong: true}},
	}
	box, boxRows, fits := questionBox(question, []string{"[y] yes"}, 10, 40)
	if !fits {
		t.Fatal("box doesn't fit")
	}
	// The question is in the first row below the top border, the
	// cursor after "?" and the left frame.
	top := 10 - boxRows
	if want := moveTo(top+1, 2+len("Allow connections to a.com?")); !strings.HasSuffix(box, want) {
		t.Errorf("box %q doesn't end with the cursor move %q", box, want)
	}
}

func TestLayoutHidesChoices(t *testing.T) {
	d := &dialog{
		formatQuestion: func(int) []Line { return plainLines("Allow?") },
		choices:        []Choice{{Key: 'y', Label: "yes"}},
		selectedChoice: -1,
	}
	hidden := d.layout(10, 40)
	hiddenRows := d.boxRows
	d.showChoices = true
	shown := d.layout(10, 40)
	if strings.Contains(hidden, " yes") {
		t.Error("choices shown before the input discard ended")
	}
	if !strings.Contains(shown, " yes") {
		t.Error("choices not shown")
	}
	// Showing the choices must not resize the box.
	if hiddenRows != d.boxRows {
		t.Errorf("box rows = %d with hidden choices, %d with shown", hiddenRows, d.boxRows)
	}
}

func TestTooSmallBox(t *testing.T) {
	cases := []struct {
		cols int
		want string
	}{
		{80, tooSmallMsg},
		{len(tooSmallMsg), tooSmallMsg},
		{4, "Drop"},
		{1, "D"},
	}
	for _, c := range cases {
		s, rows := tooSmallBox(5, c.cols)
		if want := clearLine(4) + c.want; s != want {
			t.Errorf("cols %d: got %q, want %q", c.cols, s, want)
		}
		if rows != 1 {
			t.Errorf("cols %d: rows = %d, want 1", c.cols, rows)
		}
	}
}

// readUntil reads from the file until the read data contains s.
func readUntil(t *testing.T, file *os.File, s string) {
	t.Helper()
	file.SetReadDeadline(time.Now().Add(2 * time.Second))
	var got []byte
	buf := make([]byte, 1024)
	for !strings.Contains(string(got), s) {
		n, err := file.Read(buf)
		if err != nil {
			t.Fatalf("read %q waiting for %q: %v", got, s, err)
		}
		got = append(got, buf[:n]...)
	}
}

func TestAskRedrawsOnResize(t *testing.T) {
	tf := newTestForwarder(t, true)
	p := newPrompter(tf.fwd)
	p.selectionDelay = 0
	if err := setWinsize(tf.hostOutputReader, &unix.Winsize{Row: 10, Col: 40}); err != nil {
		t.Fatal(err)
	}
	type result struct {
		choice Choice
		err    error
	}
	done := make(chan result)
	go func() {
		formatQuestion := func(maxWidth int) []Line {
			return plainLines(fmt.Sprintf("width %d", maxWidth))
		}
		choice, err := p.Ask(formatQuestion, []Choice{{Key: 'y', Label: "yes"}})
		done <- result{choice, err}
	}()
	readUntil(t, tf.hostOutputReader, cursorPositionQuery)
	write(t, tf.hostInputWriter, "\x1b[1;1R")
	readUntil(t, tf.hostOutputReader, "width 36")

	if err := setWinsize(tf.hostOutputReader, &unix.Winsize{Row: 10, Col: 60}); err != nil {
		t.Fatal(err)
	}
	tf.resized <- syscall.SIGWINCH
	readUntil(t, tf.hostOutputReader, "width 56")

	noInputDiscard(tf.fwd)
	write(t, tf.hostInputWriter, "y")
	select {
	case r := <-done:
		if r.err != nil || r.choice.Key != 'y' {
			t.Errorf("Ask = %q, %v, want y", r.choice.Key, r.err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ask didn't return")
	}
}

func TestAskScrollsContentForDialog(t *testing.T) {
	tf := newTestForwarder(t, true)
	p := newPrompter(tf.fwd)
	p.selectionDelay = 0
	if err := setWinsize(tf.hostOutputReader, &unix.Winsize{Row: 10, Col: 40}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		formatQuestion := func(int) []Line { return plainLines("Allow?") }
		_, err := p.Ask(formatQuestion, []Choice{{Key: 'y', Label: "yes"}})
		done <- err
	}()
	readUntil(t, tf.hostOutputReader, cursorPositionQuery)
	// The cursor in the last row, the 5 rows box needs all of them.
	write(t, tf.hostInputWriter, "\x1b[10;1R")
	readUntil(t, tf.hostOutputReader, saveCursor+selectASCII+g0ASCII+scrollUp(5))

	noInputDiscard(tf.fwd)
	write(t, tf.hostInputWriter, "y")
	readUntil(t, tf.hostOutputReader, restoreCursor+cursorUp(5))
	select {
	case err := <-done:
		if err != nil {
			t.Error(err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ask didn't return")
	}
}

func TestAskCtrlC(t *testing.T) {
	tf := newTestForwarder(t, true)
	p := newPrompter(tf.fwd)
	if err := setWinsize(tf.hostOutputReader, &unix.Winsize{Row: 10, Col: 40}); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		formatQuestion := func(int) []Line { return plainLines("Allow?") }
		_, err := p.Ask(formatQuestion, []Choice{{Key: 'y', Label: "yes"}})
		done <- err
	}()
	readUntil(t, tf.hostOutputReader, cursorPositionQuery)
	write(t, tf.hostInputWriter, "\x1b[1;1R")
	readUntil(t, tf.hostOutputReader, "Allow?")
	// Accepted during the input discard period.
	write(t, tf.hostInputWriter, "\x03")
	select {
	case err := <-done:
		if !errors.Is(err, ErrInterrupted) {
			t.Errorf("Ask error = %v, want ErrInterrupted", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Ask didn't return")
	}
	if got := readFull(t, tf.sandboxPty, 1); got != "\x03" {
		t.Errorf("sandbox got %q, want Ctrl-C", got)
	}
}
