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
	"slices"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// Columns taken by "│ " and " │".
	frameWidth  = 4
	boxTitle    = " Drop "
	tooSmallMsg = "Drop: terminal too small"
	// Spaces between the choice columns.
	choiceGap = 3
	// How long the selected choice stays highlighted before the
	// question is dismissed.
	selectionDelay = 200 * time.Millisecond
)

// Span is a part of a question line.
type Span struct {
	Text string
	// If true the span text is emphasized, for example in bold.
	Strong bool
}

// Line is a question line.
type Line []Span

// Text returns the line text without styles.
func (l Line) Text() string {
	var s strings.Builder
	for _, span := range l {
		s.WriteString(span.Text)
	}
	return s.String()
}

// Width returns the number of terminal columns the line takes.
func (l Line) Width() int {
	return visibleWidth(l.Text())
}

// Choice is one of the answers to a question.
type Choice struct {
	// Key the user presses, unique within the question.
	Key byte
	// Describes the answer, for example "allow". Shown after the key.
	Label string
}

// Prompter shows questions to the user on the terminal.
type Prompter struct {
	fwd            *forwarder
	selectionDelay time.Duration
}

func newPrompter(fwd *forwarder) *Prompter {
	return &Prompter{
		fwd:            fwd,
		selectionDelay: selectionDelay,
	}
}

// ErrInterrupted is returned by Ask after Ctrl-C was pressed.
var ErrInterrupted = errors.New("interrupted with Ctrl-C")

// Ask displays a dialog window to the user with the question and
// choices describing the possible answers. Returns the choice selected
// by the user. Fails if the terminal size is not known.
//
// formatQuestion returns the question lines, each with text at most
// maxWidth long. It is called for each draw, so the lines can be
// reformatted when the terminal is resized. If the lines are longer, a
// "terminal too small" message is shown instead.
func (p *Prompter) Ask(formatQuestion func(maxWidth int) []Line, choices []Choice) (Choice, error) {
	if err := p.fwd.pause(); err != nil {
		return Choice{}, err
	}
	var d *dialog
	defer func() {
		if d != nil {
			d.dismiss()
		}
		p.fwd.resume()
		if d != nil {
			p.fwd.repaint()
		}
	}()
	var err error
	d, err = showDialog(p.fwd, formatQuestion, choices)
	if err != nil {
		return Choice{}, err
	}
	for {
		event, key, err := p.fwd.waitEvent()
		if err != nil {
			return Choice{}, err
		}
		switch event {
		case eventKeyDiscardEnd, eventResize:
			if event == eventKeyDiscardEnd {
				d.showChoices = true
			}
			if err := d.refresh(); err != nil {
				return Choice{}, err
			}
		case eventKey:
			if key == ctrlC {
				return Choice{}, ErrInterrupted
			}
			if d.tooSmall {
				// Ignore all keys, the user can't see the choices.
				continue
			}
			if choice, ok := d.selectChoice(key); ok {
				// Ignore error, the choice is already made.
				d.refresh()
				time.Sleep(p.selectionDelay)
				return choice, nil
			}
		}
	}
}

// dialog is one question shown on the terminal, with the geometry
// needed to redraw or erase it.
type dialog struct {
	fwd            *forwarder
	formatQuestion func(maxWidth int) []Line
	showChoices    bool
	choices        []Choice
	selectedChoice int

	rows, cols, boxRows int
	// Terminal is too small to show the question.
	tooSmall bool
	// Rows the content was scrolled up to make room for the dialog.
	scrolledRows int
}

func showDialog(fwd *forwarder, formatQuestion func(maxWidth int) []Line, choices []Choice) (*dialog, error) {
	rows, cols, err := fwd.winSize()
	if err != nil {
		return nil, err
	}
	if rows == 0 || cols == 0 {
		// Some terminals, for example serial consoles, don't report the
		// size.
		return nil, errors.New("terminal size unknown")
	}
	d := &dialog{
		fwd:            fwd,
		formatQuestion: formatQuestion,
		showChoices:    false,
		choices:        choices,
		selectedChoice: -1,
	}
	box := d.layout(rows, cols)
	// If cursorRow fails, the dialog overwrites the bottom rows.
	if cursorRow, err := fwd.cursorRow(); err == nil {
		d.scrolledRows = scrollRows(rows, cursorRow, d.boxRows)
	}
	// The program may have selected the line drawing charset, by
	// switching to G1 or loading it into G0, which would mangle the
	// text, so G0 with ASCII is selected.
	s := saveCursor + selectASCII + g0ASCII + scrollUp(d.scrolledRows) + box
	if err := fwd.write(s); err != nil {
		return nil, err
	}
	return d, nil
}

// scrollRows returns by how many rows to scroll the content up, so
// the dialog with boxRows fits below the cursor row. The rows below
// the cursor are assumed to be empty, which holds for programs that
// print line by line. Full-screen programs are expected to redraw
// after the dialog anyway.
func scrollRows(rows, cursorRow, boxRows int) int {
	free := rows - 1 - cursorRow
	return min(max(boxRows-free, 0), boxRows)
}

// selectChoice records and returns the choice the user selected by
// pressing the key. Returns false if key doesn't match any choice.
func (d *dialog) selectChoice(key byte) (Choice, bool) {
	for i, c := range d.choices {
		if c.Key == key {
			d.selectedChoice = i
			return c, true
		}
	}
	return Choice{}, false
}

// refresh redraws the dialog.
func (d *dialog) refresh() error {
	rows, cols, err := d.fwd.winSize()
	if err != nil {
		return err
	}
	if rows != d.rows || cols != d.cols {
		// Dialog was resized. Terminals handle resizes differently: some
		// keep the existing lines in place, some move them down, some add
		// wrapping. To ensure consistent resize behavior, the whole
		// screen is cleared, and only the dialog is redrawn at the
		// bottom.
		d.fwd.write(eraseRows(0, rows))
		d.scrolledRows = 0
	}
	return d.fwd.write(d.layout(rows, cols))
}

// layout returns the sequences that draw the dialog using the given
// terminal size and sets the dialog geometry.
func (d *dialog) layout(rows, cols int) string {
	question := d.formatQuestion(max(cols-frameWidth, 0))
	choiceLines := formatChoices(d.choices, d.selectedChoice)
	if !d.showChoices {
		// Do not show choices, but reserve space for them.
		choiceLines = make([]string, len(choiceLines))
	}
	s, boxRows, fits := questionBox(question, choiceLines, rows, cols)
	if !fits {
		s, boxRows = tooSmallBox(rows, cols)
	}
	d.rows = rows
	d.cols = cols
	d.boxRows = boxRows
	d.tooSmall = !fits
	return s
}

// dismiss erases the dialog and restores the cursor. The content
// scrolled up for the dialog stays scrolled up, and the
// cursor is moved up to the end of the scrolled content.
func (d *dialog) dismiss() {
	erase := eraseRows(d.rows-d.boxRows, d.rows)
	// Ignore error
	d.fwd.write(erase + restoreCursor + cursorUp(d.scrolledRows))
}

// eraseRows returns the sequences that erase rows in the [rowStart,
// rowEnd) range.
func eraseRows(rowStart, rowEnd int) string {
	var s strings.Builder
	for row := rowStart; row < rowEnd; row++ {
		s.WriteString(clearLine(row))
	}
	return s.String()
}

// questionBox returns the sequences that draw the question in a box
// over the bottom lines of the terminal, and the number of the box
// rows. Returns false if the box doesn't fit.
func questionBox(question []Line, choiceLines []string, rows, cols int) (string, int, bool) {
	width := cols
	innerWidth := width - frameWidth
	if len(question) == 0 {
		question = []Line{{}}
	}
	cursorIdx := cursorLine(question)
	lines := make([]string, len(question))
	for i, line := range question {
		lines[i] = renderLine(line)
	}
	// An empty line between the question and the choices.
	lines = slices.Concat(lines, []string{""}, choiceLines)
	questionRows := 2 + len(lines)
	needCols := visibleWidth(boxTitle) + 2
	for _, line := range lines {
		needCols = max(needCols, visibleWidth(line)+frameWidth)
	}
	if questionRows > rows || needCols > cols {
		return "", 0, false
	}
	top := rows - questionRows

	rule := strings.Repeat("─", width-2)

	var box strings.Builder
	titleRule := strings.Repeat("─", width-2-visibleWidth(boxTitle))
	frame := func(s string) string {
		return accentColor + s + defaultColor
	}
	box.WriteString(clearLine(top) + frame("┌"+boxTitle+titleRule+"┐"))
	for i, line := range lines {
		box.WriteString(clearLine(top+1+i) + frame("│") + " " + pad(line, innerWidth) + " " + frame("│"))
	}
	box.WriteString(clearLine(rows-1) + frame("└"+rule+"┘"))
	col := frameWidth/2 + visibleWidth(lines[cursorIdx])
	box.WriteString(moveTo(top+1+cursorIdx, col))
	return box.String(), questionRows, true
}

// renderLine returns the line text with control characters removed
// and the sequences that style the strong spans.
func renderLine(line Line) string {
	var s strings.Builder
	for _, span := range line {
		text := sanitize(span.Text)
		if span.Strong && text != "" {
			text = bold + text + boldOff
		}
		s.WriteString(text)
	}
	return s.String()
}

// cursorLine returns the index of the line after which the cursor
// should be put: the last line ending with "?", or the last line if
// no line ends with "?". question can't be empty.
func cursorLine(question []Line) int {
	for i := len(question) - 1; i >= 0; i-- {
		if strings.HasSuffix(question[i].Text(), "?") {
			return i
		}
	}
	return len(question) - 1
}

// tooSmallBox returns the sequences that draw the terminal too small
// message in the last line of the terminal and the number of the box
// rows.
func tooSmallBox(rows, cols int) (string, int) {
	msg := []rune(tooSmallMsg)
	msg = msg[:min(len(msg), cols)]
	return clearLine(rows-1) + string(msg), 1
}

// formatChoices lays out the choices, "[key] label", two per row,
// aligned in columns.
func formatChoices(choices []Choice, selectedChoice int) []string {
	labels := make([]string, len(choices))
	for i, c := range choices {
		key := accentColor + "[" + defaultColor + bold + string(c.Key) + boldOff +
			accentColor + "]" + defaultColor
		labels[i] = key + " " + c.Label
		if i == selectedChoice {
			labels[i] = reverseVideo + labels[i] + reverseVideoOff
		}
	}
	colWidth := 0
	for i := 0; i < len(labels); i += 2 {
		colWidth = max(colWidth, visibleWidth(labels[i]))
	}
	var rows []string
	for i := 0; i < len(labels); i += 2 {
		row := labels[i]
		if i+1 < len(labels) {
			row = pad(row, colWidth+choiceGap) + labels[i+1]
		}
		rows = append(rows, row)
	}
	return rows
}

// pad fills the text with spaces up to the given number of columns.
func pad(text string, width int) string {
	missing := width - visibleWidth(text)
	if missing <= 0 {
		return text
	}
	return text + strings.Repeat(" ", missing)
}

// clearLine returns the sequences that erase the line and leave the
// cursor in its first column, ready for drawing in the default style.
func clearLine(row int) string {
	// Colors are reset first, because the terminal erases with the
	// current background color, which belongs to the sandboxed program.
	return resetStyle + moveTo(row, 0) + eraseLine
}

// sanitize removes terminal control characters from s.
func sanitize(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
}

// visibleWidth returns the number of columns the text takes on the
// terminal.
func visibleWidth(text string) int {
	width := 0
	for i := 0; i < len(text); {
		// CSI sequences take no columns
		if strings.HasPrefix(text[i:], csi) {
			i += len(csi)
			// Skip parameter and intermediate bytes, then the final byte,
			// which is in the 0x40-0x7e range.
			for i < len(text) && (text[i] < 0x40 || text[i] > 0x7e) {
				i++
			}
			i++
			continue
		}
		_, size := utf8.DecodeRuneInString(text[i:])
		i += size
		width++
	}
	return width
}
