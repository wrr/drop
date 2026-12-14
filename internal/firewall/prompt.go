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

package firewall

import (
	"fmt"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/wrr/drop/internal/pty"
)

var promptChoices = []pty.Choice{
	{Key: 'a', Label: "allow"},
	{Key: 'd', Label: "deny"},
	{Key: 'A', Label: "always allow"},
	{Key: 'D', Label: "always deny"},
}

// prompter shows questions to the user.
type prompter interface {
	// Ask shows the question with given choices. The question lines are
	// formatted by formatQuestion to fit within maxWidth. Returns the
	// choice selected by the user.
	Ask(formatQuestion func(maxWidth int) []pty.Line, choices []pty.Choice) (pty.Choice, error)
}

func span(s string) pty.Span {
	return pty.Span{Text: s}
}

func strongSpan(s string) pty.Span {
	return pty.Span{Text: s, Strong: true}
}

// resolverQuestion returns the question lines for a DNS query domain,
// with the domain shortened to fit maxWidth.
//
// The fixed text is not shortened. On terminals too narrow for "Allow
// connections to", the user is informed that the terminal is too small.
func resolverQuestion(domain string, maxWidth int) []pty.Line {
	line := pty.Line{span("Allow connections to "), strongSpan(domain), span("?")}
	if line.Width() <= maxWidth {
		return []pty.Line{line}
	}
	const indent = "  "
	return []pty.Line{
		{span("Allow connections to")},
		{span(indent), strongSpan(shorten(domain, maxWidth-len(indent)-len("?"))), span("?")},
	}
}

// connectionQuestion returns the question lines for a new connection
// to the destination d.
// domains, which resolved to d's address in the order given, are
// shown as context, the most recently resolved first.
func connectionQuestion(d destination, domains []string, maxWidth int) []pty.Line {
	addr := strongSpan(d.addr.String())
	var details pty.Line
	if d.port != 0 {
		details = append(details, span("port "), strongSpan(strconv.Itoa(d.port)))
	}
	if d.proto != "" {
		details = append(details, span("/"), strongSpan(d.proto))
	}
	const indent = "  "
	head := pty.Line{span("Allow connections to "), addr}
	if len(details) > 0 {
		head = slices.Concat(head, pty.Line{span(" ")}, details)
	}
	head = append(head, span("?"))
	lines := []pty.Line{head}
	if head.Width() > maxWidth {
		lines = []pty.Line{
			{span("Allow connections to")},
			{span(indent), addr},
		}
		if len(details) > 0 {
			lines = append(lines, slices.Concat(pty.Line{span(indent)}, details))
		}
		last := len(lines) - 1
		lines[last] = append(lines[last], span("?"))
	}
	prefix := indent + "Address of: "
	const maxDomains = 7
	for i := 0; i < len(domains) && i < maxDomains; i++ {
		d := domains[len(domains)-1-i]
		item := strongSpan(shorten(d, maxWidth-len(prefix)))
		if i == maxDomains-1 && len(domains) > maxDomains {
			item = span(fmt.Sprintf("+%d more", len(domains)-i))
		}
		lines = append(lines, pty.Line{span(prefix), item})
		prefix = strings.Repeat(" ", len(prefix))
	}
	return lines
}

// shorten cuts out the start of s to make it at most width long.
func shorten(s string, width int) string {
	const rpl = "[...]"
	if utf8.RuneCountInString(s) <= width {
		return s
	}
	r := []rune(s)
	if width < len(rpl) {
		return string(r[len(r)-max(width, 0):])
	}
	return rpl + string(r[len(r)-(width-len(rpl)):])
}
