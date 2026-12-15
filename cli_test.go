package main

import (
	"flag"
	"strings"
	"testing"
	"time"
)

func TestParseAllowsFlagsAfterPositionals(t *testing.T) {
	fs := flag.NewFlagSet("t", flag.ContinueOnError)
	j := fs.Bool("json", false, "")
	pos := parse(fs, []string{"abcdefgh", "--json", "u"})
	if !*j || len(pos) != 2 || pos[0] != "abcdefgh" || pos[1] != "u" {
		t.Fatalf("json=%v pos=%v", *j, pos)
	}
}

func TestHumanDur(t *testing.T) {
	cases := map[time.Duration]string{
		42 * time.Second:             "42s",
		7 * time.Minute:              "7m",
		3*time.Hour + 12*time.Minute: "3h12m",
		50 * time.Hour:               "2d2h",
	}
	for d, want := range cases {
		if got := humanDur(d); got != want {
			t.Errorf("%v: got %q want %q", d, got, want)
		}
	}
}

func TestSafeEscapesTerminalControl(t *testing.T) {
	in := "bot\x1b]0;pwned\x07\x1b[2J‮gnp.exe\U000E0041\xff"
	got := safe(in, false)
	for _, bad := range []string{"\x1b", "\x07", "‮", "\U000E0041", "\xff"} {
		if strings.Contains(got, bad) {
			t.Errorf("safe left %q in %q", bad, got)
		}
	}
	if !strings.HasPrefix(got, "bot\\x1b]0;pwned") {
		t.Errorf("escape not shown: %q", got)
	}
	if safe("line1\nline2\tx", true) != "line1\nline2\tx" || strings.Contains(safe("a\nb", false), "\n") {
		t.Error("newline handling wrong")
	}
	if safe("plain text", false) != "plain text" {
		t.Error("clean text changed")
	}
}
