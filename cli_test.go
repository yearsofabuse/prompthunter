package main

import (
	"flag"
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
