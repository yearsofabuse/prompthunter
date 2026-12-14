package classify

import "testing"

func TestUA(t *testing.T) {
	cases := []struct {
		ua   string
		kind Kind
	}{
		{"Mozilla/5.0 AppleWebKit/537.36 (KHTML, like Gecko); compatible; ChatGPT-User/1.0; +https://openai.com/bot", AIAgent},
		{"Mozilla/5.0 (compatible; Claude-User/1.0; +Claude-User@anthropic.com)", AIAgent},
		{"Mozilla/5.0 (Windows NT 5.1; rv:11.0) Gecko Firefox/11.0 (via ggpht.com GoogleImageProxy)", ImageProxy},
		{"github-camo (876de43e)", ImageProxy},
		{"Slackbot-LinkExpanding 1.0 (+https://api.slack.com/robots)", LinkPreview},
		{"Mozilla/5.0 (compatible; Discordbot/2.0; +https://discordapp.com)", LinkPreview},
		{"python-requests/2.32.3", HTTPLibrary},
		{"axios/1.7.2", HTTPLibrary},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36", Browser},
		{"Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)", Crawler},
		{"Mozilla/5.0 zgrab/0.x", Scanner},
		{"prompthunter-lab/1.0 (gemini-flash-latest; tool)", Lab},
		{"", Unknown},
	}
	for _, c := range cases {
		if got := UA(c.ua); got.Kind != c.kind {
			t.Errorf("%q: got %s (%s), want %s", c.ua, got.Kind, got.Vendor, c.kind)
		}
	}
}

func TestLinkPreviewIsNotAFinding(t *testing.T) {
	if UA("Slackbot-LinkExpanding 1.0").IsFinding() {
		t.Fatal("link previews are not findings")
	}
	if !UA("ChatGPT-User/1.0").IsFinding() {
		t.Fatal("AI agents are findings")
	}
}
