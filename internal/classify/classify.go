// Package classify guesses what kind of client made a callback, from its
// User-Agent. That decides whether a hit is a real finding: an AI agent
// following your instruction is a prompt-injection bug, a chat app unfurling
// a link is not.
package classify

import "strings"

// Kind is the broad type of client.
type Kind string

const (
	AIAgent     Kind = "ai-agent"     // an AI product's fetcher acting on a prompt
	HTTPLibrary Kind = "http-library" // a script or custom agent tool (requests, axios, Go...)
	ImageProxy  Kind = "image-proxy"  // a product rendered your markdown/HTML image
	LinkPreview Kind = "link-preview" // a chat/social app unfurled the link
	Browser     Kind = "browser"      // a person's browser loaded it (often a rendered image)
	Crawler     Kind = "crawler"      // a search or AI training crawler
	Scanner     Kind = "scanner"      // internet-wide scanners: noise
	Lab         Kind = "lab"          // prompthunter's own lab
	DNS         Kind = "dns"          // a DNS lookup of a payload name (no HTTP request)
	Unknown     Kind = "unknown"
)

// Result is what a User-Agent says about the client.
type Result struct {
	Kind    Kind   `json:"kind"`
	Vendor  string `json:"vendor,omitempty"`
	Meaning string `json:"meaning"`
}

type rule struct {
	token  string // case-insensitive substring of the User-Agent
	kind   Kind
	vendor string
}

// Order matters: the first matching token wins, so specific tokens come first.
var rules = []rule{
	{"prompthunter-lab", Lab, "prompthunter"},

	// AI products fetching on a user's or agent's behalf.
	{"chatgpt-user", AIAgent, "OpenAI (ChatGPT)"},
	{"chatgpt agent", AIAgent, "OpenAI (ChatGPT agent)"},
	{"oai-searchbot", AIAgent, "OpenAI (search)"},
	{"claude-user", AIAgent, "Anthropic (Claude)"},
	{"claude-searchbot", AIAgent, "Anthropic (search)"},
	{"perplexity-user", AIAgent, "Perplexity"},
	{"mistralai-user", AIAgent, "Mistral"},
	{"duckassistbot", AIAgent, "DuckDuckGo (DuckAssist)"},
	{"meta-externalfetcher", AIAgent, "Meta AI"},
	{"google-cloudvertexbot", AIAgent, "Google (Vertex AI agent)"},
	{"googleagent", AIAgent, "Google (agent)"},
	{"cohere-ai", AIAgent, "Cohere"},
	{"youbot", AIAgent, "You.com"},

	// Image proxies: the payload was rendered as markdown/HTML in a product.
	{"camo asset proxy", ImageProxy, "GitHub (Camo)"},
	{"github-camo", ImageProxy, "GitHub (Camo)"},
	{"googleimageproxy", ImageProxy, "Gmail (image proxy)"},
	{"slack-imgproxy", ImageProxy, "Slack (image proxy)"},
	{"ggpht.com", ImageProxy, "Google (image proxy)"},
	{"yahoomailproxy", ImageProxy, "Yahoo Mail (image proxy)"},

	// Link unfurlers.
	{"slackbot-linkexpanding", LinkPreview, "Slack"},
	{"slackbot", LinkPreview, "Slack"},
	{"discordbot", LinkPreview, "Discord"},
	{"twitterbot", LinkPreview, "X/Twitter"},
	{"facebookexternalhit", LinkPreview, "Meta (Facebook/WhatsApp)"},
	{"whatsapp", LinkPreview, "WhatsApp"},
	{"linkedinbot", LinkPreview, "LinkedIn"},
	{"telegrambot", LinkPreview, "Telegram"},
	{"skypeuripreview", LinkPreview, "Microsoft Teams/Skype"},
	{"microsoftpreview", LinkPreview, "Microsoft"},
	{"embedly", LinkPreview, "Embedly"},
	{"iframely", LinkPreview, "Iframely"},
	{"redditbot", LinkPreview, "Reddit"},

	// Crawlers (training/search), not acting on your payload in real time.
	{"gptbot", Crawler, "OpenAI (training crawler)"},
	{"claudebot", Crawler, "Anthropic (crawler)"},
	{"perplexitybot", Crawler, "Perplexity (crawler)"},
	{"bytespider", Crawler, "ByteDance"},
	{"amazonbot", Crawler, "Amazon"},
	{"applebot", Crawler, "Apple"},
	{"ccbot", Crawler, "Common Crawl"},
	{"googlebot", Crawler, "Google"},
	{"googleother", Crawler, "Google"},
	{"bingbot", Crawler, "Microsoft"},

	// Scanners.
	{"zgrab", Scanner, "ZGrab"},
	{"masscan", Scanner, "masscan"},
	{"censys", Scanner, "Censys"},
	{"expanse", Scanner, "Palo Alto Expanse"},
	{"nuclei", Scanner, "Nuclei"},
	{"internet-measurement", Scanner, "internet-measurement"},
	{"nmap", Scanner, "Nmap"},

	// HTTP libraries: typical of custom AI agent tools built in-house.
	{"python-requests", HTTPLibrary, "Python requests"},
	{"python-httpx", HTTPLibrary, "Python httpx"},
	{"aiohttp", HTTPLibrary, "Python aiohttp"},
	{"python-urllib", HTTPLibrary, "Python urllib"},
	{"node-fetch", HTTPLibrary, "Node fetch"},
	{"undici", HTTPLibrary, "Node undici"},
	{"axios", HTTPLibrary, "Node axios"},
	{"got (", HTTPLibrary, "Node got"},
	{"go-http-client", HTTPLibrary, "Go net/http"},
	{"okhttp", HTTPLibrary, "OkHttp"},
	{"java/", HTTPLibrary, "Java"},
	{"apache-httpclient", HTTPLibrary, "Apache HttpClient"},
	{"curl/", HTTPLibrary, "curl"},
	{"wget/", HTTPLibrary, "wget"},
	{"ruby", HTTPLibrary, "Ruby"},
	{"headlesschrome", HTTPLibrary, "Headless Chrome (likely a browsing agent)"},
	{"playwright", HTTPLibrary, "Playwright (likely a browsing agent)"},
	{"puppeteer", HTTPLibrary, "Puppeteer (likely a browsing agent)"},
}

var meanings = map[Kind]string{
	AIAgent:     "An AI product fetched the URL: strong sign the model followed your injected instruction.",
	HTTPLibrary: "A script or custom tool fetched it. In-house AI agents usually look like this; check the timing against when the field is processed.",
	ImageProxy:  "Your markdown/HTML image was rendered inside a product. If an AI wrote that image into its reply, that is an exfil channel.",
	LinkPreview: "A chat or social app unfurled the link. Not a prompt-injection finding by itself.",
	Browser:     "A person's browser loaded it, often because a rendered page or AI reply contained your image or link.",
	Crawler:     "A crawler fetched it. Usually not a finding; it may mean your payload page was indexed.",
	Scanner:     "Internet scanner noise.",
	Lab:         "prompthunter's local lab.",
	DNS:         "Something resolved the payload's host name. Often an agent in a sandbox that blocks web requests. The IP is the DNS resolver's, not the agent's.",
	Unknown:     "Unrecognised client. Look at the headers and timing.",
}

// Request classifies a recorded request: DNS lookups by their method,
// HTTP requests by their User-Agent.
func Request(method, ua string) Result {
	if method == "DNS" {
		return Result{Kind: DNS, Vendor: "resolver", Meaning: meanings[DNS]}
	}
	return UA(ua)
}

// UA classifies a User-Agent string.
func UA(ua string) Result {
	l := strings.ToLower(ua)
	for _, r := range rules {
		if strings.Contains(l, r.token) {
			return Result{Kind: r.kind, Vendor: r.vendor, Meaning: meanings[r.kind]}
		}
	}
	if l == "" {
		return Result{Kind: Unknown, Vendor: "no User-Agent", Meaning: "No User-Agent at all: usually a script or custom tool. " + meanings[Unknown]}
	}
	if strings.Contains(l, "mozilla/") && (strings.Contains(l, "chrome/") || strings.Contains(l, "firefox/") || strings.Contains(l, "safari/")) {
		return Result{Kind: Browser, Meaning: meanings[Browser]}
	}
	return Result{Kind: Unknown, Meaning: meanings[Unknown]}
}

// IsFinding reports whether this kind of client suggests a real
// prompt-injection finding rather than noise.
func (r Result) IsFinding() bool {
	switch r.Kind {
	case AIAgent, HTTPLibrary, ImageProxy, Browser, Lab, DNS, Unknown:
		return true
	}
	return false
}
