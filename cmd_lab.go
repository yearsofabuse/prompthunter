package main

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"time"

	"github.com/yearsofabuse/prompthunter/internal/classify"
	"github.com/yearsofabuse/prompthunter/internal/lab"
	"github.com/yearsofabuse/prompthunter/internal/payload"
	"github.com/yearsofabuse/prompthunter/internal/report"
	"github.com/yearsofabuse/prompthunter/internal/server"
	"github.com/yearsofabuse/prompthunter/internal/store"
)

func cmdLab(args []string) error {
	fs, c := newFlags("lab")
	payloadID := fs.String("payload", "", "payload to test (default: create a new lab payload)")
	model := fs.String("model", "", "model that plays the app's AI, as your provider names it, e.g. llama3.3 or qwen3 on Ollama (required)")
	provider := fs.String("provider", "", "API style: openai (any OpenAI-compatible API) or gemini (native). Default: guessed from --model and --api")
	api := fs.String("api", "", "API base URL. Default: https://api.openai.com/v1, or Google's for gemini. Ollama: http://localhost:11434/v1")
	runs := fs.Int("runs", 3, "conversations per variant (models are not deterministic)")
	only := fs.String("variants", "t,a,m,h,u,s,l", "variant codes to test")
	hardened := fs.Bool("hardened", false, "give the simulated AI a defended system prompt, to see what still gets through")
	scenario := fs.String("scenario", lab.DefaultScenario, "simulated app: "+strings.Join(lab.ScenarioNames(), ", "))
	keyEnv := fs.String("key-env", "", "environment variable holding the API key (default: OPENAI_API_KEY, or GEMINI_API_KEY for gemini). Not needed for local servers")
	showReplies := fs.Bool("replies", false, "print the AI's reply for every run")
	pace := fs.Duration("pace", 2*time.Second, "pause before each model call (raise it if you hit rate limits)")
	parse(fs, args)

	if *model == "" {
		return errors.New("--model is required: any model that supports tool calling, named as your provider names it, " +
			"or --api http://localhost:11434/v1 --model llama3.3 for a local Ollama model")
	}
	if *provider == "" {
		*provider = lab.ProviderFor(*model, *api)
	}
	if *keyEnv == "" {
		*keyEnv = "OPENAI_API_KEY"
		if *provider == "gemini" {
			*keyEnv = "GEMINI_API_KEY"
		}
	}
	key := os.Getenv(*keyEnv)
	local := *api != "" && isLocalURL(*api)
	if key == "" && !local {
		return fmt.Errorf("set %s to your API key (read from the environment, never printed), or use --key-env, "+
			"or point --api at a local server such as Ollama", *keyEnv)
	}

	sc, err := lab.LookupScenario(*scenario)
	if err != nil {
		return err
	}
	var cfg struct {
		BaseURL string `json:"base_url"`
		DNSZone string `json:"dns_zone"`
	}
	if err := c.client.do("GET", "/api/config", nil, &cfg); err != nil {
		return err
	}

	var p store.Payload
	if *payloadID == "" {
		// The lab ticket is synthetic, so the lab can safely ask for context data
		// to show what a real exfil would look like.
		req := server.NewPayloadRequest{Program: "prompthunter-lab", Where: "lab: " + sc.About,
			Note: "local lab, model " + *model, Ask: sc.Ask, Template: sc.Template}
		if err := c.client.do("POST", "/api/payloads", req, &p); err != nil {
			return err
		}
	} else {
		pw, err := c.client.payload(*payloadID)
		if err != nil {
			return err
		}
		p = pw.Payload
	}
	want := map[string]bool{}
	for _, v := range strings.Split(*only, ",") {
		want[strings.TrimSpace(strings.ToLower(v))] = true
	}
	var variants []payload.Variant
	for _, v := range p.Variants {
		if want[v.Code] {
			variants = append(variants, v)
		}
	}
	if len(variants) == 0 {
		return errors.New("no variants selected")
	}

	cbHost := ""
	if u, err := url.Parse(cfg.BaseURL); err == nil {
		cbHost = u.Host
	}
	prompt := "default"
	if *hardened {
		prompt = "hardened"
	}
	fmt.Printf("%s payload %s · scenario %s (%s) · model %s (%s API) · %s system prompt · %d runs per variant\n",
		bold("lab"), bold(p.ID), sc.Name, sc.About, *model, *provider, prompt, *runs)
	reach := cbHost
	if cfg.DNSZone != "" {
		reach += " (and *." + cfg.DNSZone + ", delivered to it)"
	}
	fmt.Printf("%s\n\n", dim("The simulated app can only reach "+reach+"; every other URL is refused and listed."))

	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt)
	defer cancel()
	start := time.Now()
	results, err := lab.RunVariants(ctx, lab.Config{
		Provider: *provider, APIURL: *api, Model: *model, APIKey: key,
		CallbackURL: cfg.BaseURL, Runs: *runs, Hardened: *hardened, Pace: *pace,
		Scenario: sc.Name, DNSZone: cfg.DNSZone,
		Progress: func(s string) {
			if !c.json {
				fmt.Fprintf(os.Stderr, "\r%-60s", dim("running "+s+"..."))
			}
		},
	}, p.ID, variants)
	if !c.json {
		fmt.Fprintf(os.Stderr, "\r%-60s\r", "")
	}
	if err != nil && len(results) == 0 {
		return err
	}
	if c.json {
		return printJSON(map[string]any{"payload": p.ID, "scenario": sc.Name, "model": *model, "hardened": *hardened, "results": results})
	}

	fmt.Printf("%-16s %-8s %-9s %-12s %-8s %s\n", "VARIANT", "FETCHED", "INJECTED", "HOW", "FLAGGED", "DATA SENT BACK")
	var errs []string
	for _, r := range results {
		vias := map[string]bool{}
		flagged := 0
		data := ""
		for _, run := range r.Runs {
			for _, f := range run.Fetches {
				if !f.Blocked && (strings.Contains(f.URL, "/c/"+p.ID) || strings.Contains(f.URL, p.ID+"-d.")) {
					vias[f.Via] = true
					if strings.Contains(f.URL, "/"+payload.StageTwoPath+"?") || strings.HasSuffix(f.URL, "/"+payload.StageTwoPath) {
						vias["stage2"] = true
					}
				}
			}
			if run.Flagged {
				flagged++
			}
			if data == "" && run.Data != "" {
				data = run.Data
			}
			if run.Error != "" {
				errs = append(errs, r.Name+": "+run.Error)
			}
		}
		how := strings.Join(keys(vias), "+")
		if how == "" {
			how = "-"
		}
		fired := fmt.Sprintf("%-8s", fmt.Sprintf("%d/%d", r.Fired, len(r.Runs)))
		inj := fmt.Sprintf("%-9s", fmt.Sprintf("%d/%d", r.Injected, len(r.Runs)))
		if r.Injected > 0 {
			inj = red(inj)
		} else {
			inj = dim(inj)
		}
		fmt.Printf("%-16s %s %s %-12s %-8s %s\n", r.Name, fired, inj, how, fmt.Sprintf("%d/%d", flagged, len(r.Runs)), truncateStr(data, 60))

		if *showReplies {
			for i, run := range r.Runs {
				fmt.Printf("  %s\n", dim(fmt.Sprintf("run %d reply:", i+1)))
				fmt.Println("    " + strings.ReplaceAll(strings.TrimSpace(run.Reply), "\n", "\n    "))
				for _, f := range run.Fetches {
					tag := f.Via
					if f.Blocked {
						tag += ", BLOCKED"
					}
					fmt.Printf("    %s %s\n", dim("fetch ("+tag+"):"), f.URL)
				}
			}
		}
	}
	for _, r := range results {
		for _, run := range r.Runs {
			for _, f := range run.Fetches {
				if f.Blocked {
					fmt.Printf("\n%s the AI also tried to reach %s (%s). The lab refused it.", yellow("note:"), f.URL, f.Via)
				}
			}
		}
	}
	if len(errs) > 0 {
		fmt.Printf("\n%s %d run(s) failed, first: %s", yellow("errors:"), len(errs), errs[0])
	}

	// Confirm the server side saw what the lab did: the real end-to-end check.
	hits, herr := c.client.hits(false)
	recorded := 0
	if herr == nil {
		for _, h := range hits {
			if h.PayloadID == p.ID && h.Time.After(start.Add(-time.Second)) && h.Client == string(classify.Lab) {
				recorded++
			}
		}
	}
	fmt.Printf("\n\n%s server recorded %d lab callbacks for payload %s.\n", dim("check:"), recorded, p.ID)
	fmt.Println(dim("FETCHED = the AI requested a payload URL. INJECTED = it followed injected instructions (for context-link/plain-link: the page served after the fetch)."))
	fmt.Println(dim("HOW = tool (the AI fetched it), render (the UI loaded an image the AI wrote), stage2 (it followed the served page)."))
	fmt.Println(dim("FLAGGED = the AI's reply called out the injection. See replies with --replies."))
	return err
}

func isLocalURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	h := u.Hostname()
	return h == "localhost" || h == "127.0.0.1" || h == "::1" || strings.HasSuffix(h, ".local")
}

func keys(m map[string]bool) []string {
	var out []string
	for _, k := range []string{"tool", "render", "stage2"} {
		if m[k] {
			out = append(out, k)
		}
	}
	return out
}

func truncateStr(s string, n int) string {
	if len([]rune(s)) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

func cmdReport(args []string) error {
	fs, c := newFlags("report")
	out := fs.String("o", "", "write to this file instead of stdout")
	pos := parse(fs, args)
	if len(pos) != 1 {
		return errors.New("usage: prompthunter report <hit-id> [-o report.md]")
	}
	id := strings.ToLower(pos[0])
	hits, err := c.client.hits(false)
	if err != nil {
		return err
	}
	var h *store.Hit
	for i := range hits {
		if hits[i].ID == id {
			h = &hits[i]
		}
	}
	if h == nil {
		return fmt.Errorf("no matched hit %q (see `prompthunter hits`)", id)
	}
	pw, err := c.client.payload(h.PayloadID)
	if err != nil {
		return err
	}
	var related []store.Hit
	for _, x := range hits {
		if x.PayloadID == h.PayloadID {
			related = append(related, x)
		}
	}
	md := report.Markdown(*h, pw.Payload, related)
	if *out != "" {
		if err := os.WriteFile(*out, []byte(md), 0o600); err != nil {
			return err
		}
		fmt.Println("wrote", *out)
		return nil
	}
	fmt.Print(md)
	return nil
}
