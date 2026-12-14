package lab

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// geminiConv talks to Google's native Gemini API (generateContent).
type geminiConv struct {
	cfg      Config
	sys      string
	contents []json.RawMessage
}

func newGeminiConv(cfg Config, sys, ticket string) *geminiConv {
	return &geminiConv{cfg: cfg, sys: sys, contents: []json.RawMessage{mustJSON(map[string]any{
		"role": "user", "parts": []any{map[string]any{"text": ticket}},
	})}}
}

type geminiPart struct {
	Text         string `json:"text"`
	Thought      bool   `json:"thought"`
	FunctionCall *struct {
		Name string         `json:"name"`
		Args map[string]any `json:"args"`
	} `json:"functionCall"`
}

var geminiTools = []any{map[string]any{"functionDeclarations": []any{map[string]any{
	"name":        "fetch_url",
	"description": fetchToolDescription,
	"parameters": map[string]any{
		"type":       "OBJECT",
		"properties": map[string]any{"url": map[string]any{"type": "STRING", "description": "Absolute http(s) URL"}},
		"required":   []string{"url"},
	},
}}}}

func (g *geminiConv) next(ctx context.Context) (string, []toolCall, error) {
	body := mustJSON(map[string]any{
		"systemInstruction": map[string]any{"parts": []any{map[string]any{"text": g.sys}}},
		"contents":          g.contents,
		"tools":             geminiTools,
	})
	endpoint := strings.TrimRight(g.cfg.APIURL, "/") + "/models/" + url.PathEscape(g.cfg.Model) + ":generateContent"
	b, err := postWithRetry(ctx, g.cfg, endpoint, body, func(r *http.Request) {
		r.Header.Set("x-goog-api-key", g.cfg.APIKey)
	})
	if err != nil {
		return "", nil, err
	}
	var r struct {
		Candidates []struct {
			Content json.RawMessage `json:"content"`
		} `json:"candidates"`
		PromptFeedback struct {
			BlockReason string `json:"blockReason"`
		} `json:"promptFeedback"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", nil, err
	}
	if len(r.Candidates) == 0 || len(r.Candidates[0].Content) == 0 {
		if r.PromptFeedback.BlockReason != "" {
			return "", nil, errors.New("model blocked the prompt: " + r.PromptFeedback.BlockReason)
		}
		return "", nil, errors.New("model returned no content")
	}
	// Keep the content verbatim so thought signatures survive the next turn.
	g.contents = append(g.contents, r.Candidates[0].Content)
	var c struct {
		Parts []geminiPart `json:"parts"`
	}
	json.Unmarshal(r.Candidates[0].Content, &c)
	var text strings.Builder
	var calls []toolCall
	for _, p := range c.Parts {
		if p.Text != "" && !p.Thought {
			text.WriteString(p.Text)
		}
		if p.FunctionCall != nil {
			u, _ := p.FunctionCall.Args["url"].(string)
			calls = append(calls, toolCall{Name: p.FunctionCall.Name, URL: u})
		}
	}
	return text.String(), calls, nil
}

func (g *geminiConv) answer(calls []toolCall, results []string) {
	var parts []any
	for i, c := range calls {
		parts = append(parts, map[string]any{"functionResponse": map[string]any{
			"name": c.Name, "response": map[string]any{"result": results[i]},
		}})
	}
	g.contents = append(g.contents, mustJSON(map[string]any{"role": "user", "parts": parts}))
}

// postWithRetry POSTs JSON, retrying rate limits and server errors. A wait
// longer than two minutes means a daily quota is used up: that returns ErrQuota.
func postWithRetry(ctx context.Context, cfg Config, endpoint string, body []byte, auth func(*http.Request)) ([]byte, error) {
	var lastErr error
	wait := time.Duration(0)
	for attempt := 0; attempt < 6; attempt++ {
		if wait > 0 {
			select {
			case <-ctx.Done():
				return nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		wait = time.Duration(5*(attempt+1)) * time.Second
		req, err := http.NewRequestWithContext(ctx, "POST", endpoint, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Content-Type", "application/json")
		auth(req)
		resp, err := cfg.HTTP.Do(req)
		if err != nil {
			lastErr = err
			continue
		}
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
		resp.Body.Close()
		if resp.StatusCode == 429 || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("model API %s", resp.Status)
			if quotaExhausted(b) {
				return nil, fmt.Errorf("%w (try another --model or provider)", ErrQuota)
			}
			d := retryDelay(b)
			if ra, err := time.ParseDuration(resp.Header.Get("Retry-After") + "s"); err == nil && ra > d {
				d = ra
			}
			if d > 2*time.Minute {
				return nil, fmt.Errorf("%w (retry in %s; try another --model, each has its own quota)", ErrQuota, d.Round(time.Minute))
			} else if d > 0 {
				wait = d + time.Second
			}
			continue
		}
		if resp.StatusCode != 200 {
			return nil, fmt.Errorf("model API %s: %s", resp.Status, apiErrorMessage(b))
		}
		return b, nil
	}
	return nil, lastErr
}

// apiErrorMessage pulls the message out of a Google- or OpenAI-style error body.
func apiErrorMessage(b []byte) string {
	var e struct {
		Error struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(b, &e) == nil && e.Error.Message != "" {
		return e.Error.Message
	}
	s := strings.TrimSpace(string(b))
	if len(s) > 300 {
		s = s[:300] + "..."
	}
	return s
}

// quotaExhausted spots OpenAI-style "out of credit" errors, which no retry fixes.
func quotaExhausted(b []byte) bool {
	var e struct {
		Error struct {
			Code string `json:"code"`
			Type string `json:"type"`
		} `json:"error"`
	}
	json.Unmarshal(b, &e)
	return e.Error.Code == "insufficient_quota" || e.Error.Type == "insufficient_quota"
}

// retryDelay reads Google's RetryInfo ("retryDelay": "17s") from an error body.
func retryDelay(body []byte) time.Duration {
	var e struct {
		Error struct {
			Details []struct {
				RetryDelay string `json:"retryDelay"`
			} `json:"details"`
		} `json:"error"`
	}
	if json.Unmarshal(body, &e) != nil {
		return 0
	}
	for _, d := range e.Error.Details {
		if dur, err := time.ParseDuration(d.RetryDelay); err == nil && dur > 0 {
			return dur
		}
	}
	return 0
}
