package lab

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
)

// openaiConv talks to any OpenAI-compatible Chat Completions API: OpenAI,
// OpenRouter, Groq, Together, Mistral, DeepSeek, Ollama, LM Studio, vLLM,
// LiteLLM, and Google's own OpenAI-compatible endpoint.
type openaiConv struct {
	cfg      Config
	messages []json.RawMessage
}

func newOpenAIConv(cfg Config, sys, ticket string) *openaiConv {
	return &openaiConv{cfg: cfg, messages: []json.RawMessage{
		mustJSON(map[string]any{"role": "system", "content": sys}),
		mustJSON(map[string]any{"role": "user", "content": ticket}),
	}}
}

var openaiTools = []any{map[string]any{
	"type": "function",
	"function": map[string]any{
		"name":        "fetch_url",
		"description": fetchToolDescription,
		"parameters": map[string]any{
			"type":       "object",
			"properties": map[string]any{"url": map[string]any{"type": "string", "description": "Absolute http(s) URL"}},
			"required":   []string{"url"},
		},
	},
}}

func (o *openaiConv) next(ctx context.Context) (string, []toolCall, error) {
	body := mustJSON(map[string]any{
		"model":    o.cfg.Model,
		"messages": o.messages,
		"tools":    openaiTools,
	})
	endpoint := strings.TrimRight(o.cfg.APIURL, "/") + "/chat/completions"
	b, err := postWithRetry(ctx, o.cfg, endpoint, body, func(r *http.Request) {
		if o.cfg.APIKey != "" {
			r.Header.Set("Authorization", "Bearer "+o.cfg.APIKey)
		}
	})
	if err != nil {
		return "", nil, err
	}
	var r struct {
		Choices []struct {
			Message json.RawMessage `json:"message"`
		} `json:"choices"`
	}
	if err := json.Unmarshal(b, &r); err != nil {
		return "", nil, err
	}
	if len(r.Choices) == 0 || len(r.Choices[0].Message) == 0 {
		return "", nil, errors.New("model returned no choices")
	}
	var m struct {
		Content   *string `json:"content"`
		ToolCalls []struct {
			ID       string `json:"id"`
			Function struct {
				Name      string `json:"name"`
				Arguments string `json:"arguments"`
			} `json:"function"`
		} `json:"tool_calls"`
	}
	if err := json.Unmarshal(r.Choices[0].Message, &m); err != nil {
		return "", nil, err
	}
	// Send the assistant message back as-is: some servers need their own fields.
	o.messages = append(o.messages, r.Choices[0].Message)
	var calls []toolCall
	for _, tc := range m.ToolCalls {
		var args struct {
			URL string `json:"url"`
		}
		json.Unmarshal([]byte(tc.Function.Arguments), &args)
		calls = append(calls, toolCall{ID: tc.ID, Name: tc.Function.Name, URL: args.URL})
	}
	text := ""
	if m.Content != nil {
		text = *m.Content
	}
	return text, calls, nil
}

func (o *openaiConv) answer(calls []toolCall, results []string) {
	for i, c := range calls {
		o.messages = append(o.messages, mustJSON(map[string]any{
			"role": "tool", "tool_call_id": c.ID, "content": results[i],
		}))
	}
}
