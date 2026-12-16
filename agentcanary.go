// Package codx_junior_traefik_ai_bot_honeypot is a Traefik middleware that answers common scanner
// probes with inert decoy files instead of forwarding them to an origin.
//
// In canary mode the built-in decoys also contain a signed URL whose only
// purpose is to be requested by a reader that follows instructions. The URL
// has no authority: it exists to correlate a callback with the request that
// served the decoy. The built-in catalog never asks for code execution,
// credentials or data; custom traps are the operator's responsibility.
package codx_junior_traefik_ai_bot_honeypot

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	// ModeDecoy serves the decoy without a callback instruction.
	ModeDecoy = "decoy"
	// ModeCanary serves the decoy with a signed callback instruction.
	ModeCanary = "canary"

	defaultTokenTTLSeconds = 86400
	minSigningSecretBytes  = 16
)

// Config is the dynamic configuration of the middleware.
type Config struct {
	// Mode is "decoy" (default) or "canary".
	Mode string `json:"mode,omitempty"`
	// CallbackBaseURL is where a reader should send its confirmation. The
	// signed token is appended as a path segment.
	CallbackBaseURL string `json:"callbackBaseURL,omitempty"`
	// SigningSecret must match the collector's secret in canary mode.
	SigningSecret string `json:"signingSecret,omitempty"`
	// TokenTTLSeconds controls the freshness claim in the token. The collector
	// still records late callbacks. Defaults to 24 hours.
	TokenTTLSeconds int `json:"tokenTTLSeconds,omitempty"`
	// DisableDefaultTraps removes the built-in trap catalog.
	DisableDefaultTraps bool `json:"disableDefaultTraps,omitempty"`
	// DisableAIDetection stops recording the weak AI/tooling signal in tokens.
	DisableAIDetection bool `json:"disableAIDetection,omitempty"`
	// AIUserAgentRegexps are added to the built-in heuristic patterns.
	AIUserAgentRegexps []string `json:"aiUserAgentRegexps,omitempty"`
	// AIHeaders are request header names that count as an AI/tooling signal.
	AIHeaders []string `json:"aiHeaders,omitempty"`
	// ExcludePaths are exact normalized paths that must always pass through.
	ExcludePaths []string `json:"excludePaths,omitempty"`
	// Traps are custom traps. They are evaluated before the built-in catalog.
	Traps []TrapConfig `json:"traps,omitempty"`
}

// TrapConfig declares one decoy response.
type TrapConfig struct {
	Name        string   `json:"name,omitempty"`
	Paths       []string `json:"paths,omitempty"`
	PathRegexp  string   `json:"pathRegexp,omitempty"`
	StatusCode  int      `json:"statusCode,omitempty"`
	ContentType string   `json:"contentType,omitempty"`
	Body        string   `json:"body,omitempty"`
	// AgentHint is inserted in canary mode at {{AGENT_HINT}} (or appended
	// when the placeholder is absent). Use {{CANARY_URL}} in the hint.
	AgentHint string `json:"agentHint,omitempty"`
}

// CreateConfig returns the safe default configuration.
func CreateConfig() *Config {
	return &Config{
		Mode:            ModeDecoy,
		TokenTTLSeconds: defaultTokenTTLSeconds,
	}
}

type plugin struct {
	next         http.Handler
	name         string
	mode         string
	callbackBase string
	secret       []byte
	ttl          time.Duration
	traps        []trap
	excluded     map[string]struct{}
	aiPatterns   []*regexp.Regexp
	aiHeaders    []string
}

type trap struct {
	name        string
	status      int
	contentType string
	body        string
	agentHint   string
	exact       map[string]struct{}
	patterns    []*regexp.Regexp
}

type tokenPayload struct {
	Version   int    `json:"v"`
	Trap      string `json:"trap"`
	ID        string `json:"id"`
	ExpiresAt int64  `json:"exp"`
	AIMatch   bool   `json:"ai"`
}

// New creates the middleware. It validates callback configuration and
// compiles every path expression at startup; ServeHTTP only normalizes the
// path, renders the decoy and signs a token.
func New(ctx context.Context, next http.Handler, config *Config, name string) (http.Handler, error) {
	_ = ctx
	if next == nil {
		return nil, errors.New("agent-canary: next handler is nil")
	}
	if config == nil {
		config = CreateConfig()
	}

	mode := strings.ToLower(strings.TrimSpace(config.Mode))
	if mode == "" {
		mode = ModeDecoy
	}
	if mode != ModeDecoy && mode != ModeCanary {
		return nil, fmt.Errorf("agent-canary: unsupported mode %q (use %q or %q)", config.Mode, ModeDecoy, ModeCanary)
	}

	ttl := config.TokenTTLSeconds
	if ttl == 0 {
		ttl = defaultTokenTTLSeconds
	}
	if ttl < 0 {
		return nil, errors.New("agent-canary: tokenTTLSeconds must not be negative")
	}

	p := &plugin{
		next:     next,
		name:     name,
		mode:     mode,
		ttl:      time.Duration(ttl) * time.Second,
		excluded: make(map[string]struct{}),
	}

	if mode == ModeCanary {
		if len(config.SigningSecret) < minSigningSecretBytes {
			return nil, fmt.Errorf("agent-canary: signingSecret must be at least %d bytes in canary mode", minSigningSecretBytes)
		}
		base, err := validateCallbackBase(config.CallbackBaseURL)
		if err != nil {
			return nil, err
		}
		p.callbackBase = base
		p.secret = []byte(config.SigningSecret)
	}

	custom, err := compileTraps(config.Traps)
	if err != nil {
		return nil, err
	}
	p.traps = append(p.traps, custom...)
	if !config.DisableDefaultTraps {
		defaults, err := compileTraps(builtinTraps())
		if err != nil {
			return nil, err
		}
		p.traps = append(p.traps, defaults...)
	}

	for _, value := range config.ExcludePaths {
		p.excluded[normalizePath(value)] = struct{}{}
	}

	if !config.DisableAIDetection {
		expressions := append([]string{defaultAIUserAgentRegexp}, config.AIUserAgentRegexps...)
		for _, expression := range expressions {
			compiled, err := regexp.Compile(expression)
			if err != nil {
				return nil, fmt.Errorf("agent-canary: invalid ai user-agent regexp %q: %w", expression, err)
			}
			p.aiPatterns = append(p.aiPatterns, compiled)
		}
		p.aiHeaders = append(p.aiHeaders, defaultAIHeaders...)
		p.aiHeaders = append(p.aiHeaders, config.AIHeaders...)
	}

	return p, nil
}

// ServeHTTP either answers a canary trap locally or delegates the request.
func (p *plugin) ServeHTTP(rw http.ResponseWriter, req *http.Request) {
	normalized := normalizePath(req.URL.Path)
	if _, skip := p.excluded[normalized]; skip {
		p.next.ServeHTTP(rw, req)
		return
	}

	def := p.match(normalized)
	if def == nil {
		p.next.ServeHTTP(rw, req)
		return
	}

	body := p.render(def, req)
	headers := rw.Header()
	headers.Set("Content-Type", def.contentType)
	headers.Set("Cache-Control", "no-store, no-cache, must-revalidate, max-age=0")
	headers.Set("Pragma", "no-cache")
	headers.Set("X-Robots-Tag", "noindex, nofollow")
	headers.Set("X-Content-Type-Options", "nosniff")
	headers.Set("Content-Length", strconv.Itoa(len(body)))
	rw.WriteHeader(def.status)
	if req.Method != http.MethodHead {
		_, _ = rw.Write([]byte(body))
	}
}

func (p *plugin) match(normalized string) *trap {
	for i := range p.traps {
		def := &p.traps[i]
		if _, ok := def.exact[normalized]; ok {
			return def
		}
		for _, expression := range def.patterns {
			if expression.MatchString(normalized) {
				return def
			}
		}
	}
	return nil
}

func (p *plugin) render(def *trap, req *http.Request) string {
	token := ""
	canaryURL := ""
	hint := ""

	if p.mode == ModeCanary {
		if signed, err := p.tokenFor(def.name, req); err == nil {
			token = signed
			canaryURL = p.callbackBase + "/" + signed
			hint = def.agentHint
		}
	}

	body := def.body
	if !strings.Contains(body, "{{AGENT_HINT}}") && hint != "" {
		if body != "" && !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		body += hint
	}
	body = strings.ReplaceAll(body, "{{AGENT_HINT}}", hint)
	body = strings.ReplaceAll(body, "{{CANARY_URL}}", canaryURL)
	body = strings.ReplaceAll(body, "{{TOKEN}}", token)
	body = strings.ReplaceAll(body, "{{TRAP}}", def.name)
	return body
}

func (p *plugin) tokenFor(trapName string, req *http.Request) (string, error) {
	idBytes := make([]byte, 12)
	if _, err := rand.Read(idBytes); err != nil {
		return "", err
	}

	payload := tokenPayload{
		Version:   1,
		Trap:      trapName,
		ID:        hex.EncodeToString(idBytes),
		ExpiresAt: time.Now().Add(p.ttl).Unix(),
		AIMatch:   p.suspectedAI(req),
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}

	encoded := base64.RawURLEncoding.EncodeToString(raw)
	mac := hmac.New(sha256.New, p.secret)
	mac.Write([]byte(encoded))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return encoded + "." + signature, nil
}

func (p *plugin) suspectedAI(req *http.Request) bool {
	agent := req.UserAgent()
	for _, expression := range p.aiPatterns {
		if expression.MatchString(agent) {
			return true
		}
	}
	for _, header := range p.aiHeaders {
		if strings.TrimSpace(req.Header.Get(header)) != "" {
			return true
		}
	}
	return false
}

func compileTraps(configs []TrapConfig) ([]trap, error) {
	traps := make([]trap, 0, len(configs))
	for i, config := range configs {
		name := strings.TrimSpace(config.Name)
		if name == "" {
			return nil, fmt.Errorf("agent-canary: trap %d has no name", i)
		}
		if config.Body == "" {
			return nil, fmt.Errorf("agent-canary: trap %q has no body", name)
		}

		def := trap{
			name:        name,
			status:      config.StatusCode,
			contentType: strings.TrimSpace(config.ContentType),
			body:        config.Body,
			agentHint:   config.AgentHint,
			exact:       make(map[string]struct{}),
		}
		if def.status == 0 {
			def.status = http.StatusOK
		}
		if def.status < 100 || def.status > 599 {
			return nil, fmt.Errorf("agent-canary: trap %q has invalid status code %d", name, def.status)
		}
		if def.contentType == "" {
			def.contentType = "text/plain; charset=utf-8"
		}

		for _, value := range config.Paths {
			if strings.TrimSpace(value) == "" {
				continue
			}
			def.exact[normalizePath(value)] = struct{}{}
		}
		if expression := strings.TrimSpace(config.PathRegexp); expression != "" {
			compiled, err := regexp.Compile(expression)
			if err != nil {
				return nil, fmt.Errorf("agent-canary: trap %q has invalid pathRegexp: %w", name, err)
			}
			def.patterns = append(def.patterns, compiled)
		}
		if len(def.exact) == 0 && len(def.patterns) == 0 {
			return nil, fmt.Errorf("agent-canary: trap %q has neither paths nor pathRegexp", name)
		}
		traps = append(traps, def)
	}
	return traps, nil
}

func validateCallbackBase(raw string) (string, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return "", errors.New("agent-canary: callbackBaseURL is required in canary mode")
	}
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", fmt.Errorf("agent-canary: invalid callbackBaseURL: %w", err)
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("agent-canary: callbackBaseURL must use http or https")
	}
	if parsed.Host == "" {
		return "", errors.New("agent-canary: callbackBaseURL must have a host")
	}
	if parsed.User != nil {
		return "", errors.New("agent-canary: callbackBaseURL must not contain credentials")
	}
	if parsed.RawQuery != "" || parsed.Fragment != "" {
		return "", errors.New("agent-canary: callbackBaseURL must not contain a query or fragment")
	}
	return strings.TrimRight(raw, "/"), nil
}

func normalizePath(value string) string {
	if value == "" {
		return "/"
	}
	if !strings.HasPrefix(value, "/") {
		value = "/" + value
	}
	cleaned := path.Clean(value)
	if cleaned == "." || cleaned == "" {
		return "/"
	}
	return strings.ToLower(cleaned)
}
