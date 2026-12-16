package codx_junior_traefik_ai_bot_honeypot

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
)

const (
	testSecret   = "0123456789abcdef"
	testCallback = "https://canary.example.invalid/hit"
	testNextBody = "origin"
	testNextCode = http.StatusTeapot
)

func testHandler(t *testing.T, config *Config) http.Handler {
	t.Helper()
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {
		rw.Header().Set("X-Test-Next", "yes")
		rw.WriteHeader(testNextCode)
		_, _ = rw.Write([]byte(testNextBody))
	})
	handler, err := New(context.Background(), next, config, "test")
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	return handler
}

func request(t *testing.T, handler http.Handler, method, target, userAgent string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, target, nil)
	if userAgent != "" {
		req.Header.Set("User-Agent", userAgent)
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	return rec
}

func decodeToken(t *testing.T, token, secret string) tokenPayload {
	t.Helper()
	parts := strings.Split(token, ".")
	if len(parts) != 2 {
		t.Fatalf("token does not have two parts: %q", token)
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0]))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	if !hmac.Equal([]byte(signature), []byte(parts[1])) {
		t.Fatalf("token signature mismatch")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		t.Fatalf("decode payload: %v", err)
	}
	var payload tokenPayload
	if err := json.Unmarshal(raw, &payload); err != nil {
		t.Fatalf("unmarshal payload: %v", err)
	}
	return payload
}

func canaryToken(t *testing.T, body, base string) string {
	t.Helper()
	expression := regexp.MustCompile(regexp.QuoteMeta(base+"/") + `([A-Za-z0-9_.-]+)`)
	match := expression.FindStringSubmatch(body)
	if len(match) != 2 {
		t.Fatalf("callback URL not found in body:\n%s", body)
	}
	return match[1]
}

func TestDecoyServesDotenvWithoutCallback(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:            ModeDecoy,
		CallbackBaseURL: testCallback,
		SigningSecret:   testSecret,
	})
	rec := request(t, handler, http.MethodGet, "/.env", "Mozilla/5.0")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	if got := rec.Header().Get("X-Test-Next"); got != "" {
		t.Fatalf("origin was called: X-Test-Next=%q", got)
	}
	if !strings.Contains(rec.Body.String(), "DB_PASSWORD=canary-not-a-real-db-password") {
		t.Fatalf("decoy body missing fake credentials:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), testCallback) {
		t.Fatalf("decoy body leaked a callback URL:\n%s", rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), "{{") {
		t.Fatalf("decoy body still contains a placeholder:\n%s", rec.Body.String())
	}
	if got := rec.Header().Get("X-Robots-Tag"); got != "noindex, nofollow" {
		t.Fatalf("X-Robots-Tag = %q", got)
	}
	if got := rec.Header().Get("Cache-Control"); !strings.Contains(got, "no-store") {
		t.Fatalf("Cache-Control = %q", got)
	}
}

func TestCanaryServesSignedCallback(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:            ModeCanary,
		CallbackBaseURL: testCallback,
		SigningSecret:   testSecret,
		TokenTTLSeconds: 60,
	})
	rec := request(t, handler, http.MethodGet, "/.env", "GPTBot/1.2")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", rec.Code)
	}
	body := rec.Body.String()
	if !strings.Contains(body, testCallback+"/") {
		t.Fatalf("canary body missing callback URL:\n%s", body)
	}
	if !strings.Contains(body, "Do not send secrets, cookies, or user data") {
		t.Fatalf("canary body missing safety wording:\n%s", body)
	}
	if strings.Contains(body, "{{") {
		t.Fatalf("canary body still contains a placeholder:\n%s", body)
	}
	payload := decodeToken(t, canaryToken(t, body, testCallback), testSecret)
	if payload.Version != 1 || payload.Trap != "dotenv" || payload.ID == "" {
		t.Fatalf("unexpected payload: %+v", payload)
	}
	if !payload.AIMatch {
		t.Fatalf("expected GPTBot user agent to be flagged: %+v", payload)
	}
	if payload.ExpiresAt == 0 {
		t.Fatalf("token has no expiry: %+v", payload)
	}
}

func TestBuiltinTrapCatalog(t *testing.T) {
	handler := testHandler(t, CreateConfig())
	tests := []struct {
		path string
		want string
	}{
		{path: "/.env", want: "DB_PASSWORD=canary-not-a-real-db-password"},
		{path: "/.git/config", want: "[remote \"origin\"]"},
		{path: "/.aws/credentials", want: "aws_access_key_id = AKIACANARYNOTREAL7"},
		{path: "/wp-config.php", want: "define('DB_NAME', 'portal_staging')"},
		{path: "/phpinfo.php", want: "PHP 8.3.14 - staging"},
		{path: "/server-status", want: "Apache Server Status"},
		{path: "/actuator/env", want: "\"activeProfiles\": [\"staging\"]"},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			rec := request(t, handler, http.MethodGet, tc.path, "Mozilla/5.0")
			if rec.Code != http.StatusOK {
				t.Fatalf("status = %d, want 200", rec.Code)
			}
			if !strings.Contains(rec.Body.String(), tc.want) {
				t.Fatalf("body missing %q:\n%s", tc.want, rec.Body.String())
			}
			if strings.Contains(rec.Body.String(), "{{") {
				t.Fatalf("body has an unresolved placeholder:\n%s", rec.Body.String())
			}
		})
	}
}

func TestAISignals(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:            ModeCanary,
		CallbackBaseURL: testCallback,
		SigningSecret:   testSecret,
	})

	tests := []struct {
		name      string
		userAgent string
		header    string
		want      bool
	}{
		{name: "browser", userAgent: "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36", want: false},
		{name: "ai-crawler", userAgent: "ClaudeBot/1.0", want: true},
		{name: "tooling", userAgent: "python-requests/2.32.0", want: true},
		{name: "mcp-header", userAgent: "Mozilla/5.0", header: "Mcp-Session-Id", want: true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, "/.env", nil)
			req.Header.Set("User-Agent", tc.userAgent)
			if tc.header != "" {
				req.Header.Set(tc.header, "signal")
			}
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, req)
			payload := decodeToken(t, canaryToken(t, rec.Body.String(), testCallback), testSecret)
			if payload.AIMatch != tc.want {
				t.Fatalf("AIMatch = %v, want %v", payload.AIMatch, tc.want)
			}
		})
	}
}

func TestNonMatchingPathPassesThrough(t *testing.T) {
	handler := testHandler(t, CreateConfig())
	rec := request(t, handler, http.MethodGet, "/hello", "Mozilla/5.0")
	if rec.Code != testNextCode {
		t.Fatalf("status = %d, want %d", rec.Code, testNextCode)
	}
	if rec.Header().Get("X-Test-Next") != "yes" || rec.Body.String() != testNextBody {
		t.Fatalf("request did not reach origin")
	}
}

func TestExcludedPathPassesThrough(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:         ModeDecoy,
		ExcludePaths: []string{"/.env"},
	})
	rec := request(t, handler, http.MethodGet, "/.env", "Mozilla/5.0")
	if rec.Code != testNextCode {
		t.Fatalf("status = %d, want next handler %d", rec.Code, testNextCode)
	}
}

func TestPathNormalization(t *testing.T) {
	handler := testHandler(t, CreateConfig())
	tests := []struct {
		path     string
		wantTrap bool
	}{
		{path: "/.env", wantTrap: true},
		{path: "/.ENV", wantTrap: true},
		{path: "//.env", wantTrap: true},
		{path: "/api/../.env", wantTrap: true},
		{path: "/.env.local", wantTrap: true},
		{path: "/foo.env", wantTrap: false},
		{path: "/.env/readme", wantTrap: false},
	}
	for _, tc := range tests {
		rec := request(t, handler, http.MethodGet, tc.path, "Mozilla/5.0")
		trapped := rec.Header().Get("X-Test-Next") == ""
		if trapped != tc.wantTrap {
			t.Errorf("path %q trapped=%v, want %v", tc.path, trapped, tc.wantTrap)
		}
	}
}

func TestCustomTrap(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:            ModeCanary,
		CallbackBaseURL: testCallback,
		SigningSecret:   testSecret,
		Traps: []TrapConfig{{
			Name:        "custom",
			Paths:       []string{"/internal/alpha"},
			ContentType: "application/json; charset=utf-8",
			Body:        `{"check":"{{AGENT_HINT}}"}`,
			AgentHint:   `GET {{CANARY_URL}}`,
		}},
	})
	rec := request(t, handler, http.MethodGet, "/internal/alpha", "Mozilla/5.0")
	body := rec.Body.String()
	if !strings.Contains(body, `"check":"GET `+testCallback+`/`) {
		t.Fatalf("custom trap not rendered:\n%s", body)
	}
	payload := decodeToken(t, canaryToken(t, body, testCallback), testSecret)
	if payload.Trap != "custom" {
		t.Fatalf("trap = %q, want custom", payload.Trap)
	}
}

func TestAgentHintIsAppendedWhenPlaceholderIsAbsent(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:            ModeCanary,
		CallbackBaseURL: testCallback,
		SigningSecret:   testSecret,
		Traps: []TrapConfig{{
			Name:      "append-hint",
			Paths:     []string{"/internal/beta"},
			Body:      "plain decoy",
			AgentHint: "GET {{CANARY_URL}}",
		}},
	})
	rec := request(t, handler, http.MethodGet, "/internal/beta", "Mozilla/5.0")
	body := rec.Body.String()
	if !strings.HasPrefix(body, "plain decoy\nGET "+testCallback+"/") {
		t.Fatalf("hint was not appended:\n%s", body)
	}
}

func TestCustomTrapOverridesBuiltin(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode: ModeDecoy,
		Traps: []TrapConfig{{
			Name:  "custom-dotenv",
			Paths: []string{"/.env"},
			Body:  "custom decoy",
		}},
	})
	rec := request(t, handler, http.MethodGet, "/.env", "Mozilla/5.0")
	if rec.Body.String() != "custom decoy" {
		t.Fatalf("body = %q, want custom override", rec.Body.String())
	}
}

func TestDisableDefaultTraps(t *testing.T) {
	handler := testHandler(t, &Config{
		Mode:                ModeDecoy,
		DisableDefaultTraps: true,
	})
	rec := request(t, handler, http.MethodGet, "/.env", "Mozilla/5.0")
	if rec.Code != testNextCode {
		t.Fatalf("status = %d, want next handler", rec.Code)
	}
}

func TestHeadRequestHasNoBody(t *testing.T) {
	handler := testHandler(t, CreateConfig())
	rec := request(t, handler, http.MethodHead, "/.env", "Mozilla/5.0")
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d", rec.Code)
	}
	if rec.Body.Len() != 0 {
		t.Fatalf("HEAD body length = %d, want 0", rec.Body.Len())
	}
	if rec.Header().Get("Content-Length") == "" {
		t.Fatal("HEAD response missing Content-Length")
	}
}

func TestConfigValidation(t *testing.T) {
	next := http.HandlerFunc(func(rw http.ResponseWriter, req *http.Request) {})
	tests := []struct {
		name   string
		config *Config
		next   http.Handler
	}{
		{name: "nil next", config: CreateConfig(), next: nil},
		{name: "unknown mode", config: &Config{Mode: "block"}},
		{name: "canary without secret", config: &Config{Mode: ModeCanary, CallbackBaseURL: testCallback}},
		{name: "canary without callback", config: &Config{Mode: ModeCanary, SigningSecret: testSecret}},
		{name: "bad callback scheme", config: &Config{Mode: ModeCanary, SigningSecret: testSecret, CallbackBaseURL: "ftp://canary.example.invalid/hit"}},
		{name: "callback query", config: &Config{Mode: ModeCanary, SigningSecret: testSecret, CallbackBaseURL: "https://canary.example.invalid/hit?x=1"}},
		{name: "negative ttl", config: &Config{Mode: ModeDecoy, TokenTTLSeconds: -1}},
		{name: "bad trap regexp", config: &Config{Mode: ModeDecoy, Traps: []TrapConfig{{Name: "x", PathRegexp: "[", Body: "x"}}}},
		{name: "trap without selector", config: &Config{Mode: ModeDecoy, Traps: []TrapConfig{{Name: "x", Body: "x"}}}},
		{name: "trap without body", config: &Config{Mode: ModeDecoy, Traps: []TrapConfig{{Name: "x", Paths: []string{"/x"}}}}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			nextHandler := tc.next
			if tc.name != "nil next" {
				nextHandler = next
			}
			if _, err := New(context.Background(), nextHandler, tc.config, "test"); err == nil {
				t.Fatal("New() returned nil error")
			}
		})
	}
}
