package authverify

import (
	"encoding/json"
	"errors"
	"net/http"
	"testing"
	"time"
)

func newEnvironmentVerifier(t *testing.T, issuer *testIssuer, now *time.Time, options ...Option) *Verifier {
	t.Helper()
	options = append([]Option{WithJWKSURL(issuer.url() + "/.well-known/jwks.json"), WithHTTPClient(issuer.server.Client()),
		WithClock(func() time.Time { return *now })}, options...)
	verifier, err := NewVerifier(issuer.url(), testAudience, options...)
	if err != nil {
		t.Fatalf("NewVerifier(): %v", err)
	}
	return verifier
}

func TestVerify_RefusesATokenFromTheOtherEnvironmentByDefault(t *testing.T) {
	issuer := newTestIssuer(t)
	now := testNow
	cases := map[string]struct {
		options  []Option
		tokenEnv string
		refused  bool
	}{
		"test token at a live API (default)": {nil, "test", true},
		"live token at a test API":           {[]Option{WithEnvironment(EnvironmentTest)}, "live", true},
		"live token at a live API":           {nil, "live", false},
		"test token at a test API":           {[]Option{WithEnvironment(EnvironmentTest)}, "test", false},
		"token issued before environments":   {nil, "", false},
		"test token at a gateway for both":   {[]Option{WithAnyEnvironment()}, "test", false},
		"live token at a gateway for both":   {[]Option{WithAnyEnvironment()}, "live", false},
		"unknown env at a gateway for both":  {[]Option{WithAnyEnvironment()}, "staging", true},
		"unknown env at a live API":          {nil, "staging", true},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			claims := issuer.validClaims()
			if c.tokenEnv != "" {
				claims["env"], claims["app_id"] = c.tokenEnv, "app_1"
			}
			verified, err := newEnvironmentVerifier(t, issuer, &now, c.options...).Verify(t.Context(), issuer.sign(t, claims, nil, issuer.privateKey))
			if c.refused != errors.Is(err, ErrWrongEnvironment) || (c.refused && !errors.Is(err, ErrInvalidToken)) {
				t.Fatalf("Verify() err = %v, want refused=%v", err, c.refused)
			}
			if !c.refused && (err != nil || verified.Environment != c.tokenEnv) {
				t.Fatalf("Verify() = %+v, %v", verified, err)
			}
		})
	}
}

func TestMiddleware_WrongEnvironmentIs401WrongEnvironmentProblem(t *testing.T) {
	issuer := newTestIssuer(t)
	now := testNow
	claims := issuer.validClaims()
	claims["env"] = "test"
	recorder, seen := serveWithMiddleware(t, newEnvironmentVerifier(t, issuer, &now), "Bearer "+issuer.sign(t, claims, nil, issuer.privateKey))
	var body map[string]any
	_ = json.Unmarshal(recorder.Body.Bytes(), &body)
	if recorder.Code != http.StatusUnauthorized || seen != nil || recorder.Header().Get("Content-Type") != "application/problem+json" ||
		body["type"] != "https://docs.leantel.dev/errors/wrong-environment" {
		t.Fatalf("status %d type %q body %v, want 401 wrong-environment problem", recorder.Code, recorder.Header().Get("Content-Type"), body)
	}
}

func TestNewVerifier_RejectsAnUnknownEnvironment(t *testing.T) {
	issuer := newTestIssuer(t)
	for _, environment := range []string{"staging", "*", ""} {
		if _, err := NewVerifier(issuer.url(), testAudience, WithEnvironment(environment)); err == nil {
			t.Fatalf("NewVerifier(WithEnvironment(%q)) = nil error, want refusal: only WithAnyEnvironment accepts both", environment)
		}
	}
}
