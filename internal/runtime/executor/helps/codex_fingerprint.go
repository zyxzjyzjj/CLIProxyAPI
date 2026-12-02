package helps

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/MoeForge/moego/ojson"
	"github.com/google/uuid"
	codexauth "github.com/router-for-me/CLIProxyAPI/v8/internal/auth/codex"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
)

const codexFingerprintMetadataPath = "client_metadata"

type CodexFingerprint struct {
	mode           config.CodexFingerprintMode
	installationID string
	sessionID      string
	threadID       string
	turnID         string
	turnStartedAt  int64
	promptCacheKey string
}

// ResolveCodexFingerprint derives one turn's wire IDs from the selected credential.
// Stable IDs do not depend on access tokens or runtime cache state.
func ResolveCodexFingerprint(cfg *config.Config, auth *cliproxyauth.Auth, headers http.Header, doc *ojson.Doc, fallbackSession string) (*CodexFingerprint, error) {
	if auth.AuthKind() != cliproxyauth.AuthKindOAuth || !cliproxyauth.IsCodexAuthRecord(auth) {
		return nil, nil
	}
	var rawMode string
	if cfg != nil {
		rawMode = string(cfg.Codex.FingerprintMode)
	}
	if override, exists := auth.Metadata["codex_fingerprint_mode"]; exists {
		value, ok := override.(string)
		if !ok {
			return nil, fmt.Errorf("Codex credential codex_fingerprint_mode must be a string")
		}
		if strings.TrimSpace(value) != "" {
			rawMode = value
		}
	}
	mode, errMode := config.ParseCodexFingerprintMode(rawMode)
	if errMode != nil || mode == config.CodexFingerprintOff {
		return nil, errMode
	}

	authID := strings.TrimSpace(auth.ID)
	if authID == "" {
		return nil, fmt.Errorf("Codex account fingerprint requires a stable credential ID")
	}
	accountID := codexFingerprintAccountID(auth)
	if accountID == "" {
		return nil, fmt.Errorf("Codex account fingerprint requires an upstream account ID")
	}
	identity := fmt.Sprintf("%q %q", authID, accountID)
	seed := codexFingerprintUUID("account", identity, "")

	turn, errTurn := uuid.NewV7()
	if errTurn != nil {
		return nil, fmt.Errorf("create Codex fingerprint turn ID: %w", errTurn)
	}
	fingerprint := &CodexFingerprint{
		mode:           mode,
		installationID: codexFingerprintUUID("installation", seed, ""),
		sessionID:      codexFingerprintUUID("session", seed, ""),
		turnID:         turn.String(),
		turnStartedAt:  time.Now().UnixMilli(),
	}
	bodySession := strings.TrimSpace(doc.Get("client_metadata.session_id").String())
	reportedSession := firstCodexFingerprintValue(
		HeaderValueCaseInsensitive(headers, "session-id"),
		HeaderValueCaseInsensitive(headers, "session_id"),
		HeaderValueCaseInsensitive(headers, "conversation_id"),
		bodySession,
	)
	clientSession := firstCodexFingerprintValue(reportedSession, fallbackSession)
	switch mode {
	case config.CodexFingerprintDevice:
		clientSession = firstCodexFingerprintValue(clientSession, fingerprint.turnID)
		clientThread := firstCodexFingerprintValue(
			HeaderValueCaseInsensitive(headers, "thread-id"),
			doc.Get("client_metadata.thread_id").String(),
			clientSession,
		)
		fingerprint.sessionID = codexFingerprintUUID("session", seed, clientSession)
		fingerprint.threadID = codexFingerprintUUID("thread", seed, clientThread)
	case config.CodexFingerprintSession:
		fingerprint.threadID = codexFingerprintUUID("thread", seed, clientSession)
	case config.CodexFingerprintFull:
		fingerprint.threadID = fingerprint.sessionID
	}
	if key := strings.TrimSpace(doc.Get("prompt_cache_key").String()); key != "" {
		// A cache key can also be the transport's fallback session. That alone
		// does not make it a client-reported session ID.
		if key == reportedSession || key == bodySession {
			fingerprint.promptCacheKey = fingerprint.sessionID
		} else {
			fingerprint.promptCacheKey = codexFingerprintUUID("prompt-cache", seed, key)
		}
	}
	return fingerprint, nil
}

func codexFingerprintAccountID(auth *cliproxyauth.Auth) string {
	if id, _ := auth.Metadata["account_id"].(string); strings.TrimSpace(id) != "" {
		return strings.TrimSpace(id)
	}
	// Older imported records can have the account claim only in a token.
	for _, key := range []string{"id_token", "access_token"} {
		if token, _ := auth.Metadata[key].(string); token != "" {
			if claims, errClaims := codexauth.ParseJWTToken(token); errClaims == nil {
				if id := strings.TrimSpace(claims.GetAccountID()); id != "" {
					return id
				}
			}
		}
	}
	return ""
}

func codexFingerprintUUID(domain, seed, input string) string {
	data := []byte("cli-proxy-api:codex:fingerprint:v1\x00" + domain + "\x00" + seed + "\x00" + input)
	return uuid.NewHash(sha256.New(), uuid.NameSpaceOID, data, 4).String()
}

func firstCodexFingerprintValue(values ...string) string {
	for _, value := range values {
		if value = strings.TrimSpace(value); value != "" {
			return value
		}
	}
	return ""
}

type codexFingerprintField struct {
	key   string
	value string
}

func (f *CodexFingerprint) turnFields() []codexFingerprintField {
	return []codexFingerprintField{
		{"installation_id", f.installationID},
		{"session_id", f.sessionID},
		{"thread_id", f.threadID},
		{"turn_id", f.turnID},
		{"window_id", f.threadID + ":0"},
	}
}

func (f *CodexFingerprint) metadataFields() []codexFingerprintField {
	return append(f.turnFields(),
		codexFingerprintField{"x-codex-installation-id", f.installationID},
		codexFingerprintField{"x-codex-window-id", f.threadID + ":0"},
	)
}

func (f *CodexFingerprint) rewriteTurnMetadata(raw string) string {
	parsed := ojson.Parse(raw)
	if !ojson.Valid(raw) || !parsed.IsObject() || !codexJSONObjectFieldsUnique(parsed, "installation_id", "session_id", "thread_id", "turn_id", "window_id", "turn_started_at_unix_ms") {
		raw = "{}"
	}
	metadata := ojson.NewDocString(raw)
	for _, field := range f.turnFields() {
		_ = metadata.Set(field.key, field.value)
	}
	_ = metadata.Set("turn_started_at_unix_ms", f.turnStartedAt)
	return metadata.String()
}

func (f *CodexFingerprint) ApplyBody(doc *ojson.Doc, includeMetadata bool) error {
	if f == nil {
		return nil
	}
	if f.promptCacheKey != "" {
		if errSet := doc.Set("prompt_cache_key", f.promptCacheKey); errSet != nil {
			return errSet
		}
	}
	existing := doc.Get(codexFingerprintMetadataPath)
	if !includeMetadata && existing.Type == ojson.Null {
		return nil
	}
	if existing.Type != ojson.Null && !existing.IsObject() {
		return fmt.Errorf("Codex fingerprint client_metadata must be an object")
	}
	metadata := ojson.NewDocString("{}")
	if existing.IsObject() {
		metadata = ojson.NewDocString(existing.Raw)
	}
	for _, field := range f.metadataFields() {
		if errSet := metadata.Set(field.key, field.value); errSet != nil {
			return errSet
		}
	}
	if embedded := metadata.Get("x-codex-turn-metadata"); embedded.Exists() {
		_ = metadata.Set("x-codex-turn-metadata", f.rewriteTurnMetadata(embedded.String()))
	}
	return doc.SetRaw(codexFingerprintMetadataPath, metadata.String())
}

// CheckBody lets payload filters omit identity fields and rejects conflicting IDs.
func (f *CodexFingerprint) CheckBody(body []byte) error {
	if f == nil {
		return nil
	}
	root := ojson.GetBytesNoCopy(body, "@this")
	if !codexJSONObjectFieldsUnique(root, "prompt_cache_key", codexFingerprintMetadataPath) {
		return fmt.Errorf("Codex fingerprint payload contains duplicate identity fields")
	}
	if value := root.Get("prompt_cache_key"); value.Type != ojson.Null && (value.Type != ojson.String || value.String() != f.promptCacheKey) {
		return fmt.Errorf("Codex payload rule conflicts with the account fingerprint prompt_cache_key")
	}
	metadata := root.Get(codexFingerprintMetadataPath)
	if metadata.Type == ojson.Null {
		return nil
	}
	if !metadata.IsObject() {
		return fmt.Errorf("Codex payload rule conflicts with account fingerprint client_metadata")
	}
	keys := []string{"x-codex-turn-metadata"}
	for _, field := range f.metadataFields() {
		if value := metadata.Get(field.key); value.Exists() && (value.Type != ojson.String || value.String() != field.value) {
			return fmt.Errorf("Codex payload rule conflicts with account fingerprint client_metadata.%s", field.key)
		}
		keys = append(keys, field.key)
	}
	if !codexJSONObjectFieldsUnique(metadata, keys...) {
		return fmt.Errorf("Codex fingerprint client_metadata contains duplicate identity fields")
	}
	if embedded := metadata.Get("x-codex-turn-metadata"); embedded.Exists() {
		if embedded.Type != ojson.String || f.rewriteTurnMetadata(embedded.String()) != embedded.String() {
			return fmt.Errorf("Codex payload rule conflicts with account fingerprint client_metadata.x-codex-turn-metadata")
		}
	}
	return nil
}

// ConnectionScope identifies the stable fields negotiated in a WebSocket handshake.
func (f *CodexFingerprint) ConnectionScope() string {
	if f == nil {
		return ""
	}
	return string(f.mode) + ":" + f.installationID + ":" + f.sessionID + ":" + f.threadID
}

func (f *CodexFingerprint) ApplyHeaders(headers http.Header, useUnderscoreSession bool) {
	if f == nil {
		return
	}
	var metadata, conversation string
	for key, values := range headers {
		switch strings.ToLower(key) {
		case "x-codex-turn-metadata":
			if len(values) > 0 {
				metadata = values[0]
			}
		case "conversation_id", "conversation-id":
			conversation = key
		case "session-id", "session_id", "thread-id", "thread_id", "x-codex-installation-id", "x-codex-window-id", "x-client-request-id":
		default:
			continue
		}
		delete(headers, key)
	}
	if useUnderscoreSession {
		headers["session_id"] = []string{f.sessionID}
	} else {
		headers.Set("Session-Id", f.sessionID)
	}
	if conversation != "" {
		headers[conversation] = []string{f.sessionID}
	}
	headers.Set("Thread-Id", f.threadID)
	headers.Set("X-Client-Request-Id", f.threadID)
	headers.Set("X-Codex-Installation-Id", f.installationID)
	headers.Set("X-Codex-Window-Id", f.threadID+":0")
	if metadata != "" {
		headers.Set("X-Codex-Turn-Metadata", f.rewriteTurnMetadata(metadata))
	}
}

type codexFingerprintContextKey struct{}

func WithCodexFingerprint(ctx context.Context, f *CodexFingerprint) context.Context {
	if f == nil {
		return ctx
	}
	return context.WithValue(ctx, codexFingerprintContextKey{}, f)
}

func ApplyCodexHTTPFingerprintHeaders(request *http.Request) {
	fingerprint, _ := request.Context().Value(codexFingerprintContextKey{}).(*CodexFingerprint)
	fingerprint.ApplyHeaders(request.Header, false)
}
