package executor

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/MoeForge/moego/base64"
	"github.com/MoeForge/moego/ojson"
	"github.com/gorilla/websocket"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/config"
	"github.com/router-for-me/CLIProxyAPI/v8/internal/runtime/executor/helps"
	cliproxyauth "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/auth"
	cliproxyexecutor "github.com/router-for-me/CLIProxyAPI/v8/sdk/cliproxy/executor"
	sdktranslator "github.com/router-for-me/CLIProxyAPI/v8/sdk/translator"
)

func codexFingerprintTestCredential(id, account, token string) *cliproxyauth.Auth {
	return &cliproxyauth.Auth{
		ID:       id,
		Provider: "codex",
		Metadata: map[string]any{"account_id": account, "access_token": token, "email": "test@example.test"},
	}
}

func TestCodexAccountFingerprintModes(t *testing.T) {
	for _, mode := range []config.CodexFingerprintMode{config.CodexFingerprintDevice, config.CodexFingerprintSession, config.CodexFingerprintFull} {
		t.Run(string(mode), func(t *testing.T) {
			cfg := &config.Config{Codex: config.CodexConfig{FingerprintMode: mode}}
			apply := func(auth *cliproxyauth.Auth, session string) *ojson.Doc {
				t.Helper()
				headers := http.Header{"Session-Id": {session}}
				doc := ojson.NewDocString(`{"prompt_cache_key":"shared-custom-cache","client_metadata":{"x-codex-window-id":"client-window","retain":"value"}}`)
				fingerprint, errFingerprint := helps.ResolveCodexFingerprint(cfg, auth, headers, doc, "")
				if errFingerprint != nil || fingerprint == nil {
					t.Fatalf("resolve fingerprint = %v, %v", fingerprint, errFingerprint)
				}
				if errApply := fingerprint.ApplyBody(doc, true); errApply != nil {
					t.Fatal(errApply)
				}
				if errCheck := fingerprint.CheckBody(doc.Bytes()); errCheck != nil {
					t.Fatal(errCheck)
				}
				return doc
			}
			legacy := codexFingerprintTestCredential("account-a.json", "workspace", "old-token")
			delete(legacy.Metadata, "account_id")
			legacy.Metadata["id_token"] = "e30." + base64.RawURLEncoding.EncodeToString([]byte(`{"https://api.openai.com/auth":{"chatgpt_account_id":"workspace"}}`)) + ".c2ln"
			first := apply(legacy, "same-client")
			// Reconstruct the credential as a restart would and change the access token.
			refreshed := apply(codexFingerprintTestCredential("account-a.json", "workspace", "refreshed-token"), "same-client")
			second := apply(codexFingerprintTestCredential("account-b.json", "workspace", "other-token"), "same-client")
			otherSession := apply(codexFingerprintTestCredential("account-a.json", "workspace", "old-token"), "another-client")

			for _, path := range []string{"client_metadata.installation_id", "client_metadata.session_id", "client_metadata.thread_id", "client_metadata.window_id", "client_metadata.x-codex-window-id", "prompt_cache_key"} {
				value := first.Get(path).String()
				if value == "" || refreshed.Get(path).String() != value || second.Get(path).String() == value {
					t.Errorf("%s did not remain stable on refresh and separate across OAuth credentials", path)
				}
			}
			if first.Get("client_metadata.turn_id").String() == refreshed.Get("client_metadata.turn_id").String() {
				t.Error("new turns reused a turn ID")
			}
			if first.Get("client_metadata.retain").String() != "value" {
				t.Error("unrelated client_metadata was removed")
			}
			sessionChanged := first.Get("client_metadata.session_id").String() != otherSession.Get("client_metadata.session_id").String()
			threadChanged := first.Get("client_metadata.thread_id").String() != otherSession.Get("client_metadata.thread_id").String()
			if sessionChanged != (mode == config.CodexFingerprintDevice) || threadChanged != (mode != config.CodexFingerprintFull) {
				t.Fatalf("mode %s produced wrong cardinality, session changed = %t, thread changed = %t", mode, sessionChanged, threadChanged)
			}
		})
	}
}

func TestCodexAccountFingerprintOptIn(t *testing.T) {
	cfg := &config.Config{Codex: config.CodexConfig{FingerprintMode: config.CodexFingerprintSession}}
	auth := codexFingerprintTestCredential("account-a.json", "workspace", "token")
	doc := ojson.NewDocString("{}")
	if fingerprint, err := helps.ResolveCodexFingerprint(nil, auth, nil, doc, ""); err != nil || fingerprint != nil {
		t.Fatalf("fingerprint default must be off: %v, %v", fingerprint, err)
	}
	auth.Metadata["codex_fingerprint_mode"] = "off"
	if fingerprint, err := helps.ResolveCodexFingerprint(cfg, auth, nil, doc, ""); err != nil || fingerprint != nil {
		t.Fatalf("account override did not disable fingerprint: %v, %v", fingerprint, err)
	}
	auth.Metadata["codex_fingerprint_mode"] = "full"
	if fingerprint, err := helps.ResolveCodexFingerprint(nil, auth, nil, doc, ""); err != nil || fingerprint == nil {
		t.Fatalf("account override did not enable fingerprint: %v, %v", fingerprint, err)
	}
	auth.ID = ""
	if _, err := helps.ResolveCodexFingerprint(cfg, auth, nil, doc, ""); err == nil {
		t.Fatal("a credential without a stable ID received a fingerprint")
	}
	key := &cliproxyauth.Auth{Provider: "codex", Attributes: map[string]string{"api_key": "test-key"}}
	if fingerprint, err := helps.ResolveCodexFingerprint(cfg, key, nil, doc, ""); err != nil || fingerprint != nil {
		t.Fatalf("API key inherited the OAuth fingerprint: %v, %v", fingerprint, err)
	}
}

func TestCodexAccountFingerprintPreservesCustomCachePartitionsWithoutSessionHeader(t *testing.T) {
	cfg := &config.Config{Codex: config.CodexConfig{FingerprintMode: config.CodexFingerprintSession}}
	auth := codexFingerprintTestCredential("account.json", "workspace", "access")
	build := func(key string) string {
		t.Helper()
		doc := ojson.NewDocString("{}")
		if err := doc.Set("prompt_cache_key", key); err != nil {
			t.Fatal(err)
		}
		f, err := prepareCodexFingerprint(t.Context(), cfg, auth, cliproxyexecutor.Options{}, doc, key, true)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.CheckBody(doc.Bytes()); err != nil {
			t.Fatal(err)
		}
		return doc.Get("prompt_cache_key").String()
	}
	first := build("custom-A")
	if first == "custom-A" || first != build("custom-A") || first == build("custom-B") {
		t.Fatal("distinct custom cache keys collapsed into the account session")
	}
}

func TestCodexAccountFingerprintHTTPAndWebSocket(t *testing.T) {
	type capturedRequest struct {
		headers    http.Header
		body       []byte
		connection string
	}
	captures := make(chan capturedRequest, 4)
	const completed = `{"type":"response.completed","response":{"id":"resp_fingerprint","status":"completed","output":[],"usage":{"input_tokens":1,"output_tokens":1,"total_tokens":2}}}`
	upgrader := websocket.Upgrader{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if websocket.IsWebSocketUpgrade(r) {
			conn, errUpgrade := upgrader.Upgrade(w, r, nil)
			if errUpgrade != nil {
				t.Error(errUpgrade)
				return
			}
			defer func() { _ = conn.Close() }()
			for {
				_, body, errRead := conn.ReadMessage()
				if errRead != nil {
					return
				}
				captures <- capturedRequest{headers: r.Header.Clone(), body: body, connection: r.RemoteAddr}
				if errWrite := conn.WriteMessage(websocket.TextMessage, []byte(completed)); errWrite != nil {
					t.Error(errWrite)
					return
				}
			}
		}
		body, errRead := io.ReadAll(r.Body)
		if errRead != nil {
			t.Error(errRead)
			http.Error(w, "read request", http.StatusBadRequest)
			return
		}
		captures <- capturedRequest{headers: r.Header.Clone(), body: body}
		w.Header().Set("Content-Type", "text/event-stream")
		_, _ = fmt.Fprintf(w, "data: %s\n\n", completed)
	}))
	t.Cleanup(server.Close)
	cfg := &config.Config{
		Codex:     config.CodexConfig{FingerprintMode: config.CodexFingerprintSession},
		SDKConfig: config.SDKConfig{DisableImageGeneration: config.DisableImageGenerationAll},
	}
	httpExecutor := NewCodexExecutor(cfg)
	wsExecutor := NewCodexWebsocketsExecutor(cfg)
	const executionID = "codex-fingerprint-test-execution"
	t.Cleanup(func() { wsExecutor.CloseExecutionSession(executionID) })
	req := cliproxyexecutor.Request{
		Model: "gpt-5.4",
		Payload: []byte(`{"model":"gpt-5.4","input":[{"role":"user","content":"Hello"}],
          "prompt_cache_key":"client-session","client_metadata":{"session_id":"client-session","x-codex-window-id":"client-window",
          "x-codex-turn-metadata":"{\"turn_id\":\"original-turn\",\"thread_source\":\"user\"}"}}`),
	}
	opts := cliproxyexecutor.Options{
		SourceFormat: sdktranslator.FormatOpenAIResponse,
		Metadata:     map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: executionID},
		Headers: http.Header{
			"Session-Id":            {"client-session"},
			"X-Codex-Turn-Metadata": {`{"turn_id":"original-turn","thread_source":"user"}`},
		},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	t.Cleanup(cancel)
	capture := func() capturedRequest {
		t.Helper()
		select {
		case request := <-captures:
			return request
		case <-ctx.Done():
			t.Fatal("upstream did not receive the request")
			return capturedRequest{}
		}
	}
	drain := func(stream *cliproxyexecutor.StreamResult, errStream error) {
		t.Helper()
		if errStream != nil {
			t.Fatal(errStream)
		}
		for chunk := range stream.Chunks {
			if chunk.Err != nil {
				t.Fatal(chunk.Err)
			}
		}
	}
	auth := codexFingerprintTestCredential("account.json", "workspace-a", "first-token")
	auth.Attributes = map[string]string{"base_url": server.URL}
	if _, errExecute := httpExecutor.Execute(ctx, auth, req, opts); errExecute != nil {
		t.Fatalf("HTTP Execute: %v", errExecute)
	}
	httpRequest := capture()
	drain(httpExecutor.ExecuteStream(ctx, auth, req, opts))
	httpStreamRequest := capture()
	drain(wsExecutor.ExecuteStream(ctx, auth, req, opts))
	wsRequest := capture()

	other := codexFingerprintTestCredential("account.json", "workspace-b", "second-token")
	other.Attributes = map[string]string{"base_url": server.URL}
	if _, errExecute := wsExecutor.Execute(ctx, other, req, opts); errExecute != nil {
		t.Fatalf("WebSocket Execute after account replacement: %v", errExecute)
	}
	replaced := capture()
	if replaced.headers.Get("Authorization") != "Bearer second-token" {
		t.Fatal("WebSocket reused the previous account's authenticated connection")
	}

	for _, capture := range []capturedRequest{httpRequest, httpStreamRequest, wsRequest, replaced} {
		client := ojson.GetBytes(capture.body, "client_metadata")
		sessionID := codexSessionHeaderValue(capture.headers)
		if sessionID == "" || client.Get("session_id").String() != sessionID || ojson.GetBytes(capture.body, "prompt_cache_key").String() != sessionID {
			t.Fatal("session ID was inconsistent across request headers, body and prompt cache")
		}
		for header, key := range map[string]string{"X-Codex-Installation-Id": "installation_id", "Thread-Id": "thread_id", "X-Codex-Window-Id": "window_id"} {
			if value := capture.headers.Get(header); value == "" || value != client.Get(key).String() {
				t.Errorf("%s was inconsistent with client_metadata.%s", header, key)
			}
		}
		turn := client.Get("turn_id").String()
		for _, raw := range []string{capture.headers.Get("X-Codex-Turn-Metadata"), client.Get("x-codex-turn-metadata").String()} {
			if turn == "" || ojson.Get(raw, "turn_id").String() != turn || ojson.Get(raw, "thread_source").String() != "user" {
				t.Errorf("turn metadata was inconsistent or dropped an unrelated field: %s", raw)
			}
		}
	}
	for _, key := range []string{"X-Codex-Installation-Id", "Thread-Id", "X-Codex-Window-Id"} {
		if httpRequest.headers.Get(key) != wsRequest.headers.Get(key) || httpStreamRequest.headers.Get(key) != wsRequest.headers.Get(key) || wsRequest.headers.Get(key) == replaced.headers.Get(key) {
			t.Errorf("%s differs between transports or was shared after account replacement", key)
		}
	}
	if codexSessionHeaderValue(httpRequest.headers) != codexSessionHeaderValue(wsRequest.headers) ||
		codexSessionHeaderValue(httpStreamRequest.headers) != codexSessionHeaderValue(wsRequest.headers) ||
		codexSessionHeaderValue(wsRequest.headers) == codexSessionHeaderValue(replaced.headers) {
		t.Error("session ID differs between transports or was shared after account replacement")
	}
	t.Run("device reuses execution session without a client session", func(t *testing.T) {
		deviceConfig := &config.Config{
			Codex:     config.CodexConfig{FingerprintMode: config.CodexFingerprintDevice},
			SDKConfig: cfg.SDKConfig,
		}
		httpExec := NewCodexExecutor(deviceConfig)
		wsExec := NewCodexWebsocketsExecutor(deviceConfig)
		deviceSession := executionID + "-device"
		t.Cleanup(func() { wsExec.CloseExecutionSession(deviceSession) })
		req := cliproxyexecutor.Request{
			Model:   "gpt-5.4",
			Payload: []byte(`{"model":"gpt-5.4","input":[{"role":"user","content":"Hello"}]}`),
		}
		opts := cliproxyexecutor.Options{
			SourceFormat: sdktranslator.FormatOpenAIResponse,
			Metadata:     map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: deviceSession},
		}
		if _, errExecute := httpExec.Execute(ctx, auth, req, opts); errExecute != nil {
			t.Fatal(errExecute)
		}
		firstHTTP := capture()
		if _, errExecute := wsExec.Execute(ctx, auth, req, opts); errExecute != nil {
			t.Fatal(errExecute)
		}
		firstSocket := capture()
		if _, errExecute := wsExec.Execute(ctx, auth, req, opts); errExecute != nil {
			t.Fatal(errExecute)
		}
		secondSocket := capture()
		session := codexSessionHeaderValue(firstHTTP.headers)
		if session == "" || codexSessionHeaderValue(firstSocket.headers) != session || codexSessionHeaderValue(secondSocket.headers) != session {
			t.Error("the existing execution session must produce the same upstream session on both transports")
		}
		if firstSocket.connection != secondSocket.connection {
			t.Error("the second turn opened a new WebSocket connection")
		}
		firstTurn := ojson.GetBytes(firstSocket.body, "client_metadata.turn_id").String()
		secondTurn := ojson.GetBytes(secondSocket.body, "client_metadata.turn_id").String()
		if firstTurn == "" || secondTurn == "" || firstTurn == secondTurn {
			t.Error("reusing the socket must still produce a distinct turn ID")
		}
	})
}

func TestCodexAccountFingerprintRespectsPayloadBoundary(t *testing.T) {
	exec := NewCodexExecutor(&config.Config{Codex: config.CodexConfig{FingerprintMode: config.CodexFingerprintFull}})
	auth := codexFingerprintTestCredential("account.json", "workspace", "token")
	for _, conflict := range []bool{false, true} {
		finalized := false
		ctx := helps.WithPayloadFinalizer(context.Background(), func(body []byte) []byte {
			if finalized {
				t.Error("payload rules ran more than once")
			}
			finalized = true
			doc := ojson.NewDoc(body)
			if doc.Get("client_metadata.installation_id").String() == "" {
				t.Error("fingerprint was not applied before payload rules")
			}
			if conflict {
				_ = doc.Set("client_metadata.installation_id", "shared-installation")
			} else {
				_ = doc.Delete("client_metadata")
				_ = doc.Delete("prompt_cache_key")
			}
			return doc.Bytes()
		})
		req := cliproxyexecutor.Request{Payload: []byte(`{"prompt_cache_key":"same"}`)}
		_, body, err := exec.cacheHelper(ctx, sdktranslator.FormatOpenAIResponse, "https://chatgpt.com/backend-api/codex/responses", req, req.Payload, auth)
		if !finalized || (err != nil) != conflict {
			t.Fatalf("conflict = %t, finalized = %t, error = %v", conflict, finalized, err)
		}
		if !conflict && (ojson.GetBytes(body, "client_metadata").Exists() || ojson.GetBytes(body, "prompt_cache_key").Exists()) {
			t.Fatalf("payload filters were undone: %s", body)
		}
	}
}

func TestCodexAccountFingerprintDuplexControlAndScope(t *testing.T) {
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	upstreamFrames := make(chan string, 4)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		conn, err := (&websocket.Upgrader{}).Upgrade(w, r, nil)
		if err != nil {
			t.Error(err)
			return
		}
		defer func() { _ = conn.Close() }()
		for {
			_, payload, err := conn.ReadMessage()
			if err != nil {
				return
			}
			kind := ojson.GetBytes(payload, "type").String()
			upstreamFrames <- kind
			var events []string
			switch kind {
			case "response.create":
				events = []string{`{"type":"response.created","response":{"id":"first","output":[]}}`}
			case "response.steer":
				events = []string{`{"type":"response.steer.failed","steer":{"id":"s","previous_response_id":"first"},"error":{"message":"steer completed without a successor"}}`, `{"type":"response.completed","response":{"id":"first","output":[]}}`}
			}
			for _, event := range events {
				if err := conn.WriteMessage(websocket.TextMessage, []byte(event)); err != nil {
					return
				}
			}
		}
	}))
	defer server.Close()
	input := make(chan cliproxyexecutor.WebsocketInput, 3)
	ctx = cliproxyexecutor.WithWebsocketInput(cliproxyexecutor.WithDownstreamWebsocket(ctx), input)
	e := NewCodexWebsocketsExecutor(&config.Config{Codex: config.CodexConfig{ResponseSteering: true, FingerprintMode: config.CodexFingerprintDevice}})
	e.store = &codexWebsocketSessionStore{sessions: make(map[string]*codexWebsocketSession)}
	a := codexFingerprintTestCredential("duplex-account", "workspace", "test-token")
	a.Attributes = map[string]string{"base_url": server.URL, "websockets": "true"}
	opts := cliproxyexecutor.Options{SourceFormat: sdktranslator.FromString("codex"), Metadata: map[string]any{cliproxyexecutor.ExecutionSessionMetadataKey: t.Name()}}
	req := cliproxyexecutor.Request{Model: "gpt-6-astra", Payload: []byte(`{"model":"gpt-6-astra","input":[],"client_metadata":{"session_id":"client-A"}}`)}
	result, err := e.ExecuteStream(ctx, a, req, opts)
	if err != nil {
		t.Fatal(err)
	}
	defer e.CloseExecutionSession(t.Name())
	rejected, changedScope := false, false
	for chunk := range result.Chunks {
		if chunk.Err != nil {
			if ctx.Err() != nil {
				t.Fatal(ctx.Err())
			}
			changedScope = true
			break
		}
		switch ojson.GetBytes(chunk.Payload, "type").String() {
		case "response.created":
			input <- cliproxyexecutor.WebsocketInput{Payload: []byte(`{"type":"response.steer","previous_response_id":"first","input":"one","client_metadata":{"installation_id":"unrelated"}}`)}
		case "error":
			if rejected {
				t.Fatalf("unexpected second error: %s", chunk.Payload)
			}
			rejected = true
			input <- cliproxyexecutor.WebsocketInput{Payload: []byte(`{"type":"response.steer","previous_response_id":"first","input":"two"}`)}
		case "response.completed":
			input <- cliproxyexecutor.WebsocketInput{Payload: []byte(`{"type":"response.create","model":"gpt-6-astra","input":[],"client_metadata":{"session_id":"client-B"}}`)}
		}
	}
	if !rejected || !changedScope || len(upstreamFrames) != 2 {
		t.Fatalf("rejected=%v changedScope=%v forwarded=%d", rejected, changedScope, len(upstreamFrames))
	}
}
