package gateway

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"autoclaw2api/internal/config"
	"autoclaw2api/internal/protocol"
)

// TestNonStreamRoutesThroughStreamingAndAggregates 模拟 jzc23 上报的上游缺陷：
// 上游对 stream:false 只回通用问候，对 stream:true 正常返回 SSE。
// 网关收到 stream:false 请求后，应内部改走流式并聚合出真实答案，
// 而不是把通用问候原样交给客户端。
func TestNonStreamRoutesThroughStreamingAndAggregates(t *testing.T) {
	var upstreamSawStream atomic.Bool
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != protocol.PathChat {
			http.NotFound(w, r)
			return
		}
		var reqMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqMap)
		if stream, _ := reqMap["stream"].(bool); stream {
			upstreamSawStream.Store(true)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: {\"id\":\"cmpl-agg\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"真实\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"cmpl-agg\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"答案\"}}]}\n\n"))
			_, _ = w.Write([]byte("data: {\"id\":\"cmpl-agg\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"stop\"}],\"usage\":{\"prompt_tokens\":8,\"completion_tokens\":4,\"total_tokens\":12}}\n\n"))
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		// 模拟缺陷：非流式只回通用问候，不含用户问题的答案。
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-defect","object":"chat.completion","model":"glm-5.3-flash","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"你好，我无法给到相关内容"}}],"usage":{"prompt_tokens":8,"completion_tokens":4,"total_tokens":12}}`))
	}))
	defer upstream.Close()

	_, handler, _, cfgMgr := setupTestServer(t, upstream.URL)
	vkey := config.GenerateVKey()
	_, _ = cfgMgr.Update(func(c *config.Config) error {
		c.APIKeys = []config.APIKeyItem{{ID: "k1", Name: "主密钥", Key: vkey, Enabled: true}}
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"glm-5.3-flash","stream":false,"messages":[{"role":"user","content":"一加一等于几？"}]}`))
	req.Header.Set("Authorization", "Bearer "+vkey)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("非流式请求应成功: status=%d body=%s", rec.Code, rec.Body.String())
	}
	body := strings.TrimSpace(rec.Body.String())
	if !upstreamSawStream.Load() {
		t.Fatalf("网关未把非流式请求转为流式发往上游: body=%s", body)
	}
	if !strings.Contains(body, "真实答案") {
		t.Fatalf("聚合结果应含流式答案“真实答案”: body=%s", body)
	}
	if strings.Contains(body, "无法给到相关内容") {
		t.Fatalf("不应把上游非流式的通用问候交给客户端: body=%s", body)
	}
	var out map[string]any
	if err := json.Unmarshal([]byte(body), &out); err != nil {
		t.Fatalf("聚合结果应为合法 JSON: %v body=%s", err, body)
	}
	if out["object"] != "chat.completion" {
		t.Fatalf("聚合结果 object 应为 chat.completion: %v", out["object"])
	}
	usage, _ := out["usage"].(map[string]any)
	if usage == nil || usage["total_tokens"] != float64(12) {
		t.Fatalf("聚合结果应保留流式末尾帧的 usage: %v", out["usage"])
	}
}

// TestNonStreamFallsBackWhenStreamEmpty 上游流式 200 但 0 帧时，
// 应回退到直接非流式请求，而不是返回空答案。
func TestNonStreamFallsBackWhenStreamEmpty(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != protocol.PathChat {
			http.NotFound(w, r)
			return
		}
		var reqMap map[string]any
		_ = json.NewDecoder(r.Body).Decode(&reqMap)
		if stream, _ := reqMap["stream"].(bool); stream {
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = w.Write([]byte("data: [DONE]\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"id":"cmpl-direct","object":"chat.completion","model":"glm-5.3-flash","choices":[{"index":0,"finish_reason":"stop","message":{"role":"assistant","content":"直接兜底回复"}}],"usage":{"prompt_tokens":1,"completion_tokens":1,"total_tokens":2}}`))
	}))
	defer upstream.Close()

	_, handler, _, cfgMgr := setupTestServer(t, upstream.URL)
	vkey := config.GenerateVKey()
	_, _ = cfgMgr.Update(func(c *config.Config) error {
		c.APIKeys = []config.APIKeyItem{{ID: "k1", Name: "主密钥", Key: vkey, Enabled: true}}
		return nil
	})

	req := httptest.NewRequest(http.MethodPost, "/v1/chat/completions", bytes.NewBufferString(`{"model":"glm-5.3-flash","stream":false,"messages":[{"role":"user","content":"hi"}]}`))
	req.Header.Set("Authorization", "Bearer "+vkey)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "直接兜底回复") {
		t.Fatalf("流式 0 帧时应回退直接非流式: status=%d body=%s", rec.Code, rec.Body.String())
	}
}

// TestAggregateChatCompletionStream 聚合单元测试：文本拼接、
// finish_reason、usage 保留，以及 tool_calls 片段按 index 合并。
func TestAggregateChatCompletionStream(t *testing.T) {
	sse := "data: {\"id\":\"c9\",\"model\":\"glm-5.3-flash\",\"created\":1790000000,\"choices\":[{\"index\":0,\"delta\":{\"content\":\"Hel\"}}]}\n\n" +
		"data: {\"id\":\"c9\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{\"content\":\"lo\",\"tool_calls\":[{\"index\":0,\"id\":\"call_1\",\"type\":\"function\",\"function\":{\"name\":\"get_time\",\"arguments\":\"{\\\"city\\\":\"}}]}}]}\n\n" +
		"data: {\"id\":\"c9\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{\"tool_calls\":[{\"index\":0,\"function\":{\"arguments\":\"\\\"bj\\\"}\"}}]}}]}\n\n" +
		"data: {\"id\":\"c9\",\"model\":\"glm-5.3-flash\",\"choices\":[{\"index\":0,\"delta\":{},\"finish_reason\":\"tool_calls\"}],\"usage\":{\"prompt_tokens\":3,\"completion_tokens\":5,\"total_tokens\":8}}\n\n" +
		"data: [DONE]\n\n"
	payload, chunks, err := aggregateChatCompletionStream(strings.NewReader(sse), "glm-5.3-flash")
	if err != nil {
		t.Fatalf("聚合失败: %v", err)
	}
	if chunks != 4 {
		t.Fatalf("应收到 4 帧，实际 %d", chunks)
	}
	var out map[string]any
	if err := json.Unmarshal(payload, &out); err != nil {
		t.Fatalf("聚合结果不是合法 JSON: %v", err)
	}
	choices, _ := out["choices"].([]any)
	if len(choices) != 1 {
		t.Fatalf("应有 1 个 choice: %s", payload)
	}
	msg, _ := choices[0].(map[string]any)["message"].(map[string]any)
	if msg["content"] != "Hello" {
		t.Fatalf("文本应拼接为 Hello，实际 %v", msg["content"])
	}
	if choices[0].(map[string]any)["finish_reason"] != "tool_calls" {
		t.Fatalf("finish_reason 应为 tool_calls: %s", payload)
	}
	tcs, _ := msg["tool_calls"].([]any)
	if len(tcs) != 1 {
		t.Fatalf("应合并出 1 个 tool_call: %s", payload)
	}
	fn, _ := tcs[0].(map[string]any)["function"].(map[string]any)
	if fn["name"] != "get_time" || fn["arguments"] != `{"city":"bj"}` {
		t.Fatalf("tool_call 片段未正确合并: %v", fn)
	}
	usage, _ := out["usage"].(map[string]any)
	if usage == nil || usage["total_tokens"] != float64(8) {
		t.Fatalf("usage 应保留: %v", out["usage"])
	}
}

// TestToStreamChatBody 改写后应保留原消息并补齐 stream_options。
func TestToStreamChatBody(t *testing.T) {
	raw := []byte(`{"model":"glm-5.3-flash","stream":false,"messages":[{"role":"user","content":"hi"}]}`)
	out := toStreamChatBody(raw)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatalf("改写结果不是合法 JSON: %v", err)
	}
	if m["stream"] != true {
		t.Fatalf("改写后 stream 应为 true: %v", m["stream"])
	}
	opts, _ := m["stream_options"].(map[string]any)
	if opts == nil || opts["include_usage"] != true {
		t.Fatalf("应补齐 stream_options.include_usage: %v", m["stream_options"])
	}
	msgs, _ := m["messages"].([]any)
	if len(msgs) != 1 {
		t.Fatalf("原消息应原样保留: %v", m["messages"])
	}
}
