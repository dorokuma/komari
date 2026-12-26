package client

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func compressBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestReadMaybeCompressedBodyNormalPlainAndGzip(t *testing.T) {
	payload := []byte(`{"jsonrpc":"2.0","id":"1","method":"agent.pull"}`)

	req := httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", bytes.NewReader(payload))
	got, err := readMaybeCompressedBody(req)
	if err != nil {
		t.Fatalf("plain read failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("plain body = %q, want %q", got, payload)
	}

	gzReq := httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", bytes.NewReader(compressBytes(t, payload)))
	gzReq.Header.Set("Content-Encoding", "gzip")
	got, err = readMaybeCompressedBody(gzReq)
	if err != nil {
		t.Fatalf("gzip read failed: %v", err)
	}
	if !bytes.Equal(got, payload) {
		t.Fatalf("gzip body = %q, want %q", got, payload)
	}
}

func TestReadMaybeCompressedBodyRejectsOversizedPlainAndGzipBomb(t *testing.T) {
	oversized := bytes.Repeat([]byte("A"), int(maxV2RPCBodyBytes)+1)

	plainReq := httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", bytes.NewReader(oversized))
	if _, err := readMaybeCompressedBody(plainReq); !errors.Is(err, errRPCBodyTooLarge) {
		t.Fatalf("oversized plain error = %v, want errRPCBodyTooLarge", err)
	}

	// Gzip bomb: small compressed payload (~18 KiB) expanding past 16 MiB.
	bomb := compressBytes(t, bytes.Repeat([]byte{0}, int(maxV2RPCBodyBytes)+4096))
	if int64(len(bomb)) >= maxV2RPCBodyBytes/10 {
		t.Fatalf("expected highly compressed bomb, got %d bytes", len(bomb))
	}
	bombReq := httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", bytes.NewReader(bomb))
	bombReq.Header.Set("Content-Encoding", "gzip")
	if _, err := readMaybeCompressedBody(bombReq); !errors.Is(err, errRPCBodyTooLarge) {
		t.Fatalf("gzip bomb error = %v, want errRPCBodyTooLarge", err)
	}

	// Oversized raw stream declared as gzip should also return errRPCBodyTooLarge.
	rawOversized := io.LimitReader(&zeroReader{}, maxV2RPCBodyBytes+1024)
	rawGzReq := httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", rawOversized)
	rawGzReq.Header.Set("Content-Encoding", "gzip")
	if _, err := readMaybeCompressedBody(rawGzReq); err == nil {
		t.Fatal("expected error for oversized raw gzip stream")
	}

	// UploadV2RPC must respond with 413 Payload Too Large.
	gin.SetMode(gin.TestMode)
	rec := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(rec)
	c.Request = httptest.NewRequest(http.MethodPost, "/api/clients/v2/rpc", bytes.NewReader(bomb))
	c.Request.Header.Set("Content-Encoding", "gzip")
	UploadV2RPC(c)
	if rec.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("UploadV2RPC status = %d, want %d", rec.Code, http.StatusRequestEntityTooLarge)
	}
}

type zeroReader struct{}

func (z *zeroReader) Read(p []byte) (int, error) {
	for i := range p {
		p[i] = 0
	}
	return len(p), nil
}
