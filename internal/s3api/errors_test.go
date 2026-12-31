package s3api

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestWriteS3ErrorSanitizesInternalError(t *testing.T) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/bkt/obj", nil)
	writeS3Error(rec, req, http.StatusInternalServerError, "InternalError", "postgres://secret@db/kloud failed", "/bkt/obj")
	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", rec.Code)
	}
	body := rec.Body.String()
	if strings.Contains(body, "secret") || strings.Contains(body, "postgres://") {
		t.Fatalf("InternalError leaked raw error message: %s", body)
	}
	if !strings.Contains(body, "We encountered an internal error. Please try again.") {
		t.Fatalf("expected sanitized InternalError message, got: %s", body)
	}
}
