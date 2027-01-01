package s3api

import (
	"encoding/xml"
	"log/slog"
	"net/http"
)

type s3ErrorXML struct {
	XMLName   xml.Name `xml:"Error"`
	Code      string   `xml:"Code"`
	Message   string   `xml:"Message"`
	Resource  string   `xml:"Resource,omitempty"`
	RequestID string   `xml:"RequestId"`
}

func writeS3Error(w http.ResponseWriter, r *http.Request, status int, code, message, resource string) {
	reqID := w.Header().Get("x-amz-request-id")
	if status >= http.StatusInternalServerError && code == "InternalError" {
		slog.Error("s3 internal error", "request_id", reqID, "resource", resource, "err", message)
		message = "We encountered an internal error. Please try again."
	}
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(s3ErrorXML{
		Code:      code,
		Message:   message,
		Resource:  resource,
		RequestID: reqID,
	})
}

func writeXML(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/xml")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(xml.Header))
	_ = xml.NewEncoder(w).Encode(payload)
}
