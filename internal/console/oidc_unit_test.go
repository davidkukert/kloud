package console

import "testing"

func TestSanitizeReturnToRejectsControlCharsAndOpenRedirects(t *testing.T) {
	bad := []string{
		"",
		"//evil.com",
		"/\t/evil.com",
		"/\n/evil.com",
		"/\r/evil.com",
		"/\\evil.com",
		"https://evil.com/path",
		"javascript:alert(1)",
		"evil.com",
	}
	for _, raw := range bad {
		if got := sanitizeReturnTo(raw); got != "/" {
			t.Fatalf("sanitizeReturnTo(%q) = %q, want \"/\"", raw, got)
		}
	}
	good := []string{
		"/",
		"/buckets",
		"/buckets?view=all&org=abc#top",
	}
	for _, raw := range good {
		if got := sanitizeReturnTo(raw); got != raw {
			t.Fatalf("sanitizeReturnTo(%q) = %q, want %q", raw, got, raw)
		}
	}
}
