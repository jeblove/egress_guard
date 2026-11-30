package prober

import "testing"

func TestParseCFTrace(t *testing.T) {
	text := "fl=12f34\nip=1.2.3.4\nts=1700000\nloc=us\n"
	ip, loc := ParseCFTrace(text)
	if ip != "1.2.3.4" || loc != "US" {
		t.Fatalf("got (%q, %q), want (%q, %q)", ip, loc, "1.2.3.4", "US")
	}
}

func TestCheckGeminiAPIBlocked(t *testing.T) {
	if !CheckGeminiAPIBlocked(400, `{"error":{"message":"User location is not supported for the API use."}}`) {
		t.Fatal("expected blocked=true for unsupported location message")
	}
	if CheckGeminiAPIBlocked(400, `{"error":{"message":"API key not valid."}}`) {
		t.Fatal("expected blocked=false for invalid API key")
	}
}

func TestCheckGeminiWebAndGoogleRedirect(t *testing.T) {
	if got := CheckGeminiWebBlocked("https://support.google.com/gemini/answer/13575153", ""); got == "" {
		t.Fatal("expected non-empty block reason for support.google.com redirect")
	}
	if got := CheckGeminiWebBlocked("https://gemini.google.com/app", "<html>Gemini</html>"); got != "" {
		t.Fatalf("expected empty block reason, got %q", got)
	}
	if got := CheckGoogleWebRedirect("https://www.google.com.hk/"); got == "" {
		t.Fatal("expected non-empty block reason for google.com.hk redirect")
	}
	if got := CheckGoogleWebRedirect("https://www.google.com/?gws_rd=ssl"); got != "" {
		t.Fatalf("expected empty block reason, got %q", got)
	}
}
