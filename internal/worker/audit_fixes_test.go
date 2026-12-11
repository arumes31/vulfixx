package worker

import (
	"strings"
	"testing"
)

func TestPatternRegexRejectsLargeRepeats(t *testing.T) {
	if _, err := getPatternRegex(strings.Repeat("a{1000}", 5)); err == nil {
		t.Error("pattern with 5000 counted repetitions was accepted")
	}
	if _, err := getPatternRegex(`log4j[- ]?\d{1,2}`); err != nil {
		t.Errorf("ordinary pattern rejected: %v", err)
	}
}

func TestChatTextNeutralisesMarkup(t *testing.T) {
	got := chatText("<!channel> see <https://evil.example|the patch> or [here](https://evil.example) " + strings.Repeat("&", 5000))
	if strings.ContainsAny(got, "<>[]") {
		t.Errorf("markup survived: %.80q", got)
	}
	if len(got) > chatTextLimit || !strings.HasSuffix(got, "&amp;") {
		t.Errorf("text exceeds Slack's section limit: %d", len(got))
	}
}
