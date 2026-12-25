package worker

import (
	"strconv"
	"strings"
	"testing"
)

func TestPatternRegexRejectsLargePrograms(t *testing.T) {
	for name, pattern := range map[string]string{
		"counted repeats":        strings.Repeat("a{1000}", 5),
		"repeated long literal":  "(" + strings.Repeat("a", 1900) + "){200}",
		"many Unicode classes":   strings.Repeat(`\pL`, 600),
		"repeated Unicode class": `\pL{200}`,
	} {
		if _, err := getPatternRegex(pattern); err == nil {
			t.Errorf("%s: pattern was accepted", name)
		}
	}
	for _, pattern := range []string{
		`log4j[- ]?\d{1,2}`,
		`(?i)(apache|nginx)\s+[\w.-]{1,100}`,
		`\pL+\s\pL+`,
		strings.Repeat("a", 1990),
		strings.Repeat(`\w`, 300),
	} {
		if _, err := getPatternRegex(pattern); err != nil {
			t.Errorf("ordinary pattern %.40q rejected: %v", pattern, err)
		}
	}
}

// Distinct user patterns must not grow the cache without limit, nor block it for good.
func TestRegexCacheIsBounded(t *testing.T) {
	for i := range 2 * maxRegexCacheCost / 3000 {
		if _, err := getPatternRegex(strings.Repeat(`[a-c]`, 390) + strconv.Itoa(i)); err != nil {
			t.Fatal(err)
		}
		if c := regexCacheCost.Load(); c > maxRegexCacheCost+maxPatternCost+regexBaseCost {
			t.Fatalf("cache cost %d exceeds the limit", c)
		}
	}
	re, err := getPatternRegex("after-the-flood")
	if err != nil {
		t.Fatal(err)
	}
	if cached, _ := regexCache.Load("after-the-flood"); cached != re {
		t.Error("new patterns are no longer cached")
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
