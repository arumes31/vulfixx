package worker

import (
	"regexp"
	"runtime"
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
// regexp keeps 6 MB for such a pattern when it builds its one-pass program.
func TestPatternRegexAnchoredStaysSmall(t *testing.T) {
	heap := func() uint64 {
		runtime.GC()
		var m runtime.MemStats
		runtime.ReadMemStats(&m)
		return m.HeapAlloc
	}
	before := heap()
	var kept []*regexp.Regexp
	for i := range 20 {
		re, err := getPatternRegex("(?i)" + strings.Repeat("^", 980) + `\pL` + strconv.Itoa(i) + "$")
		if err != nil {
			t.Fatal(err)
		}
		if !re.MatchString("x"+strconv.Itoa(i)) || re.MatchString(" x"+strconv.Itoa(i)) {
			t.Error("the anchors no longer work")
		}
		kept = append(kept, re)
	}
	if grown := int64(heap()) - int64(before); grown > 20<<20 {
		t.Errorf("20 anchored patterns take %d MB", grown>>20)
	}
	runtime.KeepAlive(kept)
}

func TestRegexCacheIsBounded(t *testing.T) {
	compile := func(pattern string) {
		t.Helper()
		if _, err := getPatternRegex(pattern); err != nil {
			t.Fatal(err)
		}
	}
	regexCache.Clear() // an earlier run (-count=2) has cached the same patterns
	regexCacheCost.Store(0)
	compile("before-the-flood")
	if grown := regexCacheCost.Load(); grown < int64(regexBaseCost+len("before-the-flood")) {
		t.Errorf("a cached pattern counts only %d", grown)
	}

	regexCacheCost.Store(maxRegexCacheCost)
	compile("after-the-flood")
	if _, ok := regexCache.Load("before-the-flood"); ok {
		t.Error("a full cache keeps its entries")
	}
	if _, ok := regexCache.Load("after-the-flood"); !ok {
		t.Error("new patterns are no longer cached")
	}
	if c := regexCacheCost.Load(); c > maxPatternCost {
		t.Errorf("cost after the restart = %d", c)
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
