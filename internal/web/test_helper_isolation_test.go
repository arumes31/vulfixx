package web

import (
	"context"
	"testing"
)

// A subtest's app cleanup must not wipe the parent app's Redis keys.
func TestSetupTestAppRedisIsolation(t *testing.T) {
	ctx := context.Background()
	parent := setupTestApp(t, nil)
	if err := parent.Redis.Set(ctx, "parent-key", "1", 0).Err(); err != nil {
		t.Fatal(err)
	}
	t.Run("child", func(t *testing.T) {
		child := setupTestApp(t, nil)
		if err := child.Redis.Set(ctx, "child-key", "1", 0).Err(); err != nil {
			t.Fatal(err)
		}
	})
	if v, err := parent.Redis.Get(ctx, "parent-key").Result(); err != nil || v != "1" {
		t.Fatalf("parent key lost after child cleanup: %q, %v", v, err)
	}
}
