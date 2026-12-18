package stellartomllint

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"
)

// guestWasm is the ABI stand-in compiled from internal/testguest, or nil when
// the Go toolchain cannot target wasip1 here.
var guestWasm []byte

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "stellartomllint-guest")
	if err != nil {
		panic(err)
	}
	out := filepath.Join(dir, "guest.wasm")
	cmd := exec.Command("go", "build", "-o", out, "./internal/testguest")
	cmd.Env = append(os.Environ(), "GOOS=wasip1", "GOARCH=wasm", "CGO_ENABLED=0")
	if output, err := cmd.CombinedOutput(); err == nil {
		guestWasm, _ = os.ReadFile(out)
	} else {
		os.Stderr.Write(output)
	}
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

func newLinter(t *testing.T) *Linter {
	t.Helper()
	if guestWasm == nil {
		t.Skip("could not build the wasip1 test guest")
	}
	ctx := context.Background()
	linter, err := New(ctx, guestWasm, WithCompilationCache(nil), WithMemoryLimitPages(512))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { linter.Close(ctx) })
	return linter
}

func TestGoldenSampleRoundTrip(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "testdata", "abi-sample.json"))
	if err != nil {
		t.Fatal(err)
	}
	var sample struct {
		Request struct {
			Source  string      `json:"source"`
			Options LintOptions `json:"options"`
		} `json:"request"`
		Result json.RawMessage `json:"result"`
	}
	if err := json.Unmarshal(raw, &sample); err != nil {
		t.Fatal(err)
	}

	result, err := DecodeResult(sample.Result)
	if err != nil {
		t.Fatal(err)
	}
	if result.OK || result.Counts[SeverityError] != 1 || len(result.Errors()) != 1 {
		t.Fatalf("unexpected decode: %+v", result)
	}
	first := result.Diagnostics[0]
	if first.Category != CategoryDocumentation || first.Position.Column != 11 || first.Fix.Value != "https://example.com" || first.HelpURI == "" {
		t.Fatalf("diagnostic fields lost: %+v", first)
	}

	encoded, err := json.Marshal(result)
	if err != nil {
		t.Fatal(err)
	}
	var want, got any
	_ = json.Unmarshal(sample.Result, &want)
	_ = json.Unmarshal(encoded, &got)
	if !reflect.DeepEqual(want, got) {
		t.Fatalf("round trip changed the JSON:\nwant %v\ngot  %v", want, got)
	}

	if sample.Request.Options.Domain != "example.com" || !sample.Request.Options.Strict || sample.Request.Options.Rules["general/version"] != "off" {
		t.Fatalf("options lost: %+v", sample.Request.Options)
	}
}

func TestDecodeResultRejectsNonResults(t *testing.T) {
	for _, raw := range []string{`not json`, `{"ok": true}`} {
		if _, err := DecodeResult([]byte(raw)); err == nil {
			t.Errorf("DecodeResult(%q) succeeded", raw)
		}
	}
	result, err := DecodeResult([]byte(`{"ok":true,"counts":{"error":0}}`))
	if err != nil || result.Diagnostics == nil {
		t.Fatalf("missing diagnostics should decode as empty: %v %v", result, err)
	}
}

func TestLintRunsTheModule(t *testing.T) {
	linter := newLinter(t)
	ctx := context.Background()

	clean, err := linter.Lint(ctx, "VERSION = \"2.7.0\"\n", nil)
	if err != nil {
		t.Fatal(err)
	}
	if !clean.OK || len(clean.Diagnostics) != 0 {
		t.Fatalf("clean file: %+v", clean)
	}

	broken, err := linter.Lint(ctx, "", &LintOptions{Domain: "example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if broken.OK || broken.Diagnostics[0].Message != "VERSION is missing for example.com" {
		t.Fatalf("broken file: %+v", broken)
	}
}

func TestLintReportsGuestFailure(t *testing.T) {
	linter := newLinter(t)
	_, err := linter.Lint(context.Background(), "EXIT", nil)
	var exit *ExitError
	if !errors.As(err, &exit) || exit.Code != 3 || exit.Stderr != "guest refused the input" {
		t.Fatalf("want ExitError(3), got %v", err)
	}
}

func TestLintHonoursCancellation(t *testing.T) {
	linter := newLinter(t)
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	_, err := linter.Lint(ctx, "SPIN", nil)
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("want deadline exceeded, got %v", err)
	}
}

func TestLintIsConcurrencySafe(t *testing.T) {
	linter := newLinter(t)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < cap(errs); i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			source := "VERSION = \"2.7.0\""
			if i%2 == 1 {
				source = ""
			}
			result, err := linter.Lint(context.Background(), source, nil)
			if err == nil && result.OK != (i%2 == 0) {
				err = errors.New("result crossed goroutines")
			}
			errs <- err
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestConstructors(t *testing.T) {
	ctx := context.Background()
	t.Setenv(EnvModulePath, "")
	if _, err := NewFromEnv(ctx); !errors.Is(err, ErrNoModule) {
		t.Fatalf("want ErrNoModule, got %v", err)
	}
	if _, err := NewFromFile(ctx, filepath.Join(t.TempDir(), "missing.wasm")); err == nil {
		t.Fatal("missing file should fail")
	}
	if _, err := New(ctx, []byte("not wasm")); err == nil {
		t.Fatal("invalid module should fail to compile")
	}
	if guestWasm == nil {
		return
	}
	path := filepath.Join(t.TempDir(), "guest.wasm")
	if err := os.WriteFile(path, guestWasm, 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvModulePath, path)
	linter, err := NewFromEnv(ctx)
	if err != nil {
		t.Fatal(err)
	}
	linter.Close(ctx)
}

func BenchmarkLint(b *testing.B) {
	if guestWasm == nil {
		b.Skip("could not build the wasip1 test guest")
	}
	ctx := context.Background()
	linter, err := New(ctx, guestWasm)
	if err != nil {
		b.Fatal(err)
	}
	defer linter.Close(ctx)
	b.RunParallel(func(pb *testing.PB) {
		for pb.Next() {
			if _, err := linter.Lint(ctx, "VERSION = \"2.7.0\"", nil); err != nil {
				b.Fatal(err)
			}
		}
	})
}
