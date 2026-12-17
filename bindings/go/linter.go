// Package stellartomllint lints SEP-1 stellar.toml files in-process by
// hosting the stellar-toml-lint WebAssembly module with wazero.
//
// wazero is a pure-Go runtime, so the package builds with CGO_ENABLED=0 and
// adds no runtime dependency beyond the .wasm module itself. The wire protocol
// is described in bindings/ABI.md.
//
//	wasm, _ := os.ReadFile("stellar-toml-lint.wasm")
//	linter, err := stellartomllint.New(ctx, wasm)
//	if err != nil { ... }
//	defer linter.Close(ctx)
//	result, err := linter.Lint(ctx, source, &stellartomllint.LintOptions{Domain: "example.com"})
package stellartomllint

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/tetratelabs/wazero"
	"github.com/tetratelabs/wazero/imports/wasi_snapshot_preview1"
	"github.com/tetratelabs/wazero/sys"
)

// EnvModulePath names the environment variable NewFromEnv reads.
const EnvModulePath = "STELLAR_TOML_LINT_WASM"

// ErrNoModule is returned by NewFromEnv when EnvModulePath is unset.
var ErrNoModule = errors.New("stellartomllint: no linter module: set " + EnvModulePath)

// ExitError reports that the module failed to produce a result. A file with
// lint errors is not an ExitError: it is a LintResult with OK == false.
type ExitError struct {
	Code   uint32
	Stderr string
}

func (e *ExitError) Error() string {
	return fmt.Sprintf("stellartomllint: module exited with status %d: %s", e.Code, e.Stderr)
}

// Option configures a Linter.
type Option func(*config)

type config struct {
	cache       wazero.CompilationCache
	memoryPages uint32
}

// WithCompilationCache shares compiled machine code between Linters, e.g. a
// cache from wazero.NewCompilationCacheWithDir that survives restarts.
func WithCompilationCache(cache wazero.CompilationCache) Option {
	return func(c *config) { c.cache = cache }
}

// WithMemoryLimitPages caps guest memory, in 64 KiB pages.
func WithMemoryLimitPages(pages uint32) Option {
	return func(c *config) { c.memoryPages = pages }
}

// Linter holds one compiled module. It is safe for concurrent use: the
// module is compiled once, and every Lint call runs in its own instance with
// its own memory.
type Linter struct {
	runtime  wazero.Runtime
	compiled wazero.CompiledModule
}

// New compiles the module. Compilation is the expensive step, so create one
// Linter per process and share it between goroutines.
func New(ctx context.Context, wasm []byte, opts ...Option) (*Linter, error) {
	cfg := config{}
	for _, opt := range opts {
		opt(&cfg)
	}

	rc := wazero.NewRuntimeConfig().WithCloseOnContextDone(true)
	if cfg.cache != nil {
		rc = rc.WithCompilationCache(cfg.cache)
	}
	if cfg.memoryPages > 0 {
		rc = rc.WithMemoryLimitPages(cfg.memoryPages)
	}

	rt := wazero.NewRuntimeWithConfig(ctx, rc)
	if _, err := wasi_snapshot_preview1.Instantiate(ctx, rt); err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("stellartomllint: instantiate WASI: %w", err)
	}
	compiled, err := rt.CompileModule(ctx, wasm)
	if err != nil {
		_ = rt.Close(ctx)
		return nil, fmt.Errorf("stellartomllint: compile module: %w", err)
	}
	return &Linter{runtime: rt, compiled: compiled}, nil
}

// NewFromFile reads and compiles the module at path.
func NewFromFile(ctx context.Context, path string, opts ...Option) (*Linter, error) {
	wasm, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("stellartomllint: %w", err)
	}
	return New(ctx, wasm, opts...)
}

// NewFromEnv compiles the module named by the STELLAR_TOML_LINT_WASM variable.
func NewFromEnv(ctx context.Context, opts ...Option) (*Linter, error) {
	path := os.Getenv(EnvModulePath)
	if path == "" {
		return nil, ErrNoModule
	}
	return NewFromFile(ctx, path, opts...)
}

// Close releases the runtime and the compiled module.
func (l *Linter) Close(ctx context.Context) error {
	return l.runtime.Close(ctx)
}

type request struct {
	Source  string       `json:"source"`
	Options *LintOptions `json:"options,omitempty"`
}

// Lint lints one stellar.toml source. Cancelling ctx stops a running guest.
func (l *Linter) Lint(ctx context.Context, source string, opts *LintOptions) (*LintResult, error) {
	payload, err := json.Marshal(request{Source: source, Options: opts})
	if err != nil {
		return nil, fmt.Errorf("stellartomllint: encode request: %w", err)
	}

	var stdout, stderr bytes.Buffer
	mc := wazero.NewModuleConfig().
		// An empty name lets goroutines instantiate the module concurrently.
		WithName("").
		WithArgs("stellar-toml-lint").
		WithStdin(bytes.NewReader(payload)).
		WithStdout(&stdout).
		WithStderr(&stderr)

	mod, err := l.runtime.InstantiateModule(ctx, l.compiled, mc)
	if mod != nil {
		defer mod.Close(ctx)
	}
	if err != nil {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("stellartomllint: %w", ctxErr)
		}
		var exit *sys.ExitError
		if !errors.As(err, &exit) {
			return nil, fmt.Errorf("stellartomllint: run module: %w", err)
		}
		if exit.ExitCode() != 0 {
			return nil, &ExitError{Code: exit.ExitCode(), Stderr: strings.TrimSpace(stderr.String())}
		}
	}

	return DecodeResult(stdout.Bytes())
}

// DecodeResult parses the module's stdout into a LintResult.
func DecodeResult(raw []byte) (*LintResult, error) {
	var result LintResult
	if err := json.Unmarshal(raw, &result); err != nil {
		return nil, fmt.Errorf("stellartomllint: module wrote invalid JSON: %w", err)
	}
	if result.Counts == nil {
		return nil, errors.New("stellartomllint: module output has no counts; not a LintResult")
	}
	if result.Diagnostics == nil {
		result.Diagnostics = []Diagnostic{}
	}
	return &result, nil
}
