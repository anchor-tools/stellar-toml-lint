//go:build wasip1

// Command testguest is a stand-in for the stellar-toml-lint module that
// speaks the same ABI (bindings/ABI.md). The binding tests compile it with
// GOOS=wasip1 GOARCH=wasm so wazero runs a real WASI module end to end.
//
//   - a source containing EXIT makes it fail with status 3
//   - a source containing SPIN makes it loop until the host cancels
//   - a source without VERSION gets one error diagnostic
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
)

type request struct {
	Source  string `json:"source"`
	Options *struct {
		Domain string `json:"domain"`
		Strict bool   `json:"strict"`
	} `json:"options"`
}

func main() {
	raw, err := io.ReadAll(os.Stdin)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(2)
	}
	var req request
	if err := json.Unmarshal(raw, &req); err != nil {
		fmt.Fprintln(os.Stderr, "bad request:", err)
		os.Exit(2)
	}
	if strings.Contains(req.Source, "EXIT") {
		fmt.Fprintln(os.Stderr, "guest refused the input")
		os.Exit(3)
	}
	for strings.Contains(req.Source, "SPIN") {
	}

	diagnostics := []map[string]any{}
	if !strings.Contains(req.Source, "VERSION") {
		message := "VERSION is missing"
		if req.Options != nil && req.Options.Domain != "" {
			message += " for " + req.Options.Domain
		}
		diagnostics = append(diagnostics, map[string]any{
			"rule":     "general/version",
			"severity": "error",
			"category": "general",
			"message":  message,
			"path":     "VERSION",
		})
	}
	errorsFound := len(diagnostics)
	_ = json.NewEncoder(os.Stdout).Encode(map[string]any{
		"diagnostics": diagnostics,
		"ok":          errorsFound == 0,
		"counts":      map[string]int{"error": errorsFound, "warning": 0, "info": 0},
	})
}
