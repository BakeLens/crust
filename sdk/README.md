# Crust Go SDK

Use `github.com/BakeLens/crust/sdk` to check a proposed tool call before your application runs it. The SDK is a package in the Crust Go module and currently requires Go 1.27.5 or later. It works with `CGO_ENABLED=0` and the default build tags.

Install the SDK and commit the resolved version in your application's `go.mod`.

```sh
go get github.com/BakeLens/crust/sdk@main
```

## Example

```go
package main

import (
    "context"
    "encoding/json"
    "fmt"
    "log"

    "github.com/BakeLens/crust/sdk"
)

func main() {
    engine, err := sdk.New(context.Background(), sdk.Config{})
    if err != nil {
        log.Fatal(err)
    }
    defer engine.Close()

    decision, err := engine.Evaluate(sdk.ToolCall{
        Name:      "read_file",
        Arguments: json.RawMessage(`{"path":"README.md"}`),
    })
    if err != nil {
        log.Print(err)
        return
    }
    if decision.Blocked() {
        fmt.Println("Blocked by", decision.RuleName)
        return
    }
    fmt.Println("No blocking rule matched")
}
```

## Lightweight SDK

The default `sdk` package includes Gitleaks. Choose `sdk/lite` only if you can omit the additional secret formats that Gitleaks detects. Both packages run Crust’s built-in rules, native secret patterns, checksum-based crypto checks and any rules you supply. Both support `ScanConfig`.

Install the lightweight entry point and change the import in the example above. The alias keeps calls such as `sdk.New` unchanged.

```sh
go get github.com/BakeLens/crust/sdk/lite@main
```

```go
import sdk "github.com/BakeLens/crust/sdk/lite"
```

The two packages share their types and use the same Go module. Each constructor selects the scanner for that engine. Importing both packages in a program brings in Gitleaks and its dependencies, including Lip Gloss. To check the packages compiled into your application, run `go list -deps .` in its main package.

## Integration

- Create an engine once and share it across goroutines. Keep its context alive until shutdown. Closing the engine waits for pending evaluations. Later calls return `sdk.ErrClosed`.
- Set `Config.RulesYAML` to add an in-memory rules document for this engine. See the [tested example](sdk_test.go). Invalid rules make construction fail. The SDK does not watch a rules directory.
- Supply a JSON object as the tool arguments. A nil argument slice means `{}`. Handle evaluation errors before using the decision. A match can request logging, an alert, or blocking.
- The caller decides whether to execute the tool. The SDK leaves CLI plugins, agent settings and proxy startup to the caller. The engine can write diagnostic logs to stderr and use a PowerShell helper on Windows.
- Mobile applications can continue using [libcrust](../pkg/libcrust) with its existing JSON bindings and build tag.

## Review project configuration

Call `sdk.ScanConfig(dir)` explicitly to check known environment, agent, package manager, and Git settings. This runs once without creating an engine. `Evaluate` does not start a scan.

```go
findings, err := sdk.ScanConfig(".")
if err != nil {
    return err
}
for _, f := range findings {
    log.Printf("Review %q in %q (%s)", f.Variable, f.File, f.Risk)
}
```

Choose a trusted directory. The scanner skips parent directories, but symlinks and Git worktree pointers can lead outside the selected directory. An invalid directory returns an error. Individual files that cannot be read or parsed may be skipped. Findings omit configuration values and flag settings for review. They do not establish which software versions are installed or whether a particular CVE applies.
