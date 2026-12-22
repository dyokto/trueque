// Command trueque is an OAuth 2.0 Token Exchange (RFC 8693) server.
//
// Pre-alpha: only the request parser, token verification and the act claim
// exist. The server does not start yet.
package main

import (
	"fmt"
	"os"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "dev"

func main() {
	if len(os.Args) == 2 && os.Args[1] == "version" {
		fmt.Println(version)
		return
	}
	fmt.Fprintln(os.Stderr, "trueque is pre-alpha: the token exchange server is not implemented yet")
	fmt.Fprintln(os.Stderr, "usage: trueque version")
	os.Exit(2)
}
