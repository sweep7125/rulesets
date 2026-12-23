// Fail if a regexp from stdin (one per line) does not compile in Go, as Xray would.
package main

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
)

func main() {
	failed := false
	lines := bufio.NewScanner(os.Stdin)
	for lines.Scan() {
		if _, err := regexp.Compile(lines.Text()); err != nil {
			fmt.Fprintln(os.Stderr, err)
			failed = true
		}
	}
	if failed || lines.Err() != nil {
		os.Exit(1)
	}
}
