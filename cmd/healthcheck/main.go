// Command healthcheck is a tiny probe used by the container image's HEALTHCHECK.
// It exits 0 when GET /healthz on the local server answers 2xx, and 1 otherwise,
// so the runtime image does not need curl or wget.
package main

import (
	"net/http"
	"os"
	"time"
)

func main() {
	url := os.Getenv("CLIPROXY_HEALTHCHECK_URL")
	if url == "" {
		url = "http://127.0.0.1:8317/healthz"
	}
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		os.Exit(1)
	}
	_ = resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		os.Exit(1)
	}
}
