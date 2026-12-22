// Package guard protects local control endpoints from other websites: a page open
// in your browser can send cross-site POSTs to 127.0.0.1, so state-changing requests
// that carry a foreign Origin (or Sec-Fetch-Site: cross-site) are rejected.
package guard

import (
	"net/http"
	"net/url"
)

// SameOrigin wraps h so that unsafe-method requests must come from the same origin.
// Requests with no Origin header (curl, scripts, same-origin navigations) pass.
func SameOrigin(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions {
			if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
				http.Error(w, "cross-site request blocked", http.StatusForbidden)
				return
			}
			if o := r.Header.Get("Origin"); o != "" {
				if u, err := url.Parse(o); err != nil || u.Host != r.Host {
					http.Error(w, "cross-origin request blocked", http.StatusForbidden)
					return
				}
			}
		}
		h.ServeHTTP(w, r)
	})
}
