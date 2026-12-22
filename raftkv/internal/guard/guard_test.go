package guard

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestSameOrigin(t *testing.T) {
	h := SameOrigin(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	for _, c := range []struct {
		method, origin, site string
		want                 int
	}{
		{"POST", "", "", 204},                          // curl / scripts
		{"POST", "http://example.com", "", 204},        // same host as r.Host (set below)
		{"POST", "http://evil.test", "", 403},          // another website
		{"POST", "", "cross-site", 403},                // browser says cross-site
		{"GET", "http://evil.test", "cross-site", 204}, // reads stay open
	} {
		r := httptest.NewRequest(c.method, "http://example.com/api/action/kill", nil)
		if c.origin != "" {
			r.Header.Set("Origin", c.origin)
		}
		if c.site != "" {
			r.Header.Set("Sec-Fetch-Site", c.site)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != c.want {
			t.Errorf("%+v: got %d", c, w.Code)
		}
	}
}
