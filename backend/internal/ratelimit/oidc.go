package ratelimit

import "net/http"

var oidcIP = New(window, 60)

// OIDC also counts successful starts because each allocates a pending transaction.
func OIDC(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !Skip() {
			if ok, retry := oidcIP.take(ClientIP(r)); !ok {
				writeLimited(w, r, retry)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}
