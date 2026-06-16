// certproxy: forwards any request to a path-supplied target URL, attaching a
// client certificate on the upstream (mTLS) leg. Method, path, query, headers
// and body pass through; redirects are followed with the cert attached.
//
//	GET http://proxy:8080/https://api.thirdparty.example.com/v1/x?q=1
//	     -> replays to https://api.thirdparty.example.com/v1/x?q=1 with client cert
//
// Cert input — exactly one of these two forms must be provided (both = error):
//
//	.p12/.pfx: /run/secrets/client.p12 (or P12_FILE env), password via
//	           /run/secrets/p12_password or P12_PASSWORD env.
//	PEM pair:  CERT_PEM + KEY_PEM env vars (paths; defaults /run/secrets/client.{crt,key}).
package main

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"software.sslmate.com/src/go-pkcs12"
)

func main() {
	clientCert := loadCert()

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			Certificates: []tls.Certificate{clientCert},
		},
	}
	// http.Client follows up to 10 redirects by default, re-using this transport
	// (and thus the client cert) on every hop — exactly what we want when the
	// mTLS-authenticated endpoint sits behind a redirect.
	client := &http.Client{Transport: transport, Timeout: 100 * time.Second}

	h := func(w http.ResponseWriter, r *http.Request) {
		// Target = everything after the leading "/", incl. the original raw query.
		target := strings.TrimPrefix(r.URL.RequestURI(), "/")
		u, err := url.ParseRequestURI(target)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
			http.Error(w, "Bad target. Use: /https://host/path?query", http.StatusBadRequest)
			return
		}

		req, err := http.NewRequestWithContext(r.Context(), r.Method, u.String(), r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		for k, vv := range r.Header { // Host is set from the URL by Go.
			if hopByHop(k) {
				continue
			}
			for _, v := range vv {
				req.Header.Add(k, v)
			}
		}

		resp, err := client.Do(req)
		if err != nil {
			http.Error(w, "upstream: "+err.Error(), http.StatusBadGateway)
			return
		}
		defer resp.Body.Close()

		for k, vv := range resp.Header {
			if hopByHop(k) {
				continue
			}
			for _, v := range vv {
				w.Header().Add(k, v)
			}
		}
		w.WriteHeader(resp.StatusCode)
		io.Copy(w, resp.Body)
	}

	addr := envOr("LISTEN", "0.0.0.0:8080")
	log.Printf("certproxy listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, http.HandlerFunc(h)))
}

// loadCert detects whether .p12 or PEM inputs are configured and returns the
// parsed certificate. Providing both is a fatal error.
func loadCert() tls.Certificate {
	p12Path := envOr("P12_FILE", "/run/secrets/client.p12")
	certPEM := envOr("CERT_PEM", "/run/secrets/client.crt")
	keyPEM := envOr("KEY_PEM", "/run/secrets/client.key")

	hasP12 := fileExists(p12Path)
	hasPEM := fileExists(certPEM) && fileExists(keyPEM)

	if hasP12 && hasPEM {
		log.Fatalf("ambiguous cert input: both %s and %s/%s exist — provide exactly one", p12Path, certPEM, keyPEM)
	}
	if !hasP12 && !hasPEM {
		log.Fatalf("no cert found: provide %s (p12) or %s + %s (PEM)", p12Path, certPEM, keyPEM)
	}

	if hasP12 {
		return loadP12(p12Path)
	}
	cert, err := tls.LoadX509KeyPair(certPEM, keyPEM)
	if err != nil {
		log.Fatalf("load PEM cert/key: %v", err)
	}
	return cert
}

func loadP12(path string) tls.Certificate {
	data, err := os.ReadFile(path)
	if err != nil {
		log.Fatalf("read p12: %v", err)
	}

	var password string
	if pw, err := os.ReadFile("/run/secrets/p12_password"); err == nil {
		password = strings.TrimRight(string(pw), "\r\n")
	} else {
		password = os.Getenv("P12_PASSWORD")
	}

	priv, cert, err := pkcs12.Decode(data, password)
	if err != nil {
		log.Fatalf("decode p12: %v", err)
	}

	return tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  priv,
		Leaf:        cert,
	}
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func envOr(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}

func hopByHop(h string) bool {
	switch http.CanonicalHeaderKey(h) {
	case "Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization",
		"Te", "Trailer", "Transfer-Encoding", "Upgrade":
		return true
	}
	return false
}
