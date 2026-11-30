package main

// HTTPS for the web UI and API.
//
// With --tls the hub serves HTTPS. Unless --tls-cert/--tls-key are given it
// uses a self-signed ECDSA P-256 certificate kept next to the config
// (tls.crt/tls.key), covering this host's names and IP addresses; it is
// renewed automatically when it gets close to expiry or the addresses change.
// (Browsers don't accept Ed25519 server certificates, so the hub key isn't
// reused here.) Plain-HTTP requests to the same port are redirected to https.

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// Apple platforms reject TLS certificates valid for more than 825 days.
const selfSignedValidity = 825 * 24 * time.Hour

// hostSANs: the names and addresses this hub can be reached by.
func hostSANs() ([]string, []net.IP) {
	names := []string{"localhost"}
	if h, err := os.Hostname(); err == nil && h != "" {
		names = append(names, h)
		if s, _, ok := strings.Cut(h, "."); ok {
			names = append(names, s)
		}
	}
	ips := []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if n, ok := a.(*net.IPNet); ok && !n.IP.IsLoopback() && !n.IP.IsLinkLocalUnicast() {
				ips = append(ips, n.IP)
			}
		}
	}
	return names, ips
}

// selfSigned loads certPath/keyPath, or (re)creates them when missing,
// expiring within 30 days, or not covering the current names/addresses.
func selfSigned(certPath, keyPath string) (tls.Certificate, error) {
	names, ips := hostSANs()
	if c, err := tls.LoadX509KeyPair(certPath, keyPath); err == nil {
		leaf, err := x509.ParseCertificate(c.Certificate[0])
		if err == nil && time.Until(leaf.NotAfter) > 30*24*time.Hour && covers(leaf, names, ips) {
			return c, nil
		}
		log.Printf("tls: renewing self-signed certificate")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	host, _ := os.Hostname()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "Service Hub (" + host + ")"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(selfSignedValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true, // lets users import it as a trusted root
		DNSNames:              names,
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	kder, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, err
	}
	if err := writePEM(keyPath, "EC PRIVATE KEY", kder, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writePEM(certPath, "CERTIFICATE", der, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	log.Printf("tls: created self-signed certificate %s", certPath)
	return tls.LoadX509KeyPair(certPath, keyPath)
}

func covers(c *x509.Certificate, names []string, ips []net.IP) bool {
	for _, n := range names {
		if !slices.Contains(c.DNSNames, n) {
			return false
		}
	}
	for _, ip := range ips {
		if !slices.ContainsFunc(c.IPAddresses, ip.Equal) {
			return false
		}
	}
	return true
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	tmp := path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if err := pem.Encode(f, &pem.Block{Type: typ, Bytes: der}); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func fingerprint(c tls.Certificate) string {
	sum := sha256.Sum256(c.Certificate[0])
	h := strings.ToUpper(hex.EncodeToString(sum[:]))
	var parts []string
	for i := 0; i < len(h); i += 2 {
		parts = append(parts, h[i:i+2])
	}
	return strings.Join(parts, ":")
}

// ---- one port, HTTPS + redirect ----

// chanListener is a net.Listener fed from a channel.
type chanListener struct {
	addr net.Addr
	ch   chan net.Conn
	once sync.Once
	done chan struct{}
}

func (l *chanListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}
func (l *chanListener) Close() error   { l.once.Do(func() { close(l.done) }); return nil }
func (l *chanListener) Addr() net.Addr { return l.addr }

// peekConn replays bytes already read by the bufio.Reader.
type peekConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *peekConn) Read(p []byte) (int, error) { return c.r.Read(p) }

// serveTLSWithRedirect serves srv over TLS on ln; connections that start with
// something other than a TLS handshake get a redirect to https.
func serveTLSWithRedirect(ln net.Listener, srv *http.Server) error {
	tlsL := &chanListener{addr: ln.Addr(), ch: make(chan net.Conn), done: make(chan struct{})}
	plainL := &chanListener{addr: ln.Addr(), ch: make(chan net.Conn), done: make(chan struct{})}
	redirect := &http.Server{
		ReadHeaderTimeout: 10 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://"+r.Host+r.URL.RequestURI(), http.StatusMovedPermanently)
		}),
	}
	go redirect.Serve(plainL)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				tlsL.Close()
				plainL.Close()
				return
			}
			go func() {
				c.SetReadDeadline(time.Now().Add(10 * time.Second))
				br := bufio.NewReader(c)
				b, err := br.Peek(1)
				c.SetReadDeadline(time.Time{})
				if err != nil {
					c.Close()
					return
				}
				pc := &peekConn{Conn: c, r: br}
				target := plainL
				if b[0] == 0x16 { // TLS handshake record
					target = tlsL
				}
				select {
				case target.ch <- pc:
				case <-target.done:
					c.Close()
				}
			}()
		}
	}()
	err := srv.ServeTLS(tlsL, "", "")
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
