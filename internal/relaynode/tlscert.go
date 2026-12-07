package relaynode

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"

	"github.com/sira-labs/thawr/internal/client"
)

// certValidity is ten years, as for the server's self-signed
// certificate: devices pin the fingerprint from the netmap, and a node
// whose certificate changed says so in hello.
const certValidity = 10 * 365 * 24 * time.Hour

// LoadOrCreateCert returns the certificate of the relay's own listener
// and its fingerprint (sha256:<hex>). It is generated on first use,
// self-signed for host, and again when the stored one is unreadable or
// has expired; the server learns a new fingerprint from the next hello.
func LoadOrCreateCert(dir, host string, now time.Time) (tls.Certificate, string, error) {
	certPath, keyPath := filepath.Join(dir, CertFile), filepath.Join(dir, KeyFile)
	certPEM, cerr := os.ReadFile(certPath)
	keyPEM, kerr := os.ReadFile(keyPath)
	for _, err := range []error{cerr, kerr} {
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return tls.Certificate{}, "", fmt.Errorf("relaynode: read tls files: %w", err)
		}
	}
	if cerr == nil && kerr == nil {
		if cert, err := tls.X509KeyPair(certPEM, keyPEM); err == nil && cert.Leaf != nil && now.Before(cert.Leaf.NotAfter) {
			return cert, client.Fingerprint(cert.Certificate[0]), nil
		}
	}
	certPEM, keyPEM, err := generateSelfSigned(host, now)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeSecret(dir, KeyFile, keyPEM); err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeSecret(dir, CertFile, certPEM); err != nil {
		return tls.Certificate{}, "", err
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, "", fmt.Errorf("relaynode: parse generated certificate: %w", err)
	}
	return cert, client.Fingerprint(cert.Certificate[0]), nil
}

// generateSelfSigned creates an ECDSA P-256 server certificate for host
// (DNS name or IP address).
func generateSelfSigned(host string, now time.Time) (certPEM, keyPEM []byte, err error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, fmt.Errorf("relaynode: generate tls key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, fmt.Errorf("relaynode: tls serial: %w", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: host, Organization: []string{"Thawr"}},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(certValidity),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, nil, fmt.Errorf("relaynode: create certificate: %w", err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, nil, fmt.Errorf("relaynode: marshal tls key: %w", err)
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}
