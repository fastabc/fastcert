package pebble_test

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func writeCertPoolPEM(t *testing.T, cert *x509.Certificate) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "pebble-ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatalf("write ca pem: %v", err)
	}
	return p
}

func buildCLIBinary(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "fastcert")
	cmd := exec.Command("go", "build", "-tags", "fastcert_lite", "-o", bin, ".")
	cmd.Dir = filepath.Join("..", "..", "cmd", "fastcert")
	// Inherit the test runner’s module selection: the CLI must use the same
	// candidate SDK as this integration test. Release gates explicitly set GOWORK=off.
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("build cmd/fastcert failed: %v\n%s", err, string(out))
	}
	return bin
}

func TestCLI_Pebble_HTTP01_TLSALPN01_DotEnvAndRenew(t *testing.T) {
	bin := buildCLIBinary(t)

	httpPort := reserveFreeTCPPort(t)
	tlsPort := reserveFreeTCPPort(t)
	dnsSrv := startAuthDNS(t, "cli.example.test")

	dirURL, _, issuedRoots := embedPebble(t, httpPort, tlsPort, dnsSrv.udpAddr, nil)

	// Fetch Pebble HTTPS WFE leaf cert so the CLI can trust it via --ca-root.
	conn, err := tls.Dial("tcp", strings.TrimPrefix(strings.TrimSuffix(dirURL, "/dir"), "https://"), &tls.Config{InsecureSkipVerify: true})
	if err != nil {
		t.Fatalf("dial pebble dir for root cert: %v", err)
	}
	wfeCert := conn.ConnectionState().PeerCertificates[0]
	_ = conn.Close()
	caRootFile := writeCertPoolPEM(t, wfeCert)

	workDir := t.TempDir()
	envFile := filepath.Join(workDir, ".env")
	dotEnv := strings.Join([]string{
		"export FASTCERT_PATH=" + filepath.Join(workDir, "state-root"),
		"export FASTCERT_SERVER=" + dirURL,
		"export FASTCERT_EMAIL=cli-e2e@example.test",
		"export FASTCERT_CA_ROOT=" + caRootFile,
		"export FASTCERT_ALLOW_LOOPBACK_CA=true",
	}, "\n") + "\n"
	if err := os.WriteFile(envFile, []byte(dotEnv), 0o600); err != nil {
		t.Fatal(err)
	}

	// 1. Standalone HTTP-01 issuance via real CLI binary using .env + default lego layout.
	httpAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(httpPort))
	runHTTP := exec.Command(bin, "run", "--env-file", envFile, "--no-dotenv", "--http="+httpAddr, "-d", "http.cli.example.test")
	if out, err := runHTTP.CombinedOutput(); err != nil {
		t.Fatalf("CLI HTTP-01 run failed: %v\n%s", err, string(out))
	}

	httpCertPath := filepath.Join(workDir, "state-root", "certificates", "http.cli.example.test.crt")
	httpKeyPath := filepath.Join(workDir, "state-root", "certificates", "http.cli.example.test.key")
	pair, err := tls.LoadX509KeyPair(httpCertPath, httpKeyPath)
	if err != nil {
		t.Fatalf("load CLI-issued HTTP-01 keypair: %v", err)
	}
	verifyChain(t, &pair, "http.cli.example.test", issuedRoots)

	// 2. Standalone TLS-ALPN-01 issuance via real CLI binary (lego-style flag order).
	tlsAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(tlsPort))
	runTLS := exec.Command(bin, "--env-file", envFile, "--no-dotenv", "--tls", "--tls.port", tlsAddr, "-d", "alpn.cli.example.test", "run")
	if out, err := runTLS.CombinedOutput(); err != nil {
		t.Fatalf("CLI TLS-ALPN-01 run failed: %v\n%s", err, string(out))
	}

	alpnCertPath := filepath.Join(workDir, "state-root", "certificates", "alpn.cli.example.test.crt")
	alpnKeyPath := filepath.Join(workDir, "state-root", "certificates", "alpn.cli.example.test.key")
	alpnPair, err := tls.LoadX509KeyPair(alpnCertPath, alpnKeyPath)
	if err != nil {
		t.Fatalf("load CLI-issued TLS-ALPN-01 keypair: %v", err)
	}
	verifyChain(t, &alpnPair, "alpn.cli.example.test", issuedRoots)

	// 3. Forced renewal over HTTP-01 + --export-env output.
	renewCmd := exec.Command(bin, "renew", "http.cli.example.test", "--env-file", envFile, "--no-dotenv", "--http.port", httpAddr, "--force", "--export-env")
	renewOut, err := renewCmd.CombinedOutput()
	if err != nil {
		t.Fatalf("CLI renew failed: %v\n%s", err, string(renewOut))
	}
	if !strings.Contains(string(renewOut), "export FASTCERT_GENERATION='2'") || !strings.Contains(string(renewOut), "export FASTCERT_CERT=") {
		t.Fatalf("unexpected renew --export-env output:\n%s", string(renewOut))
	}
}
