// mldsa_server 是 PR-0 的 Go 对端，用于验证 Rust 客户端能否与 ML-DSA-87
// 服务端完成 TLS 1.3 握手。
//
// 它只依赖标准库，不参与 cargo 构建，属于一次性 spike 工具：验证结论落地
// 到 transport/src/client/* 之后可以删除。
//
// 用法：
//
//	go run .                             # 只验证服务端链（P0-1）
//	go run . -client                     # 额外生成客户端证书（P0-2）
//	go run . -addr 127.0.0.1:8443 -out ./spike-certs
//
// 启动后会打印监听地址，并把根证书写到 <out>/root-ca.crt，供 Rust 测试
// 通过 MLDSA_SPIKE_CA 引用。
package main

import (
	"bufio"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	outDir := flag.String("out", "./spike-certs", "output directory for PEM files")
	issueClient := flag.Bool("client", false, "also issue a client certificate for P0-2")
	csrPath := flag.String("csr", "", "P0-3: verify a client CSR (PEM/DER) and issue a cert from it, then exit")
	flag.Parse()

	if err := os.MkdirAll(*outDir, 0o755); err != nil {
		log.Fatalf("create output dir: %v", err)
	}

	rootKey, rootCert, rootDER, err := newRoot()
	if err != nil {
		log.Fatalf("generate root: %v", err)
	}
	writePEM(filepath.Join(*outDir, "root-ca.crt"), rootDER)
	log.Printf("root CA written to %s", filepath.Join(*outDir, "root-ca.crt"))

	// P0-3：Captain 的真实签发路径是“客户端出 CSR → 服务端验签并签发”，
	// 所以必须确认 Go 能解析 rcgen 生成的 CSR，而不是只让 rcgen 自己满意。
	if *csrPath != "" {
		if err := verifyAndIssueFromCSR(*csrPath, rootKey, rootCert, *outDir); err != nil {
			log.Fatalf("verify CSR: %v", err)
		}
		return
	}

	subKey, subCert, subDER, err := newSubCA(rootKey, rootCert)
	if err != nil {
		log.Fatalf("generate intermediate: %v", err)
	}
	writePEM(filepath.Join(*outDir, "sub-ca.crt"), subDER)
	serverDER, serverKey, err := newLeaf(subKey, subCert, "localhost", true)
	if err != nil {
		log.Fatalf("issue server cert: %v", err)
	}
	writePEM(filepath.Join(*outDir, "server.crt"), serverDER)

	cfg := &tls.Config{
		Certificates: []tls.Certificate{{
			Certificate: [][]byte{serverDER, subDER},
			PrivateKey:  serverKey,
		}},
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"tunnel/1", "edge-health/1"},
		// 默认不强制客户端证书：P0-1 只验服务端链。带 -client 时切换为
		// 强制验证，配合 Rust 侧 MLDSA_SPIKE_CLIENT_CERT 覆盖 P0-2。
		ClientAuth: tls.RequestClientCert,
	}

	if *issueClient {
		clientDER, clientKey, err := newLeaf(subKey, subCert, "device_spike", false)
		if err != nil {
			log.Fatalf("issue client cert: %v", err)
		}
		writePEM(filepath.Join(*outDir, "client.crt"), clientDER)
		f, err := os.OpenFile(filepath.Join(*outDir, "client.crt"), os.O_APPEND|os.O_WRONLY, 0o644)
		if err != nil {
			log.Fatal(err)
		}
		if err := pem.Encode(f, &pem.Block{Type: "CERTIFICATE", Bytes: subDER}); err != nil {
			log.Fatal(err)
		}
		if err := f.Close(); err != nil {
			log.Fatal(err)
		}
		if err := writePKCS8(filepath.Join(*outDir, "client.key"), clientKey); err != nil {
			log.Fatalf("write client key: %v", err)
		}
		log.Printf("client cert written to %s (key: PKCS#8)", *outDir)

		pool := x509.NewCertPool()
		pool.AddCert(rootCert)
		cfg.ClientCAs = pool
		cfg.ClientAuth = tls.RequireAndVerifyClientCert
	}

	ln, err := tls.Listen("tcp", *addr, cfg)
	if err != nil {
		log.Fatalf("listen on %s: %v", *addr, err)
	}
	log.Printf("listening on %s (TLS 1.3, ML-DSA-87 only)", ln.Addr())
	fmt.Printf("MLDSA_SPIKE_ADDR=%s\nMLDSA_SPIKE_CA=%s\n",
		ln.Addr(), filepath.Join(*outDir, "root-ca.crt"))

	for {
		conn, err := ln.Accept()
		if err != nil {
			log.Printf("accept: %v", err)
			continue
		}
		go handle(conn)
	}
}

// verifyAndIssueFromCSR 校验 Rust 侧（rcgen）生成的 ML-DSA-87 CSR 自签名，
// 并用本次生成的根 CA 签出一张客户端证书。对应 P0-3。
func verifyAndIssueFromCSR(path string, rootKey *mldsa.PrivateKey, rootCert *x509.Certificate, outDir string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}
	der := raw
	if block, _ := pem.Decode(raw); block != nil {
		der = block.Bytes
	}

	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return fmt.Errorf("ParseCertificateRequest: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return fmt.Errorf("CheckSignature: %w", err)
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA87() || csr.SignatureAlgorithm != x509.MLDSA87 {
		return fmt.Errorf("CSR must use ML-DSA-87 public key and signature")
	}
	log.Printf("csr ok: subject=%q sigalg=%v pubkey=%T",
		csr.Subject.String(), csr.SignatureAlgorithm, csr.PublicKey)

	tmpl := &x509.Certificate{
		SerialNumber: newSerial(),
		Subject:      csr.Subject,
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	certDER, err := x509.CreateCertificate(rand.Reader, tmpl, rootCert, csr.PublicKey, rootKey)
	if err != nil {
		return fmt.Errorf("CreateCertificate from csr: %w", err)
	}
	out := filepath.Join(outDir, "client-from-csr.crt")
	writePEM(out, certDER)
	log.Printf("certificate issued from CSR: %s", out)
	return nil
}

func handle(conn net.Conn) {
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		log.Printf("unexpected conn type %T", conn)
		return
	}
	if err := conn.SetDeadline(time.Now().Add(10 * time.Second)); err != nil {
		log.Printf("set deadline: %v", err)
		return
	}
	if err := tlsConn.Handshake(); err != nil {
		// 握手失败是 spike 的主要观测点：把原因打全，便于定位是算法不支持
		// 还是信任链不匹配。
		log.Printf("handshake FAILED from %s: %v", conn.RemoteAddr(), err)
		return
	}

	state := tlsConn.ConnectionState()
	peerSig := "none"
	if len(state.PeerCertificates) > 0 {
		peerSig = state.PeerCertificates[0].SignatureAlgorithm.String()
		if len(state.PeerCertificates) != 2 {
			log.Printf("expected leaf+sub, got %d certificates", len(state.PeerCertificates))
			return
		}
	}
	log.Printf("handshake ok: from=%s version=%x cipher=%x client-sig=%s",
		conn.RemoteAddr(), state.Version, state.CipherSuite, peerSig)

	line, err := bufio.NewReader(tlsConn).ReadString('\n')
	if err != nil {
		log.Printf("read: %v", err)
		return
	}
	log.Printf("received %q", line)
	if _, err := fmt.Fprint(tlsConn, "pong\n"); err != nil {
		log.Printf("write pong: %v", err)
	}
}

func newRoot() (*mldsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: "Yat Root CA (spike)"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		MaxPathLen:            1,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, key.Public(), key)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, cert, der, nil
}

// newSubCA reproduces the production root -> per-Edge sub-CA -> leaf hierarchy.
func newSubCA(rootKey *mldsa.PrivateKey, rootCert *x509.Certificate) (*mldsa.PrivateKey, *x509.Certificate, []byte, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber: newSerial(), Subject: pkix.Name{CommonName: "Edge Sub-CA (interop)"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, MaxPathLen: 0, MaxPathLenZero: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, rootCert, key.Public(), rootKey)
	if err != nil {
		return nil, nil, nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return key, cert, der, err
}

// newLeaf 签一张终端证书。server=true 时带 serverAuth 与 localhost SAN，
// 否则为 clientAuth。
func newLeaf(
	rootKey *mldsa.PrivateKey,
	rootCert *x509.Certificate,
	commonName string,
	server bool,
) ([]byte, *mldsa.PrivateKey, error) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA87())
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tpl := &x509.Certificate{
		SerialNumber:          newSerial(),
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		BasicConstraintsValid: true,
		// ML-DSA 是纯签名算法，KeyUsage 只留 DigitalSignature。
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	if server {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tpl.DNSNames = []string{"localhost"}
		tpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	} else {
		tpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}

	der, err := x509.CreateCertificate(rand.Reader, tpl, rootCert, key.Public(), rootKey)
	if err != nil {
		return nil, nil, err
	}
	return der, key, nil
}

func writePEM(path string, der []byte) {
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(path, data, 0o644); err != nil {
		log.Fatalf("write %s: %v", path, err)
	}
}

func writePKCS8(path string, key *mldsa.PrivateKey) error {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	data := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	return os.WriteFile(path, data, 0o600)
}

func newSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic(fmt.Sprintf("generate serial: %v", err))
	}
	return serial
}
