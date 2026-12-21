package notificationsender

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/http/httptest"
	"net/mail"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationbrand"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

type smtpFixtureMode uint8

const (
	smtpFixturePlain smtpFixtureMode = iota
	smtpFixtureImplicitTLS
	smtpFixtureStartTLS
)

type smtpFixture struct {
	listener *net.TCPListener
	mode     smtpFixtureMode
	wantAuth bool
	done     chan struct{}

	implicitTLSBeforeBanner bool
	startTLS                bool
	authenticated           bool
	authPayload             string
	accepted                bool
}

func newSMTPFixture(t *testing.T, mode smtpFixtureMode, certificate tls.Certificate, wantAuth bool) *smtpFixture {
	t.Helper()
	listener, err := net.ListenTCP("tcp", &net.TCPAddr{IP: net.ParseIP("127.0.0.1")})
	if err != nil {
		t.Fatal(err)
	}
	fixture := &smtpFixture{listener: listener, mode: mode, wantAuth: wantAuth, done: make(chan struct{})}
	go fixture.serve(certificate)
	t.Cleanup(func() {
		_ = listener.Close()
		fixture.wait(t)
	})
	return fixture
}

func (f *smtpFixture) serve(certificate tls.Certificate) {
	defer close(f.done)
	conn, err := f.listener.Accept()
	if err != nil {
		return
	}
	defer func() { _ = conn.Close() }()
	secured := false
	if f.mode == smtpFixtureImplicitTLS {
		tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
		if err := tlsConn.Handshake(); err != nil {
			return
		}
		f.implicitTLSBeforeBanner = true
		conn, secured = tlsConn, true
	}
	if _, err := fmt.Fprint(conn, "220 test relay\r\n"); err != nil {
		return
	}
	reader := bufio.NewReader(conn)
	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		command := strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(command, "EHLO ") || strings.HasPrefix(command, "HELO "):
			if f.mode == smtpFixtureStartTLS && !secured {
				if _, err := fmt.Fprint(conn, "250-test relay\r\n250 STARTTLS\r\n"); err != nil {
					return
				}
			} else if f.wantAuth {
				if _, err := fmt.Fprint(conn, "250-test relay\r\n250-AUTH XOAUTH2\r\n250 OK\r\n"); err != nil {
					return
				}
			} else if _, err := fmt.Fprint(conn, "250 test relay\r\n"); err != nil {
				return
			}
		case command == "STARTTLS":
			if f.mode != smtpFixtureStartTLS || secured {
				return
			}
			if _, err := fmt.Fprint(conn, "220 ready for TLS\r\n"); err != nil {
				return
			}
			tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{certificate}, MinVersion: tls.VersionTLS12})
			if err := tlsConn.Handshake(); err != nil {
				return
			}
			conn, reader, secured, f.startTLS = tlsConn, bufio.NewReader(tlsConn), true, true
		case strings.HasPrefix(command, "AUTH XOAUTH2 "):
			if !secured || !f.wantAuth {
				return
			}
			payload, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(command, "AUTH XOAUTH2 "))
			if err != nil {
				return
			}
			f.authenticated, f.authPayload = true, string(payload)
			if _, err := fmt.Fprint(conn, "235 authenticated\r\n"); err != nil {
				return
			}
		case strings.HasPrefix(command, "MAIL FROM:"), strings.HasPrefix(command, "RCPT TO:"):
			if f.wantAuth && !f.authenticated {
				return
			}
			if _, err := fmt.Fprint(conn, "250 accepted\r\n"); err != nil {
				return
			}
		case command == "DATA":
			if _, err := fmt.Fprint(conn, "354 send data\r\n"); err != nil {
				return
			}
			for {
				line, err = reader.ReadString('\n')
				if err != nil {
					return
				}
				if line == ".\r\n" {
					break
				}
			}
			f.accepted = true
			_, _ = fmt.Fprint(conn, "250 accepted\r\n")
		case command == "QUIT":
			_, _ = fmt.Fprint(conn, "221 bye\r\n")
			return
		default:
			return
		}
	}
}

func (f *smtpFixture) wait(t *testing.T) {
	t.Helper()
	select {
	case <-f.done:
	case <-time.After(2 * time.Second):
		t.Fatal("SMTP fixture did not finish")
	}
}

func smtpTestCertificate(t *testing.T, names ...string) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	template := x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: names[0]},
		DNSNames:              names,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, &template, &template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	certificate, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(certPEM) {
		t.Fatal("add generated SMTP test certificate to root pool")
	}
	return certificate, roots
}

func smtpFixtureSender(config SMTPConfig, fixture *smtpFixture, roots *x509.CertPool) *Sender {
	sender := New(config, time.Second)
	sender.dial = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", fixture.listener.Addr().String())
	}
	sender.tlsConfig = func(host string) *tls.Config {
		return &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12, RootCAs: roots}
	}
	return sender
}

func smtpTenantRelay(host string, port int) ports.EmailChannelConfig {
	return ports.EmailChannelConfig{Relay: &ports.SMTPRelayConfig{Host: host, Port: port, From: "sender@example.test"}}
}

func smtpEmailWork() ports.NotificationWork {
	work := testWork(notification.ChannelEmail)
	work.Delivery.Recipient = "recipient@example.test"
	return work
}

func TestSMTPTenantRelayTLS465AndSTARTTLS587(t *testing.T) {
	certificate, roots := smtpTestCertificate(t, "smtp.test")
	for _, tc := range []struct {
		name string
		mode smtpFixtureMode
		port int
	}{
		{name: "implicit_tls_465", mode: smtpFixtureImplicitTLS, port: 465},
		{name: "starttls_587", mode: smtpFixtureStartTLS, port: 587},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSMTPFixture(t, tc.mode, certificate, false)
			sender := smtpFixtureSender(SMTPConfig{AllowedHosts: []string{"smtp.test"}}, fixture, roots)
			result := sender.Send(context.Background(), smtpEmailWork(), smtpTenantRelay("smtp.test", tc.port))
			fixture.wait(t)
			if result.StatusCode != 250 || result.ErrorCode != "" || !fixture.accepted {
				t.Fatalf("SMTP result = %+v, accepted=%t", result, fixture.accepted)
			}
			if tc.port == 465 && !fixture.implicitTLSBeforeBanner {
				t.Fatal("465 relay sent a banner before TLS completed")
			}
			if tc.port == 587 && !fixture.startTLS {
				t.Fatal("587 relay did not issue STARTTLS before SMTP delivery")
			}
		})
	}
}

func TestSMTPTenantRelayRejectsUntrustedAndWrongHostnameCertificates(t *testing.T) {
	certificate, roots := smtpTestCertificate(t, "smtp.test")
	for _, tc := range []struct {
		name  string
		host  string
		roots *x509.CertPool
	}{
		{name: "untrusted", host: "smtp.test", roots: x509.NewCertPool()},
		{name: "wrong_hostname", host: "wrong.test", roots: roots},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSMTPFixture(t, smtpFixtureImplicitTLS, certificate, false)
			sender := smtpFixtureSender(SMTPConfig{AllowedHosts: []string{tc.host}}, fixture, tc.roots)
			result := sender.Send(context.Background(), smtpEmailWork(), smtpTenantRelay(tc.host, 465))
			fixture.wait(t)
			if result.ErrorCode != "smtp_tls" || !result.Retryable || fixture.accepted {
				t.Fatalf("certificate failure = %+v, accepted=%t", result, fixture.accepted)
			}
		})
	}
}

func TestSMTPXOAUTH2OverSTARTTLS(t *testing.T) {
	certificate, roots := smtpTestCertificate(t, "smtp.gmail.com", "smtp.office365.com")
	for _, tc := range []struct {
		name      string
		host      string
		provider  string
		directory string
		endpoint  string
		token     string
	}{
		{name: "google", host: "smtp.gmail.com", provider: "google", endpoint: googleSMTPTokenURL, token: "test-google-access"},
		{name: "microsoft", host: "smtp.office365.com", provider: "microsoft", directory: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", endpoint: "https://login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee/oauth2/v2.0/token", token: "test-microsoft-access"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fixture := newSMTPFixture(t, smtpFixtureStartTLS, certificate, true)
			sender := smtpFixtureSender(SMTPConfig{AllowedHosts: []string{tc.host}}, fixture, roots)
			tokenTransport := &smtpTokenTransport{endpoint: tc.endpoint, token: tc.token}
			sender.http = &http.Client{Transport: tokenTransport}
			config := smtpTenantRelay(tc.host, 587)
			config.Relay.Username = "mailer"
			config.Relay.OAuthProvider = tc.provider
			config.Relay.OAuthClientID = "test-client"
			config.Relay.OAuthClientSecret = "test-client-secret"
			config.Relay.OAuthRefreshToken = "test-refresh-token"
			config.Relay.OAuthDirectoryID = tc.directory
			config.Relay.CacheKey = "tenant:1"
			result := sender.Send(context.Background(), smtpEmailWork(), config)
			fixture.wait(t)
			if result.StatusCode != 250 || !fixture.startTLS || !fixture.authenticated || !fixture.accepted || tokenTransport.calls != 1 {
				t.Fatalf("XOAUTH2 delivery failed: result=%+v starttls=%t authenticated=%t accepted=%t calls=%d", result, fixture.startTLS, fixture.authenticated, fixture.accepted, tokenTransport.calls)
			}
			if !strings.Contains(fixture.authPayload, "auth=Bearer "+tc.token+"\x01") {
				t.Fatal("SMTP AUTH did not carry the refreshed access token")
			}
		})
	}
}

func TestSMTPOperatorRelayIgnoresTenantAllowlist(t *testing.T) {
	certificate, roots := smtpTestCertificate(t, "operator.test")
	fixture := newSMTPFixture(t, smtpFixturePlain, certificate, false)
	sender := smtpFixtureSender(SMTPConfig{Host: "operator.test", Port: 2525, From: "sender@example.test", AllowedHosts: []string{"tenant-only.test"}}, fixture, roots)
	result := sender.Send(context.Background(), smtpEmailWork(), ports.EmailChannelConfig{})
	fixture.wait(t)
	if result.StatusCode != 250 || result.ErrorCode != "" || !fixture.accepted {
		t.Fatalf("operator relay was constrained by tenant allowlist: result=%+v accepted=%t", result, fixture.accepted)
	}
}

func TestSMTPControlledRelay(t *testing.T) {
	for _, tc := range []struct {
		code      int
		formatted bool
	}{{250, false}, {250, true}, {450, false}, {550, false}} {
		name := strconv.Itoa(tc.code)
		if tc.formatted {
			name += "_formatted"
		}
		t.Run(name, func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			messages := make(chan string, 1)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
				_, _ = fmt.Fprint(conn, "220 test relay\r\n")
				reader := bufio.NewReader(conn)
				for {
					line, err := reader.ReadString('\n')
					if err != nil {
						return
					}
					switch {
					case strings.HasPrefix(line, "EHLO"):
						_, _ = fmt.Fprint(conn, "250 test relay\r\n")
					case strings.HasPrefix(line, "MAIL"):
						_, _ = fmt.Fprint(conn, "250 sender ok\r\n")
					case strings.HasPrefix(line, "RCPT"):
						_, _ = fmt.Fprintf(conn, "%d recipient result\r\n", tc.code)
					case strings.HasPrefix(line, "DATA"):
						_, _ = fmt.Fprint(conn, "354 send data\r\n")
						var body strings.Builder
						for {
							line, err = reader.ReadString('\n')
							if err != nil {
								return
							}
							if line == ".\r\n" {
								break
							}
							body.WriteString(line)
						}
						messages <- body.String()
						_, _ = fmt.Fprint(conn, "250 accepted\r\n")
						// Disconnect before QUIT: the accepted message is still successful.
						return
					default:
						return
					}
				}
			}()
			host, port, _ := net.SplitHostPort(listener.Addr().String())
			number, _ := strconv.Atoi(port)
			sender := New(SMTPConfig{Host: host, Port: number, From: "synapse@example.com", UnsubscribeURL: "https://mail.example/unsubscribe"}, time.Second)
			sentAt := time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC)
			sender.now = func() time.Time { return sentAt }
			work := testWork(notification.ChannelEmail)
			work.Delivery.Recipient = "recipient@example.com"
			if tc.formatted {
				work.Formatted = &ports.FormattedMessage{Subject: "Rendered", Body: []byte("plain"), HTMLBody: []byte("<p>rich</p>")}
			}
			result := sender.Send(context.Background(), work, ports.EmailChannelConfig{})
			if tc.code == 250 {
				if result.StatusCode != 250 || result.ErrorCode != "" {
					t.Fatalf("%+v", result)
				}
				body := <-messages
				if !strings.Contains(body, "Message-ID: <delivery@synapse.local>") || !strings.Contains(body, "To: recipient@example.com") || !strings.Contains(body, "Date: "+sentAt.Format(time.RFC1123Z)) || !strings.Contains(body, "List-Unsubscribe: <https://mail.example/unsubscribe>") {
					t.Fatalf("missing headers: %s", body)
				}
			} else if result.Retryable != (tc.code == 450) || result.StatusCode != tc.code {
				t.Fatalf("%+v", result)
			}
		})
	}
}

func TestSMTPMultipartAlternativeUsesSafeHeaders(t *testing.T) {
	sentAt := time.Date(2026, 10, 11, 7, 0, 0, 0, time.FixedZone("UTC+7", 7*60*60))
	raw, err := smtpMessage("sender@example.com", "recipient@example.com", "Cảnh báo\r\nBcc: attacker@example.com", "plain <text>", "<p>safe &amp; escaped</p>", "https://mail.example/unsubscribe", "<delivery@synapse.local>", sentAt)
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got := message.Header.Get("Bcc"); got != "" {
		t.Fatalf("injected Bcc header = %q", got)
	}
	if got := message.Header.Get("List-Unsubscribe"); got != "<https://mail.example/unsubscribe>" || message.Header.Get("List-Unsubscribe-Post") != "" {
		t.Fatalf("unsubscribe headers = %q / %q", got, message.Header.Get("List-Unsubscribe-Post"))
	}
	if !strings.HasPrefix(message.Header.Get("Subject"), "=?UTF-8?q?") {
		t.Fatalf("subject was not encoded: %q", message.Header.Get("Subject"))
	}
	if got, err := message.Header.Date(); err != nil || !got.Equal(sentAt) {
		t.Fatalf("Date = %v, %v", got, err)
	}
	mediaType, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/alternative" || params["boundary"] == "" {
		t.Fatalf("content type = %q (%v)", message.Header.Get("Content-Type"), err)
	}
	reader := multipart.NewReader(message.Body, params["boundary"])
	var parts []string
	for {
		part, readErr := reader.NextPart()
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			t.Fatal(readErr)
		}
		body, readErr := io.ReadAll(part)
		if readErr != nil {
			t.Fatal(readErr)
		}
		parts = append(parts, part.Header.Get("Content-Type")+":"+string(body))
	}
	if len(parts) != 2 || parts[0] != "text/plain; charset=UTF-8:plain <text>" || parts[1] != "text/html; charset=UTF-8:<p>safe &amp; escaped</p>" {
		t.Fatalf("multipart parts = %#v", parts)
	}
}

func TestSMTPInlineLogoIsRelatedToHTML(t *testing.T) {
	const html = `<img src="cid:synapse-logo@synapse.invalid" alt="Synapse"><p>Thông báo</p>`
	raw, err := smtpMessage("sender@example.test", "recipient@example.test", "Rendered", "Thông báo", html, "", "<delivery@synapse.local>", time.Unix(0, 0))
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	kind, params, err := mime.ParseMediaType(message.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/alternative" {
		t.Fatalf("alternative content type = %q, %v", kind, err)
	}
	alternatives := multipart.NewReader(message.Body, params["boundary"])
	checkText := func(reader *multipart.Reader, contentType, want string) {
		t.Helper()
		part, err := reader.NextPart()
		if err != nil {
			t.Fatal(err)
		}
		body, err := io.ReadAll(part)
		if err != nil || part.Header.Get("Content-Type") != contentType || string(body) != want {
			t.Fatalf("expected %s with original body, got %v, %v", contentType, part.Header, err)
		}
	}
	checkText(alternatives, "text/plain; charset=UTF-8", "Thông báo")
	rich, err := alternatives.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	kind, params, err = mime.ParseMediaType(rich.Header.Get("Content-Type"))
	if err != nil || kind != "multipart/related" || params["type"] != "text/html" {
		t.Fatalf("HTML content type = %q, %v", rich.Header.Get("Content-Type"), err)
	}
	related := multipart.NewReader(rich, params["boundary"])
	checkText(related, "text/html; charset=UTF-8", html)
	logo, err := related.NextPart()
	if err != nil {
		t.Fatal(err)
	}
	if logo.Header.Get("Content-ID") != "<"+notificationbrand.LogoCID+">" || logo.Header.Get("Content-Type") != "image/png" ||
		logo.Header.Get("Content-Disposition") != "inline" || logo.Header.Get("Content-Transfer-Encoding") != "base64" {
		t.Fatalf("logo headers = %v", logo.Header)
	}
	encoded, err := io.ReadAll(logo)
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range bytes.Split(encoded, []byte("\r\n")) {
		if len(line) > 76 {
			t.Fatalf("base64 line exceeds 76 characters: %d", len(line))
		}
	}
	png, err := base64.StdEncoding.DecodeString(string(encoded))
	if err != nil || len(png) == 0 || !bytes.Equal(png, notificationbrand.LogoPNG()) {
		t.Fatalf("inline logo differs from embedded PNG, %v", err)
	}
	if _, err := related.NextPart(); err != io.EOF {
		t.Fatalf("unexpected related part, %v", err)
	}
	if _, err := alternatives.NextPart(); err != io.EOF {
		t.Fatalf("unexpected alternative part, %v", err)
	}
}

func TestSMTPPlainTextUsesQuotedPrintableUTF8(t *testing.T) {
	raw, err := smtpMessage("sender@example.com", "recipient@example.com", "Thông báo", "Cảnh báo: đã hoàn tất", "", "", "<delivery@synapse.local>", time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	message, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	if got := message.Header.Get("Content-Transfer-Encoding"); got != "quoted-printable" {
		t.Fatalf("Content-Transfer-Encoding = %q", got)
	}
	decoded, err := io.ReadAll(quotedprintable.NewReader(message.Body))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(decoded); got != "Cảnh báo: đã hoàn tất\r\n" {
		t.Fatalf("decoded body = %q", got)
	}
}

func TestSMTPFoldsLongUnicodeSubject(t *testing.T) {
	title := strings.Repeat("🚨 cảnh báo bảo mật ", 20)
	raw, err := smtpMessage("sender@example.com", "recipient@example.com", title, "body", "", "", "<delivery@synapse.local>", time.Date(2026, 10, 11, 0, 0, 0, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	inHeaders := true
	for _, line := range strings.Split(string(raw), "\r\n") {
		if line == "" {
			inHeaders = false
		}
		if inHeaders && len(line) > 78 {
			t.Fatalf("header line is %d bytes: %q", len(line), line)
		}
	}
	message, err := mail.ReadMessage(strings.NewReader(string(raw)))
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := new(mime.WordDecoder).DecodeHeader(message.Header.Get("Subject"))
	if err != nil || decoded != safeHeader(title) {
		t.Fatalf("decoded Subject = %q, %v", decoded, err)
	}
}

func TestContactVerificationUsesExistingSMTPTransport(t *testing.T) {
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	mail := make(chan string, 1)
	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		_, _ = fmt.Fprint(conn, "220 test relay\r\n")
		reader := bufio.NewReader(conn)
		for {
			line, err := reader.ReadString('\n')
			if err != nil {
				return
			}
			switch {
			case strings.HasPrefix(line, "EHLO"):
				_, _ = fmt.Fprint(conn, "250 test relay\r\n")
			case strings.HasPrefix(line, "MAIL"), strings.HasPrefix(line, "RCPT"):
				_, _ = fmt.Fprint(conn, "250 accepted\r\n")
			case strings.HasPrefix(line, "DATA"):
				_, _ = fmt.Fprint(conn, "354 data\r\n")
				var body strings.Builder
				for {
					line, err = reader.ReadString('\n')
					if err != nil {
						return
					}
					if line == ".\r\n" {
						break
					}
					body.WriteString(line)
				}
				mail <- body.String()
				_, _ = fmt.Fprint(conn, "250 accepted\r\n")
				return
			default:
				return
			}
		}
	}()
	host, port, _ := net.SplitHostPort(listener.Addr().String())
	number, _ := strconv.Atoi(port)
	sender := New(SMTPConfig{Host: host, Port: number, From: "synapse@example.com", UnsubscribeURL: "https://mail.example/unsubscribe"}, time.Second)
	result := sender.SendContactVerification(context.Background(), "alice@example.com", "01234567", shared.ID("challenge-1"))
	if result.StatusCode != 250 || result.ErrorCode != "" {
		t.Fatalf("SMTP result: %+v", result)
	}
	body := <-mail
	for _, expected := range []string{"To: alice@example.com", "Message-ID: <challenge-1@synapse.local>", "01234567", "Verify your Synapse email address"} {
		if !strings.Contains(body, expected) {
			t.Fatalf("SMTP message missing %q", expected)
		}
	}
	if strings.Contains(body, "List-Unsubscribe:") {
		t.Fatalf("contact verification must not carry channel unsubscribe header: %s", body)
	}
	if result := sender.SendContactVerification(context.Background(), "alice@example.com\r\nBcc: attacker@example.com", "01234567", shared.ID("challenge-2")); result.ErrorCode != "smtp_recipient_invalid" {
		t.Fatalf("unsafe recipient accepted: %+v", result)
	}
}

func TestTransportTimeoutAndHTTPClassification(t *testing.T) {
	for _, kind := range []notification.ChannelType{notification.ChannelWebhook, notification.ChannelSlack} {
		for _, code := range []int{204, 302, 400, 408, 429, 500} {
			t.Run(string(kind)+strconv.Itoa(code), func(t *testing.T) {
				receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.Copy(io.Discard, r.Body); w.WriteHeader(code) }))
				defer receiver.Close()
				sender := New(SMTPConfig{}, time.Second)
				sender.http = receiver.Client()
				result := sender.Send(context.Background(), testWork(kind), channelConfig(kind, receiver.URL, "test-key"))
				if result.StatusCode != code || result.Retryable != (code == 408 || code == 429 || code >= 500) {
					t.Fatalf("%+v", result)
				}
			})
		}
	}
	release := make(chan struct{})
	receiver := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { <-release }))
	defer receiver.Close()
	defer close(release)
	sender := New(SMTPConfig{}, 20*time.Millisecond)
	sender.http = receiver.Client()
	sender.http.Timeout = 20 * time.Millisecond
	if result := sender.Send(context.Background(), testWork(notification.ChannelWebhook), ports.WebhookChannelConfig{URL: receiver.URL}); !result.Retryable {
		t.Fatalf("%+v", result)
	}
}

func TestPublicTransportBlocksPrivateDestinations(t *testing.T) {
	for _, endpoint := range []string{"https://127.0.0.1:1", "https://[::1]:1", "https://169.254.169.254", "https://10.0.0.1", "https://[fd00:ec2::254]"} {
		result := New(SMTPConfig{}, 50*time.Millisecond).Send(context.Background(), testWork(notification.ChannelWebhook), ports.WebhookChannelConfig{URL: endpoint})
		// A refused destination does not change on retry, so it must not burn the retry budget.
		if result.ErrorCode != "destination_blocked" || result.Retryable {
			t.Fatalf("%s: result = %+v, want a non-retryable destination_blocked", endpoint, result)
		}
	}
}

func TestSMTPRelayRefusesMetadataEndpoints(t *testing.T) {
	for _, host := range []string{"169.254.169.254", "fd00:ec2::254", "100.100.100.200"} {
		work := testWork(notification.ChannelEmail)
		work.Delivery.Recipient = "recipient@example.com"
		result := New(SMTPConfig{Host: host, Port: 25, From: "synapse@example.com"}, time.Second).Send(context.Background(), work, ports.EmailChannelConfig{})
		if result.ErrorCode != "smtp_destination_blocked" || result.Retryable {
			t.Fatalf("relay %s: result = %+v, want a non-retryable smtp_destination_blocked", host, result)
		}
	}
}

func TestSMTPTimeoutAndRequiredTLS(t *testing.T) {
	for _, silent := range []bool{true, false} {
		t.Run(fmt.Sprint("silent=", silent), func(t *testing.T) {
			listener, err := net.Listen("tcp", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			defer listener.Close()
			release := make(chan struct{})
			defer close(release)
			go func() {
				conn, err := listener.Accept()
				if err != nil {
					return
				}
				defer conn.Close()
				_ = conn.SetDeadline(time.Now().Add(time.Second))
				if silent {
					<-release
					return
				}
				_, _ = fmt.Fprint(conn, "220 relay\r\n")
				_, _ = bufio.NewReader(conn).ReadString('\n')
				_, _ = fmt.Fprint(conn, "250 relay without TLS\r\n")
				<-release
			}()
			host, port, _ := net.SplitHostPort(listener.Addr().String())
			number, _ := strconv.Atoi(port)
			sender := New(SMTPConfig{Host: host, Port: number, From: "sender@example.com", RequireTLS: true}, 100*time.Millisecond)
			work := testWork(notification.ChannelEmail)
			work.Delivery.Recipient = "recipient@example.com"
			result := sender.Send(context.Background(), work, ports.EmailChannelConfig{})
			if silent {
				if !result.Retryable {
					t.Fatalf("timeout: %+v", result)
				}
			} else if result.Retryable || result.ErrorCode != "smtp_tls_required" {
				t.Fatalf("TLS policy: %+v", result)
			}
		})
	}
}
