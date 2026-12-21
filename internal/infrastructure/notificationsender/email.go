package notificationsender

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/smtp"
	"net/textproto"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/KKloudTarus/synapse-ce/internal/domain/notification"
	"github.com/KKloudTarus/synapse-ce/internal/domain/shared"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/notificationbrand"
	"github.com/KKloudTarus/synapse-ce/internal/infrastructure/safehttp"
	"github.com/KKloudTarus/synapse-ce/internal/usecase/ports"
)

// emailDriver sends one message per delivery recipient through the operator's SMTP relay. The
// channel's configuration only lists recipients; the relay is process configuration.
type emailDriver struct{ s *Sender }

func (emailDriver) ChannelType() notification.ChannelType { return notification.ChannelEmail }

func (d emailDriver) Send(ctx context.Context, w ports.NotificationWork, config ports.NotificationChannelConfig) ports.NotificationSendResult {
	email, ok := config.(ports.EmailChannelConfig)
	if !ok {
		return ports.NotificationSendResult{ErrorCode: "channel_config_invalid"}
	}
	relay := d.s.smtp
	if email.Relay != nil {
		relay = smtpConfigFromRelay(*email.Relay, d.s.smtp)
	}
	if w.Formatted != nil {
		// A template rendered this message: text and HTML originate from one message formatter.
		return d.s.sendSMTPPartsWithConfig(ctx, relay, w.Delivery.Recipient, w.Formatted.Subject, string(w.Formatted.Body), string(w.Formatted.HTMLBody), d.s.smtp.UnsubscribeURL, w.Delivery.ID)
	}
	title, summary, fallback := eventText(w)
	result := d.s.sendSMTPPartsWithConfig(ctx, relay, w.Delivery.Recipient, title, summary, "", d.s.smtp.UnsubscribeURL, w.Delivery.ID)
	result.TemplateFallback = fallback
	return result
}

// SendContactVerification shares the SMTP transport and retry classification with
// notification delivery, but the code is never put into a persisted event, rule,
// delivery attempt, or job payload.
func (s *Sender) SendContactVerification(ctx context.Context, recipient, code string, challengeID shared.ID) ports.NotificationSendResult {
	return s.sendSMTP(ctx, recipient, "Verify your Synapse email address", "Your verification code is "+code+". It expires in 10 minutes. If you did not request this, ignore this email.", challengeID)
}

func (s *Sender) SendPersonalNotice(ctx context.Context, recipient, title, summary string, messageID shared.ID) ports.NotificationSendResult {
	return s.sendSMTP(ctx, recipient, title, summary, messageID)
}

// SendIdentityRecoveryAlert deliberately bypasses notification rules and preferences. Its
// persisted obligation contains no recipient address or activation value; this transport receives
// only the resolved destination at delivery time.
func (s *Sender) SendIdentityRecoveryAlert(ctx context.Context, recipient string, sessionID shared.ID) ports.NotificationSendResult {
	return s.sendSMTP(ctx, recipient, "Emergency recovery session issued", "An emergency identity recovery session was issued. If you did not initiate recovery, contact an organization administrator immediately.", sessionID)
}

func (s *Sender) sendSMTP(ctx context.Context, destination, title, summary string, messageID shared.ID) ports.NotificationSendResult {
	return s.sendSMTPPartsWithConfig(ctx, s.smtp, destination, title, summary, "", "", messageID)
}

func (s *Sender) sendSMTPPartsWithConfig(ctx context.Context, relay SMTPConfig, destination, title, textBody, htmlBody, unsubscribeURL string, messageID shared.ID) ports.NotificationSendResult {
	return s.sendSMTPMessageWithConfig(ctx, relay, destination, title, textBody, htmlBody, unsubscribeURL, messageID, nil, nil)
}

func (s *Sender) sendSMTPMessageWithConfig(ctx context.Context, relay SMTPConfig, destination, title, textBody, htmlBody, unsubscribeURL string, messageID shared.ID, document *ports.DocumentPDFMail, ambiguous *bool) ports.NotificationSendResult {
	if strings.TrimSpace(relay.Host) == "" || strings.TrimSpace(relay.From) == "" {
		return ports.NotificationSendResult{ErrorCode: "smtp_not_configured"}
	}
	if relay.TenantRelay && relay.Port != 465 && relay.Port != 587 {
		return ports.NotificationSendResult{ErrorCode: "smtp_port_not_allowed"}
	}
	if relay.TenantRelay && !smtpHostAllowed(relay.Host, relay.AllowedHosts) {
		return ports.NotificationSendResult{ErrorCode: "smtp_host_not_allowed"}
	}
	from, err := mail.ParseAddress(relay.From)
	if err != nil || strings.ContainsAny(from.Address, "\r\n") {
		return ports.NotificationSendResult{ErrorCode: "smtp_sender_invalid"}
	}
	recipient, err := mail.ParseAddress(destination)
	if err != nil || recipient.Address != destination || strings.ContainsAny(destination, "\r\n") {
		return ports.NotificationSendResult{ErrorCode: "smtp_recipient_invalid"}
	}
	mailID := "<" + messageID.String() + "@synapse.local>"
	body, err := smtpMessage(from.Address, destination, title, textBody, htmlBody, unsubscribeURL, mailID, s.now())
	if err != nil {
		return ports.NotificationSendResult{ErrorCode: "smtp_message_invalid"}
	}
	if document != nil {
		body, err = attachDocumentPDF(body, *document)
		if err != nil {
			return ports.NotificationSendResult{ErrorCode: "smtp_attachment_invalid"}
		}
	}
	address := net.JoinHostPort(relay.Host, strconv.Itoa(relay.Port))
	conn, err := s.dial(ctx, "tcp", address)
	if errors.Is(err, safehttp.ErrBlockedDestination) {
		return ports.NotificationSendResult{ErrorCode: "smtp_destination_blocked"}
	}
	if err != nil {
		return ports.NotificationSendResult{ErrorCode: "smtp_connect", Retryable: true}
	}
	defer func() { _ = conn.Close() }()
	stopCancel := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stopCancel()
	_ = conn.SetDeadline(time.Now().Add(s.timeout))
	if relay.Port == 465 {
		tlsConn := tls.Client(conn, s.tlsConfig(relay.Host))
		if err := tlsConn.HandshakeContext(ctx); err != nil {
			return ports.NotificationSendResult{ErrorCode: "smtp_tls", Retryable: true}
		}
		conn = tlsConn
	}
	client, err := smtp.NewClient(conn, relay.Host)
	if err != nil {
		return smtpResult(err)
	}
	defer func() { _ = client.Close() }()
	if relay.Port == 587 || (relay.RequireTLS && relay.Port != 465) {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return ports.NotificationSendResult{ErrorCode: "smtp_tls_required"}
		} else if err = client.StartTLS(s.tlsConfig(relay.Host)); err != nil {
			return smtpResult(err)
		}
	}
	if relay.OAuthProvider != "" {
		token, err := s.smtpOAuthToken(ctx, relay)
		if err != nil {
			return ports.NotificationSendResult{ErrorCode: "smtp_oauth_token", Retryable: true}
		}
		if err = client.Auth(xoauth2Auth{username: relay.Username, token: token}); err != nil {
			return smtpResult(err)
		}
	} else if relay.Username != "" {
		if ok, _ := client.Extension("AUTH"); !ok {
			return ports.NotificationSendResult{ErrorCode: "smtp_auth_unavailable"}
		}
		if err = client.Auth(smtp.PlainAuth("", relay.Username, relay.Password, relay.Host)); err != nil {
			return smtpResult(err)
		}
	}
	if err = client.Mail(from.Address); err != nil {
		return smtpResult(err)
	}
	if err = client.Rcpt(destination); err != nil {
		return smtpResult(err)
	}
	if document != nil {
		if document.BeforeData == nil {
			return ports.NotificationSendResult{ErrorCode: "release_guard_required"}
		}
		if err := document.BeforeData(ctx); err != nil {
			return ports.NotificationSendResult{ErrorCode: "release_authority_changed"}
		}
	}
	writer, err := client.Data()
	if err != nil {
		return smtpResult(err)
	}
	if _, err = writer.Write(body); err == nil {
		err = writer.Close()
	}
	if err != nil {
		if ambiguous != nil {
			*ambiguous = true
		}
		return smtpResult(err)
	}
	// DATA's final 250 is the relay's acknowledgement. A disconnect during
	// QUIT must not cause a duplicate of an already accepted message.
	_ = client.Quit()
	return ports.NotificationSendResult{StatusCode: 250}
}

func smtpHostAllowed(host string, allowed []string) bool {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	for _, value := range allowed {
		if host == strings.ToLower(strings.TrimSuffix(strings.TrimSpace(value), ".")) {
			return true
		}
	}
	return false
}

func smtpConfigFromRelay(relay ports.SMTPRelayConfig, fallback SMTPConfig) SMTPConfig {
	return SMTPConfig{Host: relay.Host, Port: relay.Port, From: relay.From, Username: relay.Username, Password: relay.Password, RequireTLS: true, AllowedHosts: fallback.AllowedHosts, UnsubscribeURL: fallback.UnsubscribeURL, OAuthProvider: relay.OAuthProvider, OAuthClientID: relay.OAuthClientID, OAuthClientSecret: relay.OAuthClientSecret, OAuthRefreshToken: relay.OAuthRefreshToken, OAuthDirectoryID: relay.OAuthDirectoryID, OAuthCacheKey: relay.CacheKey, TenantRelay: true}
}

// smtpMessage keeps untrusted content after the header separator and uses multipart/alternative
// only when the formatter supplied an HTML representation. It deliberately does not advertise a
// one-click List-Unsubscribe action because Synapse has no such authenticated endpoint.
func smtpMessage(from, destination, title, textBody, htmlBody, unsubscribeURL, mailID string, sentAt time.Time) ([]byte, error) {
	var body bytes.Buffer
	body.WriteString("From: " + from + "\r\n")
	body.WriteString("To: " + destination + "\r\n")
	body.WriteString("Subject: " + encodedSubject(title) + "\r\n")
	body.WriteString("Date: " + sentAt.UTC().Format(time.RFC1123Z) + "\r\n")
	body.WriteString("Message-ID: " + mailID + "\r\nMIME-Version: 1.0\r\n")
	if unsubscribeURL != "" {
		u, err := url.Parse(unsubscribeURL)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || strings.ContainsAny(unsubscribeURL, " \t\r\n<>") {
			return nil, errors.New("invalid list unsubscribe URL")
		}
		body.WriteString("List-Unsubscribe: <" + u.String() + ">\r\n")
	}
	textBody = limit(textBody, 64<<10)
	if htmlBody == "" {
		body.WriteString("Content-Type: text/plain; charset=UTF-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\n")
		encoded := quotedprintable.NewWriter(&body)
		if _, err := encoded.Write([]byte(textBody)); err != nil {
			return nil, err
		}
		if err := encoded.Close(); err != nil {
			return nil, err
		}
		body.WriteString("\r\n")
		return body.Bytes(), nil
	}
	writer := multipart.NewWriter(&body)
	body.WriteString("Content-Type: multipart/alternative; boundary=\"")
	body.WriteString(writer.Boundary())
	body.WriteString("\"\r\n\r\n")
	if err := writeSMTPTextPart(writer, "text/plain", textBody); err != nil {
		return nil, err
	}
	if err := writeSMTPHTMLPart(writer, limit(htmlBody, 64<<10)); err != nil {
		return nil, err
	}
	if err := writer.Close(); err != nil {
		return nil, err
	}
	return body.Bytes(), nil
}

func writeSMTPTextPart(writer *multipart.Writer, contentType, body string) error {
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", contentType+"; charset=UTF-8")
	header.Set("Content-Transfer-Encoding", "quoted-printable")
	part, err := writer.CreatePart(header)
	if err != nil {
		return err
	}
	encoded := quotedprintable.NewWriter(part)
	if _, err := encoded.Write([]byte(body)); err != nil {
		return err
	}
	return encoded.Close()
}

func writeSMTPHTMLPart(writer *multipart.Writer, html string) error {
	if !strings.Contains(html, `src="cid:`+notificationbrand.LogoCID+`"`) {
		return writeSMTPTextPart(writer, "text/html", html)
	}

	var content bytes.Buffer
	related := multipart.NewWriter(&content)
	if err := writeSMTPTextPart(related, "text/html", html); err != nil {
		return err
	}
	header := textproto.MIMEHeader{}
	header.Set("Content-Type", "image/png")
	header.Set("Content-ID", "<"+notificationbrand.LogoCID+">")
	header.Set("Content-Disposition", "inline")
	header.Set("Content-Transfer-Encoding", "base64")
	logo, err := related.CreatePart(header)
	if err != nil {
		return err
	}
	encoded := base64.StdEncoding.EncodeToString(notificationbrand.LogoPNG())
	for len(encoded) > 0 {
		n := min(len(encoded), 76)
		if _, err := io.WriteString(logo, encoded[:n]+"\r\n"); err != nil {
			return err
		}
		encoded = encoded[n:]
	}
	if err := related.Close(); err != nil {
		return err
	}
	rich := textproto.MIMEHeader{}
	rich.Set("Content-Type", `multipart/related; type="text/html"; boundary="`+related.Boundary()+`"`)
	part, err := writer.CreatePart(rich)
	if err != nil {
		return err
	}
	_, err = part.Write(content.Bytes())
	return err
}

// encodedSubject folds only between MIME encoded-words. The title has already had line breaks
// removed, and each continuation starts with one trusted whitespace byte as RFC 5322 requires.
func encodedSubject(title string) string {
	value := mime.QEncoding.Encode("UTF-8", safeHeader(title))
	if !strings.HasPrefix(value, "=?") {
		return value
	}
	const maxLine = 78
	column := len("Subject: ")
	var out strings.Builder
	for _, word := range strings.Fields(value) {
		if out.Len() == 0 && column+len(word) > maxLine {
			out.WriteString("\r\n ")
			column = 1
		} else if out.Len() > 0 {
			if column+1+len(word) > maxLine {
				out.WriteString("\r\n ")
				column = 1
			} else {
				out.WriteByte(' ')
				column++
			}
		}
		out.WriteString(word)
		column += len(word)
	}
	return out.String()
}

func smtpResult(err error) ports.NotificationSendResult {
	result := ports.NotificationSendResult{ErrorCode: "smtp_error", Retryable: true}
	var proto *textproto.Error
	if errors.As(err, &proto) {
		result.StatusCode = proto.Code
		result.ErrorCode = "smtp_" + strconv.Itoa(proto.Code)
		result.Retryable = proto.Code >= 400 && proto.Code < 500
	}
	return result
}
