package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"
)

const (
	defaultSMTPFrom    = "no-reply@serein.local"
	defaultSMTPTimeout = 5 * time.Second
)

// Mailer sends transactional account security emails.
type Mailer interface {
	SendVerificationCode(ctx context.Context, toEmail, code string) error
}

// SMTPConfig configures SMTPMailer.
type SMTPConfig struct {
	Host    string
	Port    int
	From    string
	Timeout time.Duration
	Log     *slog.Logger
}

// SMTPMailer delivers verification emails over SMTP (for example Mailpit in dev).
type SMTPMailer struct {
	host    string
	port    int
	from    string
	timeout time.Duration
	log     *slog.Logger
}

// NewSMTPMailer constructs an SMTPMailer. Host and Port (1..65535) must be configured explicitly
// before sending; NewSMTPMailer applies safe defaults for From and Timeout.
func NewSMTPMailer(cfg SMTPConfig) (*SMTPMailer, error) {
	host := strings.TrimSpace(cfg.Host)
	if host == "" || hasHeaderControlChars(host) {
		return nil, errors.New("auth: invalid SMTP host")
	}
	if cfg.Port < 1 || cfg.Port > 65535 {
		return nil, errors.New("auth: invalid SMTP port")
	}
	from := strings.TrimSpace(cfg.From)
	if from == "" {
		from = defaultSMTPFrom
	}
	if hasHeaderControlChars(from) || !strings.Contains(from, "@") {
		return nil, errors.New("auth: invalid SMTP from address")
	}
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = defaultSMTPTimeout
	}
	log := cfg.Log
	if log == nil {
		log = slog.Default()
	}
	return &SMTPMailer{
		host:    host,
		port:    cfg.Port,
		from:    from,
		timeout: timeout,
		log:     log,
	}, nil
}

// SendVerificationCode sends a plain-text 6-digit verification code email.
// Neither the OTP code nor recipient address is ever written to logs.
func (m *SMTPMailer) SendVerificationCode(ctx context.Context, toEmail, code string) error {
	to := strings.TrimSpace(toEmail)
	if to == "" || hasHeaderControlChars(to) || !strings.Contains(to, "@") {
		return ErrInvalidInput
	}
	if !isSixDigitCode(code) {
		return ErrInvalidInput
	}

	addr := net.JoinHostPort(m.host, strconv.Itoa(m.port))
	dialCtx, cancel := context.WithTimeout(ctx, m.timeout)
	defer cancel()

	var d net.Dialer
	conn, err := d.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "dial")
		return fmt.Errorf("auth: smtp dial failed: %w", err)
	}
	deadline := time.Now().Add(m.timeout)
	if dl, ok := dialCtx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = conn.SetDeadline(deadline)

	c, err := smtp.NewClient(conn, m.host)
	if err != nil {
		_ = conn.Close()
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "client")
		return fmt.Errorf("auth: smtp client failed: %w", err)
	}
	defer func() { _ = c.Close() }()

	if err := c.Mail(m.from); err != nil {
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "mail_from")
		return fmt.Errorf("auth: smtp MAIL FROM failed: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "rcpt_to")
		return fmt.Errorf("auth: smtp RCPT TO failed: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "data")
		return fmt.Errorf("auth: smtp DATA failed: %w", err)
	}

	msg := strings.Join([]string{
		"From: " + m.from,
		"To: " + to,
		"Subject: Your Serein verification code",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=UTF-8",
		"",
		"Your Serein verification code is: " + code,
		"",
		"This code expires in 10 minutes. If you did not request this, you can ignore this message.",
		"",
	}, "\r\n")

	if _, err := w.Write([]byte(msg)); err != nil {
		_ = w.Close()
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "write")
		return fmt.Errorf("auth: smtp write failed: %w", err)
	}
	if err := w.Close(); err != nil {
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "close_data")
		return fmt.Errorf("auth: smtp commit failed: %w", err)
	}
	if err := c.Quit(); err != nil {
		m.log.WarnContext(ctx, "smtp_send_failed", "stage", "quit")
		return fmt.Errorf("auth: smtp QUIT failed: %w", err)
	}
	return nil
}

func hasHeaderControlChars(s string) bool {
	return strings.ContainsAny(s, "\r\n\x00")
}

func isSixDigitCode(s string) bool {
	if len(s) != 6 {
		return false
	}
	for i := 0; i < 6; i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
