package auth

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestSMTPMailerSendAndNoSecretInLogs(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	defer ln.Close()

	var receivedData bytes.Buffer
	var gotMailFrom, gotRcptTo string
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		_, _ = conn.Write([]byte("220 localhost ESMTP\r\n"))
		inData := false
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			if inData {
				if line == ".\r\n" {
					inData = false
					_, _ = conn.Write([]byte("250 OK\r\n"))
					continue
				}
				receivedData.WriteString(line)
				continue
			}
			upper := strings.ToUpper(line)
			switch {
			case strings.HasPrefix(upper, "EHLO"), strings.HasPrefix(upper, "HELO"):
				_, _ = conn.Write([]byte("250-localhost\r\n250 OK\r\n"))
			case strings.HasPrefix(upper, "MAIL FROM:"):
				gotMailFrom = strings.TrimSpace(line[len("MAIL FROM:"):])
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case strings.HasPrefix(upper, "RCPT TO:"):
				gotRcptTo = strings.TrimSpace(line[len("RCPT TO:"):])
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case strings.HasPrefix(upper, "DATA"):
				inData = true
				_, _ = conn.Write([]byte("354 End data with <CR><LF>.<CR><LF>\r\n"))
			case strings.HasPrefix(upper, "QUIT"):
				_, _ = conn.Write([]byte("221 Bye\r\n"))
				return
			default:
				_, _ = conn.Write([]byte("250 OK\r\n"))
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)

	var logBuf bytes.Buffer
	m, err := NewSMTPMailer(SMTPConfig{
		Host: host,
		Port: port,
		From: "no-reply@serein.local",
		Log:  slog.New(slog.NewJSONHandler(&logBuf, nil)),
	})
	if err != nil {
		t.Fatalf("NewSMTPMailer: %v", err)
	}

	const otp = "482913"
	if err := m.SendVerificationCode(context.Background(), "alice@example.com", otp); err != nil {
		t.Fatalf("SendVerificationCode: %v", err)
	}
	<-done

	if !strings.Contains(gotMailFrom, "no-reply@serein.local") {
		t.Errorf("MAIL FROM = %q", gotMailFrom)
	}
	if !strings.Contains(gotRcptTo, "alice@example.com") {
		t.Errorf("RCPT TO = %q", gotRcptTo)
	}
	if !strings.Contains(receivedData.String(), otp) {
		t.Errorf("email body did not contain OTP: %q", receivedData.String())
	}
	if strings.Contains(logBuf.String(), otp) {
		t.Errorf("SMTP logs leaked OTP: %s", logBuf.String())
	}
}

func TestSMTPMailerRejectsHeaderInjectionAndLogsNoOTPOnFailure(t *testing.T) {
	var logBuf bytes.Buffer
	m, err := NewSMTPMailer(SMTPConfig{
		Host:    "127.0.0.1",
		Port:    1, // closed port -> dial failure
		Timeout: 200 * time.Millisecond,
		Log:     slog.New(slog.NewJSONHandler(&logBuf, nil)),
	})
	if err != nil {
		t.Fatalf("NewSMTPMailer: %v", err)
	}

	// Header injection attempts must be rejected before dialing.
	for _, badEmail := range []string{
		"alice@example.com\r\nBcc: evil@example.com",
		"alice@example.com\nX-Injected: 1",
		"notanemail",
		"",
	} {
		if err := m.SendVerificationCode(context.Background(), badEmail, "123456"); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("badEmail %q: got %v, want ErrInvalidInput", badEmail, err)
		}
	}

	// Invalid OTP formats rejected.
	for _, badCode := range []string{"", "12345", "1234567", "12345a"} {
		if err := m.SendVerificationCode(context.Background(), "alice@example.com", badCode); !errors.Is(err, ErrInvalidInput) {
			t.Errorf("badCode %q: got %v, want ErrInvalidInput", badCode, err)
		}
	}

	// On dial failure, neither OTP nor recipient email appears in logs.
	const secretOTP = "918273"
	if err := m.SendVerificationCode(context.Background(), "secret-user@example.com", secretOTP); err == nil {
		t.Fatal("expected dial failure on port 1")
	}
	for _, forbidden := range []string{secretOTP, "secret-user@example.com"} {
		if strings.Contains(logBuf.String(), forbidden) {
			t.Errorf("failure log leaked %q: %s", forbidden, logBuf.String())
		}
	}
}
