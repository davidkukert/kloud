package mailer

import (
	"bufio"
	"context"
	"net"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

func TestSMTPSenderSTARTTLSFailsClosed(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()

	var sawAuthOrMail atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		_, _ = conn.Write([]byte("220 mock.local ESMTP ready\r\n"))
		sc := bufio.NewScanner(conn)
		for sc.Scan() {
			line := strings.ToUpper(strings.TrimSpace(sc.Text()))
			switch {
			case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
				_, _ = conn.Write([]byte("250-mock.local\r\n250 AUTH PLAIN\r\n"))
			case strings.HasPrefix(line, "AUTH"), strings.HasPrefix(line, "MAIL FROM"):
				sawAuthOrMail.Store(true)
				_, _ = conn.Write([]byte("250 OK\r\n"))
			case strings.HasPrefix(line, "QUIT"):
				_, _ = conn.Write([]byte("221 bye\r\n"))
				return
			default:
				_, _ = conn.Write([]byte("250 OK\r\n"))
			}
		}
	}()

	host, portStr, _ := net.SplitHostPort(ln.Addr().String())
	port, _ := strconv.Atoi(portStr)
	sender := NewSMTPSender("Kloud <no-reply@kloud.local>", host, port, "user", "secret", "starttls")
	err = sender.Send(context.Background(), Message{
		To:      "dest@example.com",
		Subject: "Teste",
		Text:    "Corpo",
	})
	<-done
	if err == nil {
		t.Fatal("expected SMTPSender.Send with starttls to fail when server lacks STARTTLS")
	}
	if sawAuthOrMail.Load() {
		t.Fatal("SMTPSender sent AUTH or MAIL FROM despite missing STARTTLS")
	}
}

func TestBuildMIMEMessageNoDoubleCR(t *testing.T) {
	raw := string(buildMIMEMessage("Kloud <no-reply@kloud.local>", "dest@example.com", "Assunto", "linha1\r\nlinha2\nlinha3", "<p>ola\r\nmundo</p>"))
	if strings.Contains(raw, "\r\r\n") {
		t.Fatalf("MIME message contains double CR (\\r\\r\\n): %q", raw)
	}
	if !strings.Contains(raw, "linha1\r\nlinha2\r\nlinha3") {
		t.Fatalf("expected normalized CRLF line endings in text body: %q", raw)
	}
}
