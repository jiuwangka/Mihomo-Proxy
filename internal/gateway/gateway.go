package gateway

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"sync"
	"time"
)

// Gateway accepts standard HTTP/HTTPS/SOCKS5/SOCKS4 proxy traffic on the proxy port (default 7890)
// and forwards it to Mihomo's internal mixed-port. Origin-form Web requests are rejected because
// the management UI and API live on their own dedicated port (default 17890).
type Gateway struct {
	listenAddr         string
	mihomoInternalHost string
	mihomoInternalPort int
	logger             *slog.Logger

	mu       sync.Mutex
	listener net.Listener
}

func New(listenAddr, mihomoHost string, mihomoPort int, logger *slog.Logger) *Gateway {
	if logger == nil {
		logger = slog.Default()
	}
	return &Gateway{
		listenAddr:         listenAddr,
		mihomoInternalHost: mihomoHost,
		mihomoInternalPort: mihomoPort,
		logger:             logger,
	}
}

func (g *Gateway) Start() (net.Addr, error) {
	ln, err := net.Listen("tcp", g.listenAddr)
	if err != nil {
		return nil, err
	}
	g.mu.Lock()
	g.listener = ln
	g.mu.Unlock()

	go g.acceptLoop(ln)
	return ln.Addr(), nil
}

func (g *Gateway) Shutdown(_ context.Context) error {
	g.mu.Lock()
	ln := g.listener
	g.mu.Unlock()
	if ln != nil {
		return ln.Close()
	}
	return nil
}

func (g *Gateway) acceptLoop(ln net.Listener) {
	for {
		conn, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			continue
		}
		go g.handleConn(conn)
	}
}

func (g *Gateway) handleConn(conn net.Conn) {
	br := bufio.NewReaderSize(conn, 8192)
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	first, err := br.Peek(1)
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	// SOCKS5 (0x05) or SOCKS4 (0x04) go straight to Mihomo's internal mixed-port.
	if first[0] == 0x05 || first[0] == 0x04 {
		g.forwardToMihomo(conn, br, nil)
		return
	}

	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	firstLine, err := br.ReadBytes('\n')
	if err != nil {
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})

	if isForwardProxyRequestLine(firstLine) {
		g.forwardToMihomo(conn, br, firstLine)
		return
	}

	// Non-proxy origin-form HTTP traffic does not belong on the proxy port.
	const msg = "This port serves HTTP/HTTPS/SOCKS proxy traffic only. Use the dedicated Web admin port (default 17890) for the management UI.\n"
	_, _ = fmt.Fprintf(conn, "HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(msg), msg)
	_ = conn.Close()
}

func (g *Gateway) forwardToMihomo(client net.Conn, br *bufio.Reader, prefix []byte) {
	targetAddr := net.JoinHostPort(g.mihomoInternalHost, fmt.Sprintf("%d", g.mihomoInternalPort))
	upstream, err := net.DialTimeout("tcp", targetAddr, 10*time.Second)
	if err != nil {
		g.logger.Debug("mihomo dial failed", "target", targetAddr, "error", err)
		if len(prefix) > 0 {
			_, _ = client.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		}
		_ = client.Close()
		return
	}
	if len(prefix) > 0 {
		if _, err := upstream.Write(prefix); err != nil {
			_ = upstream.Close()
			_ = client.Close()
			return
		}
	}
	pipeBoth(client, br, upstream)
}

func pipeBoth(client net.Conn, clientReader io.Reader, upstream net.Conn) {
	defer client.Close()
	defer upstream.Close()

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, clientReader)
		if tc, ok := upstream.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tc, ok := client.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
	}()
	wg.Wait()
}

// isForwardProxyRequestLine returns true for HTTPS CONNECT and absolute-URI HTTP proxy requests.
func isForwardProxyRequestLine(line []byte) bool {
	text := strings.TrimSpace(string(line))
	parts := strings.SplitN(text, " ", 3)
	if len(parts) < 2 {
		return false
	}
	method := strings.ToUpper(parts[0])
	target := strings.ToLower(parts[1])
	return method == "CONNECT" || strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://")
}
