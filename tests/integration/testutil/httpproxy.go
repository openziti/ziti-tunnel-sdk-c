/*
Copyright NetFoundry Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package testutil

import (
	"bufio"
	"encoding/base64"
	"errors"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/require"
)

// HttpProxy is an HTTP CONNECT proxy that records the username sent with every CONNECT.
type HttpProxy struct {
	Addr          string
	requiredLogin string
	listener      net.Listener
	t             *testing.T
	serving       sync.WaitGroup
	mu            sync.Mutex
	users         []string
	clients       map[net.Conn]struct{}
	closed        bool
}

// StartHttpProxy starts a proxy that relays every client, with or without a login.
func StartHttpProxy(t *testing.T) *HttpProxy {
	t.Helper()
	return startHttpProxy(t, "")
}

// StartHttpProxyRequiringLogin starts a proxy that relays only the clients sending requiredLogin ("user:password") as a Basic
// login, and answers 407 to the rest.
func StartHttpProxyRequiringLogin(t *testing.T, requiredLogin string) *HttpProxy {
	t.Helper()
	return startHttpProxy(t, requiredLogin)
}

func startHttpProxy(t *testing.T, requiredLogin string) *HttpProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err, "listen tcp for http proxy")
	proxy := &HttpProxy{
		Addr:          listener.Addr().String(),
		requiredLogin: requiredLogin,
		listener:      listener,
		t:             t,
		clients:       map[net.Conn]struct{}{},
	}
	proxy.serving.Add(1)
	go proxy.acceptLoop()
	t.Cleanup(proxy.closeAndWait)
	return proxy
}

// Url is the proxy URL with no login, the form SetProxy saves.
func (p *HttpProxy) Url() string {
	return "http://" + p.Addr
}

// Usernames lists the username of every CONNECT so far, in arrival order, empty for a CONNECT with no login.
func (p *HttpProxy) Usernames() []string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]string(nil), p.users...)
}

// SetRequiredLogin makes the proxy answer 407 from the next CONNECT on unless it sends requiredLogin ("user:password").
func (p *HttpProxy) SetRequiredLogin(requiredLogin string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.requiredLogin = requiredLogin
}

// DropClients closes every relayed connection, as a proxy restart does, and keeps listening.
func (p *HttpProxy) DropClients() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for client := range p.clients {
		p.logUnlessClosed("close client "+client.RemoteAddr().String(), client.Close())
	}
}

func (p *HttpProxy) StopListeningAndDropClients() {
	require.NoError(p.t, p.listener.Close(), "close http proxy listener %s", p.Addr)
	p.DropClients()
	p.serving.Wait()
}

func (p *HttpProxy) ListenAgain() {
	listener, err := net.Listen("tcp", p.Addr)
	require.NoError(p.t, err, "listen tcp again for http proxy %s", p.Addr)
	p.listener = listener
	p.serving.Add(1)
	go p.acceptLoop()
}

func (p *HttpProxy) closeAndWait() {
	p.mu.Lock()
	p.closed = true
	p.mu.Unlock()
	p.StopListeningAndDropClients()
}

// logUnlessClosed logs err, except the one a close causes by closing a connection under a read or write.
func (p *HttpProxy) logUnlessClosed(action string, err error) {
	if err != nil && !errors.Is(err, net.ErrClosed) {
		p.t.Logf("http proxy %s: %s: %v", p.Addr, action, err)
	}
}

func (p *HttpProxy) acceptLoop() {
	defer p.serving.Done()
	for {
		conn, err := p.listener.Accept()
		if err != nil {
			p.logUnlessClosed("accept", err)
			return
		}
		p.mu.Lock()
		if p.closed {
			p.mu.Unlock()
			p.logUnlessClosed("close client accepted while closing", conn.Close())
			return
		}
		p.clients[conn] = struct{}{}
		p.serving.Add(1)
		p.mu.Unlock()
		go p.serve(conn)
	}
}

func (p *HttpProxy) serve(client net.Conn) {
	defer p.serving.Done()
	defer func() {
		p.mu.Lock()
		delete(p.clients, client)
		p.mu.Unlock()
		p.logUnlessClosed("close client", client.Close())
	}()
	reader := bufio.NewReader(client)
	request, err := http.ReadRequest(reader)
	if err != nil {
		p.logUnlessClosed("read request", err)
		return
	}
	if request.Method != http.MethodConnect {
		p.t.Logf("http proxy %s: refused %s %s: only CONNECT is relayed", p.Addr, request.Method, request.Host)
		return
	}
	sentLogin := ""
	if encoded, isBasic := strings.CutPrefix(request.Header.Get("Proxy-Authorization"), "Basic "); isBasic {
		decoded, decodeErr := base64.StdEncoding.DecodeString(encoded)
		p.logUnlessClosed("decode Proxy-Authorization", decodeErr)
		sentLogin = string(decoded)
	}
	sentUser, _, _ := strings.Cut(sentLogin, ":")
	p.mu.Lock()
	p.users = append(p.users, sentUser)
	requiredLogin := p.requiredLogin
	p.mu.Unlock()
	if requiredLogin != "" && sentLogin != requiredLogin {
		_, err = io.WriteString(client, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
		p.logUnlessClosed("write 407", err)
		return
	}

	upstream, err := net.Dial("tcp", request.Host)
	if err != nil {
		p.logUnlessClosed("dial "+request.Host, err)
		_, err = io.WriteString(client, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		p.logUnlessClosed("write 502", err)
		return
	}
	defer func() { p.logUnlessClosed("close upstream "+request.Host, upstream.Close()) }()
	_, err = io.WriteString(client, "HTTP/1.1 200 Connection established\r\n\r\n")
	if err != nil {
		p.logUnlessClosed("write 200", err)
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		_, copyErr := io.Copy(upstream, reader)
		p.logUnlessClosed("relay to "+request.Host, copyErr)
		done <- struct{}{}
	}()
	go func() {
		_, copyErr := io.Copy(client, upstream)
		p.logUnlessClosed("relay from "+request.Host, copyErr)
		done <- struct{}{}
	}()
	<-done
	p.logUnlessClosed("close client", client.Close())
	p.logUnlessClosed("close upstream "+request.Host, upstream.Close())
	<-done
}
