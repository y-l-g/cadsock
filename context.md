# Project Code Context

## `cadsock/go.mod`

```go
module github.com/y-l-g/cadsock

go 1.25.0

require (
	github.com/gorilla/websocket v1.5.3
	github.com/redis/go-redis/v9 v9.5.3
	go.uber.org/zap v1.27.0
)

require (
	github.com/cespare/xxhash/v2 v2.2.0 // indirect
	github.com/dgryski/go-rendezvous v0.0.0-20200823014737-9f7001d12a5f // indirect
	go.uber.org/multierr v1.10.0 // indirect
)
```

---

## `cadsock/handler.go`

```go
package cadsock

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/caddyconfig/caddyfile"
	"github.com/caddyserver/caddy/v2/caddyconfig/httpcaddyfile"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

func init() {
	caddy.RegisterModule(GoHandler{})
	httpcaddyfile.RegisterHandlerDirective("go_handler", parseGoHandler)
}

type GoHandler struct {
	Driver          string   `json:"driver,omitempty"`
	RedisAddress    string   `json:"redis_address,omitempty"`
	AuthEndpoint    string   `json:"auth_endpoint,omitempty"`
	BroadcastSecret string   `json:"broadcast_secret,omitempty"`
	AllowedOrigins  []string `json:"allowed_origins,omitempty"`
	hub             *Hub
	log             *zap.Logger
	httpClient      *http.Client
	ctx             context.Context
	cancel          context.CancelFunc
	upgrader        websocket.Upgrader
}

func (GoHandler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.go_handler",
		New: func() caddy.Module { return new(GoHandler) },
	}
}

func (h *GoHandler) Provision(ctx caddy.Context) error {
	h.log = ctx.Logger(h)
	h.httpClient = &http.Client{}
	h.ctx, h.cancel = context.WithCancel(ctx)

	if err := h.validateAuthEndpoint(); err != nil {
		return err
	}
	if h.BroadcastSecret == "" {
		return errors.New("broadcast_secret is required and cannot be empty")
	}

	h.upgrader = websocket.Upgrader{
		ReadBufferSize:  1024,
		WriteBufferSize: 1024,
		CheckOrigin: func(r *http.Request) bool {
			origin := r.Header.Get("Origin")
			if origin == "" {
				return true
			}
			if len(h.AllowedOrigins) == 0 {
				u, err := url.Parse(origin)
				if err != nil {
					return false
				}
				return u.Host == r.Host
			}
			for _, allowedOrigin := range h.AllowedOrigins {
				if allowedOrigin == origin {
					return true
				}
			}
			h.log.Warn("websocket origin not allowed", zap.String("origin", origin))
			return false
		},
	}

	var broker Broker
	switch h.Driver {
	case "redis":
		h.log.Info("using redis broker", zap.String("address", h.RedisAddress))
		broker = NewRedisBroker(h.RedisAddress)
	default:
		h.log.Info("using in-memory broker")
		broker = NewMemoryBroker()
	}

	h.hub = NewHub(broker, h.log.Named("hub"), h.ctx)
	go h.hub.Run()

	return nil
}

func (h *GoHandler) Cleanup() error {
	h.log.Info("cleaning up handler resources")
	h.hub.Shutdown()
	h.cancel()
	return nil
}

func (h *GoHandler) UnmarshalCaddyfile(d *caddyfile.Dispenser) error {
	h.Driver = "memory"
	h.AuthEndpoint = "http://localhost:8080/auth.php"

	for d.Next() {
		if d.NextArg() {
			return d.ArgErr()
		}
		for d.NextBlock(0) {
			switch d.Val() {
			case "driver":
				if !d.NextArg() {
					return d.ArgErr()
				}
				h.Driver = d.Val()
			case "redis_address":
				if !d.NextArg() {
					return d.ArgErr()
				}
				h.RedisAddress = d.Val()
			case "auth_endpoint":
				if !d.NextArg() {
					return d.ArgErr()
				}
				h.AuthEndpoint = d.Val()
			case "broadcast_secret":
				if !d.NextArg() {
					return d.ArgErr()
				}
				h.BroadcastSecret = d.Val()
			case "allowed_origins":
				h.AllowedOrigins = d.RemainingArgs()
				if len(h.AllowedOrigins) == 0 {
					return d.ArgErr()
				}
			}
		}
	}
	return nil
}

func parseGoHandler(h httpcaddyfile.Helper) (caddyhttp.MiddlewareHandler, error) {
	var handler GoHandler
	err := handler.UnmarshalCaddyfile(h.Dispenser)
	return &handler, err
}

func (h *GoHandler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	switch r.URL.Path {
	case "/ws":
		return h.serveWs(w, r)
	case "/internal/broadcast":
		return h.serveBroadcast(w, r)
	default:
		return next.ServeHTTP(w, r)
	}
}

func (h *GoHandler) serveBroadcast(w http.ResponseWriter, r *http.Request) error {
	if h.BroadcastSecret != "" {
		headerSecret := r.Header.Get("X-Broadcast-Secret")
		if subtle.ConstantTimeCompare([]byte(h.BroadcastSecret), []byte(headerSecret)) != 1 {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return errors.New("invalid broadcast secret")
		}
	}

	if r.Method != http.MethodPost {
		http.Error(w, "Method Not Allowed", http.StatusMethodNotAllowed)
		return errors.New("method not allowed")
	}
	if err := r.ParseForm(); err != nil {
		http.Error(w, "Bad Request", http.StatusBadRequest)
		return err
	}
	channel := r.FormValue("channel")
	message := r.FormValue("message")

	if channel == "" || message == "" {
		http.Error(w, "Missing channel or message", http.StatusBadRequest)
		return errors.New("missing channel or message")
	}

	if h.hub == nil || h.hub.broker == nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return errors.New("hub or broker not initialized")
	}

	err := h.hub.broker.Publish(r.Context(), channel, []byte(message))
	if err != nil {
		h.log.Error("error publishing message", zap.Error(err))
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return err
	}

	w.WriteHeader(http.StatusAccepted)
	return nil
}

func (h *GoHandler) serveWs(w http.ResponseWriter, r *http.Request) error {
	authReq, err := http.NewRequestWithContext(r.Context(), http.MethodGet, h.AuthEndpoint, nil)
	if err != nil {
		http.Error(w, "Internal Server Error", http.StatusInternalServerError)
		return err
	}

	headersToForward := []string{
		"Authorization",
		"Cookie",
		"User-Agent",
		"X-Forwarded-For",
		"X-Real-IP",
	}
	for _, headerName := range headersToForward {
		if headerValue := r.Header.Get(headerName); headerValue != "" {
			authReq.Header.Set(headerName, headerValue)
		}
	}

	resp, err := h.httpClient.Do(authReq)
	if err != nil {
		http.Error(w, "Bad Gateway", http.StatusBadGateway)
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return errors.New("authentication failed")
	}

	var authResponse struct {
		ID string `json:"id"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&authResponse); err != nil || authResponse.ID == "" {
		http.Error(w, "Invalid auth response", http.StatusInternalServerError)
		return errors.New("invalid auth response")
	}

	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return err
	}

	client := &Client{hub: h.hub, conn: conn, send: make(chan []byte, 256), UserID: authResponse.ID}
	h.hub.register <- client

	go client.writePump()
	client.readPump()

	return nil
}

func (h *GoHandler) validateAuthEndpoint() error {
	if h.AuthEndpoint == "" {
		return errors.New("auth_endpoint cannot be empty")
	}

	parsedURL, err := url.Parse(h.AuthEndpoint)
	if err != nil {
		return fmt.Errorf("invalid auth_endpoint URL: %w", err)
	}

	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return fmt.Errorf("auth_endpoint must use http or https scheme, got: %s", parsedURL.Scheme)
	}

	host := parsedURL.Hostname()
	if host == "localhost" || host == "127.0.0.1" {
		return nil
	}

	ips, err := net.LookupIP(host)
	if err != nil {
		return fmt.Errorf("failed to lookup IP for auth_endpoint host %s: %w", host, err)
	}

	for _, ip := range ips {
		if ip.IsPrivate() {
			return fmt.Errorf("auth_endpoint resolves to a private IP address: %s", ip.String())
		}
	}

	return nil
}

var (
	_ caddy.Module                = (*GoHandler)(nil)
	_ caddyhttp.MiddlewareHandler = (*GoHandler)(nil)
	_ caddy.Provisioner           = (*GoHandler)(nil)
	_ caddy.CleanerUpper          = (*GoHandler)(nil)
	_ caddyfile.Unmarshaler       = (*GoHandler)(nil)
)
```

---

## `cadsock/hub.go`

```go
package cadsock

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/gorilla/websocket"
	"github.com/redis/go-redis/v9"
	"go.uber.org/zap"
)

const (
	writeWait      = 10 * time.Second
	pongWait       = 60 * time.Second
	pingPeriod     = (pongWait * 9) / 10
	maxMessageSize = 512
)

const (
	ActionSubscribe   = "subscribe"
	ActionUnsubscribe = "unsubscribe"
)

const (
	TypeMessage      = "message"
	TypeSubscribed   = "subscribed"
	TypeUnsubscribed = "unsubscribed"
	TypeError        = "error"
)

type WebsocketConnection interface {
	SetReadLimit(limit int64)
	SetReadDeadline(t time.Time) error
	SetPongHandler(h func(appData string) error)
	ReadMessage() (messageType int, p []byte, err error)
	SetWriteDeadline(t time.Time) error
	WriteMessage(messageType int, data []byte) error
	Close() error
}

type ClientProtocolMessage struct {
	Action  string `json:"action"`
	Channel string `json:"channel"`
}

type ServerProtocolMessage struct {
	Type    string          `json:"type"`
	Channel string          `json:"channel,omitempty"`
	Payload json.RawMessage `json:"payload,omitempty"`
	Error   string          `json:"error,omitempty"`
}

type Client struct {
	hub    *Hub
	conn   WebsocketConnection
	send   chan []byte
	UserID string
}

func (c *Client) sendErrorMessage(errMsg string) {
	msg, err := json.Marshal(ServerProtocolMessage{
		Type:  TypeError,
		Error: errMsg,
	})
	if err != nil {
		c.hub.log.Error("failed to marshal error message", zap.Error(err))
		return
	}
	select {
	case c.send <- msg:
	default:
		c.hub.log.Warn("client send buffer full, could not send error message", zap.String("user_id", c.UserID))
	}
}

func (c *Client) readPump() {
	defer func() {
		c.hub.unregister <- c
		c.conn.Close()
	}()
	c.conn.SetReadLimit(maxMessageSize)
	c.conn.SetReadDeadline(time.Now().Add(pongWait))
	c.conn.SetPongHandler(func(string) error { c.conn.SetReadDeadline(time.Now().Add(pongWait)); return nil })
	for {
		_, message, err := c.conn.ReadMessage()
		if err != nil {
			if websocket.IsUnexpectedCloseError(err, websocket.CloseGoingAway, websocket.CloseAbnormalClosure) {
				c.hub.log.Debug("websocket closed unexpectedly", zap.Error(err))
			}
			break
		}
		var msg ClientProtocolMessage
		if err := json.Unmarshal(message, &msg); err != nil {
			c.hub.log.Warn("could not decode client message", zap.Error(err))
			c.sendErrorMessage("invalid JSON message")
			continue
		}

		if msg.Channel == "" {
			c.sendErrorMessage("channel must be specified")
			continue
		}

		switch msg.Action {
		case ActionSubscribe:
			c.hub.subscribe <- subscription{client: c, channel: msg.Channel}
		case ActionUnsubscribe:
			c.hub.unsubscribe <- subscription{client: c, channel: msg.Channel}
		default:
			c.hub.log.Warn("unknown client action", zap.String("action", msg.Action))
			c.sendErrorMessage(fmt.Sprintf("unknown action: %s", msg.Action))
		}
	}
}

func (c *Client) writePump() {
	ticker := time.NewTicker(pingPeriod)
	defer func() {
		ticker.Stop()
		c.conn.Close()
	}()
	for {
		select {
		case message, ok := <-c.send:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if !ok {
				c.conn.WriteMessage(websocket.CloseMessage, []byte{})
				return
			}
			c.conn.WriteMessage(websocket.TextMessage, message)
		case <-ticker.C:
			c.conn.SetWriteDeadline(time.Now().Add(writeWait))
			if err := c.conn.WriteMessage(websocket.PingMessage, nil); err != nil {
				return
			}
		}
	}
}

type Broker interface {
	Publish(ctx context.Context, channel string, message []byte) error
	Subscribe(ctx context.Context) (<-chan *BrokerMessage, error)
	Close() error
}

type BrokerMessage struct {
	Channel string
	Payload []byte
}

type MemoryBroker struct {
	broadcast chan *BrokerMessage
}

func NewMemoryBroker() *MemoryBroker {
	return &MemoryBroker{
		broadcast: make(chan *BrokerMessage, 256),
	}
}

func (b *MemoryBroker) Publish(ctx context.Context, channel string, message []byte) error {
	select {
	case b.broadcast <- &BrokerMessage{Channel: channel, Payload: message}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	default:
		return errors.New("memory broker channel is full")
	}
}

func (b *MemoryBroker) Subscribe(ctx context.Context) (<-chan *BrokerMessage, error) {
	return b.broadcast, nil
}

func (b *MemoryBroker) Close() error {
	close(b.broadcast)
	return nil
}

type RedisBroker struct {
	client *redis.Client
}

func NewRedisBroker(address string) *RedisBroker {
	if address == "" {
		address = "localhost:6379"
	}
	return &RedisBroker{
		client: redis.NewClient(&redis.Options{Addr: address}),
	}
}

func (b *RedisBroker) Publish(ctx context.Context, channel string, message []byte) error {
	return b.client.Publish(ctx, "realtime:"+channel, message).Err()
}

func (b *RedisBroker) Subscribe(ctx context.Context) (<-chan *BrokerMessage, error) {
	pubsub := b.client.PSubscribe(ctx, "realtime:*")
	if _, err := pubsub.Receive(ctx); err != nil {
		return nil, err
	}

	ch := make(chan *BrokerMessage, 256)
	go func() {
		defer close(ch)
		defer pubsub.Close()
		for {
			msg, err := pubsub.ReceiveMessage(ctx)
			if err != nil {
				return
			}
			select {
			case ch <- &BrokerMessage{
				Channel: strings.TrimPrefix(msg.Channel, "realtime:"),
				Payload: []byte(msg.Payload),
			}:
			case <-ctx.Done():
				return
			}
		}
	}()
	return ch, nil
}

func (b *RedisBroker) Close() error {
	return b.client.Close()
}

type Hub struct {
	broker      Broker
	channels    map[string]map[*Client]bool
	clients     map[*Client]map[string]bool
	register    chan *Client
	unregister  chan *Client
	subscribe   chan subscription
	unsubscribe chan subscription
	shutdown    chan struct{}
	log         *zap.Logger
	ctx         context.Context
}

type subscription struct {
	client  *Client
	channel string
}

func NewHub(broker Broker, log *zap.Logger, ctx context.Context) *Hub {
	return &Hub{
		broker:      broker,
		register:    make(chan *Client),
		unregister:  make(chan *Client),
		subscribe:   make(chan subscription),
		unsubscribe: make(chan subscription),
		channels:    make(map[string]map[*Client]bool),
		clients:     make(map[*Client]map[string]bool),
		shutdown:    make(chan struct{}),
		log:         log,
		ctx:         ctx,
	}
}

func (h *Hub) Shutdown() {
	close(h.shutdown)
}

func (h *Hub) Run() {
	defer func() {
		h.broker.Close()
		for client := range h.clients {
			close(client.send)
		}
		h.log.Info("hub shutdown complete")
	}()

	var brokerCh <-chan *BrokerMessage
	var reconnectTimer *time.Timer
	nextBackoff := 1 * time.Second
	const maxBackoff = 30 * time.Second

	for {
		if brokerCh == nil && reconnectTimer == nil {
			var err error
			brokerCh, err = h.broker.Subscribe(h.ctx)
			if err != nil {
				h.log.Error("failed to subscribe to broker, retrying",
					zap.Duration("retry_in", nextBackoff),
					zap.Error(err),
				)
				reconnectTimer = time.NewTimer(nextBackoff)
				nextBackoff *= 2
				if nextBackoff > maxBackoff {
					nextBackoff = maxBackoff
				}
			} else {
				h.log.Info("successfully subscribed to broker")
				nextBackoff = 1 * time.Second
			}
		}

		select {
		case client := <-h.register:
			h.clients[client] = make(map[string]bool)

		case client := <-h.unregister:
			if channels, ok := h.clients[client]; ok {
				for channel := range channels {
					if clientsInChannel, ok := h.channels[channel]; ok {
						delete(clientsInChannel, client)
						if len(clientsInChannel) == 0 {
							delete(h.channels, channel)
						}
					}
				}
				delete(h.clients, client)
			}
			close(client.send)

		case sub := <-h.subscribe:
			if _, ok := h.channels[sub.channel]; !ok {
				h.channels[sub.channel] = make(map[*Client]bool)
			}
			h.channels[sub.channel][sub.client] = true
			h.clients[sub.client][sub.channel] = true
			h.log.Info("client subscribed",
				zap.String("user_id", sub.client.UserID),
				zap.String("channel", sub.channel),
			)
			response, _ := json.Marshal(ServerProtocolMessage{Type: TypeSubscribed, Channel: sub.channel})
			sub.client.send <- response

		case sub := <-h.unsubscribe:
			if clients, ok := h.channels[sub.channel]; ok {
				delete(clients, sub.client)
				if len(clients) == 0 {
					delete(h.channels, sub.channel)
				}
			}
			if channels, ok := h.clients[sub.client]; ok {
				delete(channels, sub.channel)
			}
			h.log.Info("client unsubscribed",
				zap.String("user_id", sub.client.UserID),
				zap.String("channel", sub.channel),
			)
			response, _ := json.Marshal(ServerProtocolMessage{Type: TypeUnsubscribed, Channel: sub.channel})
			sub.client.send <- response

		case msg, ok := <-brokerCh:
			if !ok {
				h.log.Warn("broker channel closed, attempting to reconnect")
				brokerCh = nil
				continue
			}
			wrappedMsg, err := json.Marshal(ServerProtocolMessage{
				Type:    TypeMessage,
				Channel: msg.Channel,
				Payload: msg.Payload,
			})
			if err != nil {
				h.log.Error("failed to marshal broadcast message", zap.Error(err))
				continue
			}
			if clients, ok := h.channels[msg.Channel]; ok {
				for client := range clients {
					select {
					case client.send <- wrappedMsg:
					default:
						h.log.Warn("client send buffer full, disconnecting",
							zap.String("user_id", client.UserID),
							zap.String("channel", msg.Channel),
						)
						close(client.send)
						delete(clients, client)
					}
				}
			}

		case <-h.ctx.Done():
			h.log.Info("hub context cancelled, shutting down")
			return

		case <-h.shutdown:
			h.log.Info("hub received shutdown signal, shutting down")
			return

		case <-func() <-chan time.Time {
			if reconnectTimer == nil {
				return nil
			}
			return reconnectTimer.C
		}():
			reconnectTimer = nil
		}
	}
}
```

---

## `cadsock/hub_test.go`

```go
package cadsock

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"go.uber.org/zap"
)

type mockConn struct {
	mu          sync.Mutex
	closed      bool
	writtenData chan []byte
	readData    chan []byte
}

func newMockConn() *mockConn {
	return &mockConn{
		writtenData: make(chan []byte, 10),
		readData:    make(chan []byte, 10),
	}
}

func (c *mockConn) SetReadLimit(limit int64)                   {}
func (c *mockConn) SetReadDeadline(t time.Time) error          { return nil }
func (c *mockConn) SetPongHandler(h func(appData string) error) {}

func (c *mockConn) ReadMessage() (int, []byte, error) {
	msg, ok := <-c.readData
	if !ok {
		return 0, nil, &websocket.CloseError{Code: websocket.CloseNormalClosure, Text: "connection closed"}
	}
	return websocket.TextMessage, msg, nil
}

func (c *mockConn) SetWriteDeadline(t time.Time) error { return nil }

func (c *mockConn) WriteMessage(messageType int, data []byte) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return errors.New("mock connection is closed")
	}
	select {
	case c.writtenData <- data:
	default:
	}
	return nil
}

func (c *mockConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.closed {
		c.closed = true
		close(c.readData)
		close(c.writtenData)
	}
	return nil
}

func newTestHub(broker Broker) *Hub {
	logger, _ := zap.NewDevelopment()
	hub := NewHub(broker, logger, context.Background())
	go hub.Run()
	return hub
}

func TestHubRegistration(t *testing.T) {
	broker := NewMemoryBroker()
	hub := newTestHub(broker)
	defer hub.Shutdown()

	client := &Client{hub: hub, send: make(chan []byte, 1), UserID: "user-1"}

	hub.register <- client

	time.Sleep(10 * time.Millisecond)

	if _, ok := hub.clients[client]; !ok {
		t.Fatal("client should be registered in the hub")
	}

	hub.unregister <- client
	time.Sleep(10 * time.Millisecond)

	if _, ok := hub.clients[client]; ok {
		t.Fatal("client should be unregistered from the hub")
	}
}

func TestHubSubscription(t *testing.T) {
	broker := NewMemoryBroker()
	hub := newTestHub(broker)
	defer hub.Shutdown()

	client := &Client{hub: hub, send: make(chan []byte, 1), UserID: "user-1"}
	hub.register <- client

	sub := subscription{client: client, channel: "news"}
	hub.subscribe <- sub

	time.Sleep(10 * time.Millisecond)

	if _, ok := hub.channels["news"]; !ok {
		t.Fatal("channel 'news' should exist")
	}
	if _, ok := hub.channels["news"][client]; !ok {
		t.Fatal("client should be subscribed to channel 'news'")
	}
	if _, ok := hub.clients[client]["news"]; !ok {
		t.Fatal("channel 'news' should be associated with the client")
	}

	select {
	case msgBytes := <-client.send:
		var msg ServerProtocolMessage
		if err := json.Unmarshal(msgBytes, &msg); err != nil {
			t.Fatalf("failed to unmarshal confirmation message: %v", err)
		}
		if msg.Type != TypeSubscribed || msg.Channel != "news" {
			t.Fatalf("unexpected subscription confirmation message: got %+v", msg)
		}
	case <-time.After(50 * time.Millisecond):
		t.Fatal("timed out waiting for subscription confirmation")
	}
}

func TestHubUnsubscription(t *testing.T) {
	broker := NewMemoryBroker()
	hub := newTestHub(broker)
	defer hub.Shutdown()

	client := &Client{hub: hub, send: make(chan []byte, 1), UserID: "user-1"}
	hub.register <- client

	sub := subscription{client: client, channel: "news"}
	hub.subscribe <- sub
	time.Sleep(10 * time.Millisecond)

	<-client.send

	unsub := subscription{client: client, channel: "news"}
	hub.unsubscribe <- unsub
	time.Sleep(10 * time.Millisecond)

	if len(hub.channels["news"]) != 0 {
		t.Fatal("client should be removed from channel 'news'")
	}
	if len(hub.clients[client]) != 0 {
		t.Fatal("channel 'news' should be removed from client's subscriptions")
	}
}

func TestHubBroadcast(t *testing.T) {
	broker := NewMemoryBroker()
	hub := newTestHub(broker)
	defer hub.Shutdown()

	client1 := &Client{hub: hub, send: make(chan []byte, 1), UserID: "user-1"}
	client2 := &Client{hub: hub, send: make(chan []byte, 1), UserID: "user-2"}
	client3 := &Client{hub: hub, send: make(chan []byte, 1), UserID: "user-3"}

	hub.register <- client1
	hub.register <- client2
	hub.register <- client3
	time.Sleep(10 * time.Millisecond)

	hub.subscribe <- subscription{client: client1, channel: "news"}
	hub.subscribe <- subscription{client: client2, channel: "news"}
	hub.subscribe <- subscription{client: client3, channel: "sports"}
	time.Sleep(20 * time.Millisecond)

	for len(client1.send) > 0 {
		<-client1.send
	}
	for len(client2.send) > 0 {
		<-client2.send
	}
	for len(client3.send) > 0 {
		<-client3.send
	}

	messagePayload := `{"title":"breaking news"}`
	err := broker.Publish(context.Background(), "news", []byte(messagePayload))
	if err != nil {
		t.Fatalf("failed to publish message: %v", err)
	}

	checkMessage := func(c *Client, t *testing.T) {
		select {
		case msgBytes := <-c.send:
			var msg ServerProtocolMessage
			if err := json.Unmarshal(msgBytes, &msg); err != nil {
				t.Fatalf("failed to unmarshal broadcast message: %v", err)
			}
			if msg.Type != TypeMessage || msg.Channel != "news" {
				t.Errorf("unexpected message type or channel: %+v", msg)
			}
			if string(msg.Payload) != messagePayload {
				t.Errorf("unexpected message payload: got %s, want %s", msg.Payload, messagePayload)
			}
		case <-time.After(50 * time.Millisecond):
			t.Error("timed out waiting for message")
		}
	}

	checkMessage(client1, t)
	checkMessage(client2, t)

	select {
	case <-client3.send:
		t.Error("client3 should not have received a message on 'news' channel")
	case <-time.After(50 * time.Millisecond):
	}
}

func TestClientErrorHandling(t *testing.T) {
	hub := newTestHub(NewMemoryBroker())
	defer hub.Shutdown()

	mockWsConn := newMockConn()
	client := &Client{hub: hub, conn: mockWsConn, send: make(chan []byte, 10), UserID: "user-err"}

	go client.writePump()
	go client.readPump()
	defer client.conn.Close()

	tests := []struct {
		name          string
		inputMessage  []byte
		expectedError string
	}{
		{
			"Invalid JSON",
			[]byte(`{"action":"subscribe", "channel":}`),
			"invalid JSON message",
		},
		{
			"Unknown Action",
			[]byte(`{"action":"delete", "channel":"news"}`),
			"unknown action: delete",
		},
		{
			"Missing Channel",
			[]byte(`{"action":"subscribe"}`),
			"channel must be specified",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			mockWsConn.readData <- tt.inputMessage

			select {
			case msgBytes := <-mockWsConn.writtenData:
				var serverMsg ServerProtocolMessage
				if err := json.Unmarshal(msgBytes, &serverMsg); err != nil {
					t.Fatalf("could not unmarshal error response: %v", err)
				}
				if serverMsg.Type != TypeError {
					t.Fatalf("expected message type 'error', got '%s'", serverMsg.Type)
				}
				if !strings.Contains(serverMsg.Error, tt.expectedError) {
					t.Fatalf("expected error message to contain '%s', got '%s'", tt.expectedError, serverMsg.Error)
				}
			case <-time.After(100 * time.Millisecond):
				t.Fatal("timed out waiting for error message from server")
			}
		})
	}
}
```

---

## `examples/frankenphp-app/Caddyfile`

```caddyfile
{
	frankenphp
	order go_handler before file_server
}

:8080

@go_paths path /ws /internal/broadcast

handle @go_paths {
	go_handler {
		broadcast_secret {$BROADCAST_SECRET_KEY}
		
		allowed_origins http://localhost:8080

		# driver redis
		# redis_address localhost:6379
		# auth_endpoint http://localhost:8080/auth.php
	}
}

php_server
```

---

## `examples/frankenphp-app/auth.php`

```php
<?php
require_once __DIR__ . '/vendor/autoload.php';
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Firebase\JWT\ExpiredException;

header('Content-Type: application/json');

$token = $_COOKIE['AUTH_TOKEN'] ?? null;

if (!$token) {
    http_response_code(401);
    echo json_encode(['error' => 'Missing authentication token']);
    exit;
}

$secretKey = getenv('JWT_SECRET_KEY');
if (empty($secretKey)) {
    error_log('JWT_SECRET_KEY environment variable not set');
    http_response_code(500);
    echo json_encode(['error' => 'Server configuration error']);
    exit;
}

try {
    $decoded = JWT::decode($token, new Key($secretKey, 'HS256'));
    $userId = $decoded->sub;

    http_response_code(200);
    echo json_encode(['id' => $userId]);

} catch (ExpiredException $e) {
    http_response_code(401);
    echo json_encode(['error' => 'Unauthorized: Token has expired']);
} catch (Exception $e) {
    http_response_code(401);
    echo json_encode(['error' => 'Unauthorized: ' . $e->getMessage()]);
}
```

---

## `examples/frankenphp-app/broadcast.php`

```php
<?php

function broadcast(string $channel, string $message): bool
{
    $secret = getenv('BROADCAST_SECRET_KEY');
    if (empty($secret)) {
        error_log('BROADCAST_SECRET_KEY environment variable not set');
        return false;
    }
    
    $url = 'http://localhost:8080/internal/broadcast';
    $postData = http_build_query([
        'channel' => $channel,
        'message' => $message,
    ]);

    $headers = [
        "X-Broadcast-Secret: " . $secret,
    ];

    $ch = curl_init();
    curl_setopt($ch, CURLOPT_URL, $url);
    curl_setopt($ch, CURLOPT_POST, true);
    curl_setopt($ch, CURLOPT_POSTFIELDS, $postData);
    curl_setopt($ch, CURLOPT_RETURNTRANSFER, true);
    curl_setopt($ch, CURLOPT_HTTPHEADER, $headers);
    curl_setopt($ch, CURLOPT_TIMEOUT, 5);

    $response = curl_exec($ch);
    
    if (curl_errno($ch)) {
        error_log('cURL error broadcasting message: ' . curl_error($ch));
        curl_close($ch);
        return false;
    }

    $statusCode = curl_getinfo($ch, CURLINFO_HTTP_CODE);
    curl_close($ch);

    if ($statusCode < 200 || $statusCode >= 300) {
        error_log("Broadcast failed with status code: {$statusCode}. Response: " . $response);
        return false;
    }

    return true;
}
```

---

## `examples/frankenphp-app/index.php`

```php
<?php
$isAuthenticated = isset($_COOKIE['AUTH_TOKEN']);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>WebSocket Test</title>
    <style>
        .msg-system { color: blue; font-style: italic; }
        .msg-error { color: red; font-weight: bold; }
        #notification {
            position: fixed;
            top: 10px;
            left: 50%;
            transform: translateX(-50%);
            padding: 10px 20px;
            border-radius: 5px;
            color: white;
            display: none;
            z-index: 1000;
        }
        #notification.success { background-color: #28a745; }
        #notification.error { background-color: #dc3545; }
    </style>
</head>
<body>
    <div id="notification"></div>

    <h1>WebSocket Channels</h1>

    <div>
        <strong>Authentication Status:</strong>
        <span id="auth-status" style="color: <?php echo $isAuthenticated ? 'green' : 'red'; ?>;">
            <?php echo $isAuthenticated ? 'Authenticated' : 'Not authenticated'; ?>
        </span>
    </div>

    <form id="login-form" style="margin-top: 10px;">
        <label for="userId">User ID:</label>
        <input type="text" id="userId" value="user-123">
        <button type="submit">Login</button>
        <button type="button" id="logout">Logout</button>
    </form>

    <hr>
    <div id="websocket-ui" style="display: <?php echo $isAuthenticated ? 'block' : 'none'; ?>;">
        <div id="connection-status" style="color: red;">Disconnected</div>
        <hr>
        <div>
            <label for="channel">Channel:</label>
            <input type="text" id="channel" value="news">
            <button id="subscribe">Subscribe to Channel</button>
        </div>
        <hr>
        <h2>Messages received:</h2>
        <ul id="messages"></ul>
    </div>

    <script>
        const isAuthenticated = <?php echo json_encode($isAuthenticated); ?>;

        const authStatus = document.getElementById('auth-status');
        const loginForm = document.getElementById('login-form');
        const userIdInput = document.getElementById('userId');
        const logoutBtn = document.getElementById('logout');
        const websocketUi = document.getElementById('websocket-ui');
        const notificationDiv = document.getElementById('notification');

        const channelInput = document.getElementById('channel');
        const subscribeBtn = document.getElementById('subscribe');
        const messagesList = document.getElementById('messages');
        const statusDiv = document.getElementById('connection-status');
        
        let socket;
        let reconnectInterval;
        let reconnectAttempts = 0;
        let notificationTimeout;

        function showNotification(message, isError = false) {
            clearTimeout(notificationTimeout);
            notificationDiv.textContent = message;
            notificationDiv.className = isError ? 'error' : 'success';
            notificationDiv.style.display = 'block';
            notificationTimeout = setTimeout(() => {
                notificationDiv.style.display = 'none';
            }, 3000);
        }

        function connect() {
            if (socket && socket.readyState === WebSocket.OPEN) {
                console.log('WebSocket is already connected.');
                return;
            }

            socket = new WebSocket("ws://localhost:8080/ws");

            socket.onopen = function(event) {
                console.log('WebSocket connection opened.');
                statusDiv.textContent = 'Connected';
                statusDiv.style.color = 'green';
                reconnectAttempts = 0;
                if (reconnectInterval) {
                    clearInterval(reconnectInterval);
                    reconnectInterval = null;
                }
            };

            socket.onmessage = function(event) {
                const messageData = JSON.parse(event.data);
                let li = document.createElement("li");

                switch (messageData.type) {
                    case 'message':
                        const payload = messageData.payload;
                        if (payload && payload.text) {
                            li.textContent = `(Channel: ${messageData.channel}) Message: ${payload.text} (at ${payload.sent_at})`;
                        } else {
                            li.textContent = `(Channel: ${messageData.channel}) Received malformed payload: ${JSON.stringify(payload)}`;
                            li.className = 'msg-error';
                        }
                        break;
                    case 'subscribed':
                        li.textContent = `Successfully subscribed to channel "${messageData.channel}".`;
                        li.className = 'msg-system';
                        break;
                    case 'unsubscribed':
                         li.textContent = `Successfully unsubscribed from channel "${messageData.channel}".`;
                        li.className = 'msg-system';
                        break;
                     case 'error':
                        li.textContent = `Server Error: ${messageData.error}`;
                        li.className = 'msg-error';
                        break;
                    default:
                        li.textContent = `Unknown message type: ${event.data}`;
                        break;
                }
                messagesList.appendChild(li);
            };

            socket.onclose = function(event) {
                console.log('WebSocket connection closed.', event.reason);
                statusDiv.textContent = `Disconnected. (Code: ${event.code})`;
                statusDiv.style.color = 'red';
                if (event.code !== 1000) {
                    scheduleReconnect();
                }
            };

            socket.onerror = function(error) {
                console.error('WebSocket Error:', error);
            };
        }

        function scheduleReconnect() {
            if (reconnectInterval) return;

            reconnectAttempts++;
            const delay = Math.min(30000, Math.pow(2, reconnectAttempts) * 1000);

            statusDiv.textContent += ` Reconnecting in ${delay / 1000}s...`;
            console.log(`Scheduling reconnect attempt ${reconnectAttempts} in ${delay}ms`);

            reconnectInterval = setTimeout(() => {
                reconnectInterval = null;
                connect();
            }, delay);
        }

        function subscribeToChannel() {
            const channel = channelInput.value;
            if (!channel) {
                showNotification('Please enter a channel name.', true);
                return;
            }

            if (!socket || socket.readyState !== WebSocket.OPEN) {
                showNotification('Not connected to the WebSocket server.', true);
                return;
            }

            const subscribeMsg = {
                action: "subscribe",
                channel: channel
            };
            socket.send(JSON.stringify(subscribeMsg));
            console.log(`Sent subscription request for channel: ${channel}`);
        }

        loginForm.addEventListener('submit', async (e) => {
            e.preventDefault();
            const userId = userIdInput.value;
            if (!userId) return;

            try {
                const response = await fetch('/login.php', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ userId: userId })
                });

                if (response.ok) {
                    window.location.reload();
                } else {
                    showNotification('Login failed.', true);
                }
            } catch (error) {
                console.error('Login request failed:', error);
                showNotification('Login request failed.', true);
            }
        });

        logoutBtn.addEventListener('click', async () => {
            try {
                const response = await fetch('/logout.php', { method: 'POST' });
                if (response.ok) {
                    window.location.reload();
                } else {
                    showNotification('Logout failed.', true);
                }
            } catch (error) {
                console.error('Logout request failed:', error);
                showNotification('Logout request failed.', true);
            }
        });

        subscribeBtn.addEventListener('click', subscribeToChannel);
        
        if (isAuthenticated) {
            connect();
        }
    </script>
</body>
</html>
```

---

## `examples/frankenphp-app/login.php`

```php
<?php
require_once __DIR__ . '/vendor/autoload.php';
use Firebase\JWT\JWT;

$input = json_decode(file_get_contents('php://input'), true);
$userId = $input['userId'] ?? null;

if (!$userId) {
    http_response_code(400);
    echo json_encode(['error' => 'User ID is required']);
    exit;
}

$secretKey = getenv('JWT_SECRET_KEY');
if (empty($secretKey)) {
    error_log('JWT_SECRET_KEY environment variable not set');
    http_response_code(500);
    echo json_encode(['error' => 'Server configuration error']);
    exit;
}

$issuedAt = time();
$expirationTime = $issuedAt + 3600;

$payload = [
    'iat' => $issuedAt,
    'exp' => $expirationTime,
    'sub' => $userId,
];

$token = JWT::encode($payload, $secretKey, 'HS256');

setcookie('AUTH_TOKEN', $token, [
    'expires' => $expirationTime,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Lax'
]);

http_response_code(200);
echo json_encode(['status' => 'success']);
```

---

## `examples/frankenphp-app/logout.php`

```php
<?php
setcookie('AUTH_TOKEN', '', [
    'expires' => time() - 3600,
    'path' => '/',
    'httponly' => true,
    'samesite' => 'Lax'
]);

http_response_code(200);
echo json_encode(['status' => 'logged out']);
```

---

## `examples/frankenphp-app/send.php`

```php
<?php
session_start();
require_once __DIR__ . '/broadcast.php';

function generate_csrf_token() {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function validate_csrf_token($token) {
    return isset($_SESSION['csrf_token']) && hash_equals($_SESSION['csrf_token'], $token);
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!isset($_POST['csrf_token']) || !validate_csrf_token($_POST['csrf_token'])) {
        http_response_code(403);
        $status = "Error: Invalid CSRF token.";
    } else {
        $channel = $_POST['channel'] ?? 'default';
        $messageText = $_POST['message'] ?? 'empty message';

        $payload = [
            'text' => $messageText,
            'sent_at' => date('c'),
        ];
        
        if (broadcast($channel, json_encode($payload))) {
            $status = "Message sent to channel '{$channel}'.";
        } else {
            http_response_code(500);
            $status = "Error: Failed to broadcast message.";
        }
    }
    unset($_SESSION['csrf_token']);
}

$csrf_token = generate_csrf_token();

?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>Send Message</title>
</head>
<body>
    <h1>Send a WebSocket Message</h1>
    <?php if (isset($status)): ?>
        <p><strong><?= htmlspecialchars($status) ?></strong></p>
    <?php endif; ?>
    <form action="send.php" method="post">
        <input type="hidden" name="csrf_token" value="<?= htmlspecialchars($csrf_token) ?>">
        <div>
            <label for="channel">Channel:</label>
            <input type="text" id="channel" name="channel" value="news" required>
        </div>
        <br>
        <div>
            <label for="message">Message:</label>
            <input type="text" id="message" name="message" value="Hello World!" required>
        </div>
        <br>
        <button type="submit">Send</button>
    </form>
</body>
</html>
```

---

## `examples/frankenphp-app/send_cli.php`

```php
<?php
require_once __DIR__ . '/broadcast.php';

if (php_sapi_name() !== 'cli') {
    die("This script can only be run from the command line.");
}

if (file_exists(__DIR__ . '/.env')) {
    $lines = file(__DIR__ . '/.env', FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    foreach ($lines as $line) {
        if (strpos(trim($line), '#') === 0) continue;
        list($name, $value) = explode('=', $line, 2);
        $_ENV[$name] = $value;
        $_SERVER[$name] = $value;
        putenv("$name=$value");
    }
}

$channel = $argv[1] ?? 'default';
$messageBody = $argv[2] ?? 'A message from the CLI script at ' . date('H:i:s');

$payload = [
    'text' => "CLI: " . $messageBody,
    'sent_at' => date('c'),
];

echo "Attempting to broadcast to channel '{$channel}'...\n";

if (broadcast($channel, json_encode($payload))) {
    echo "Message sent successfully.\n";
} else {
    echo "Failed to send message. Check server logs for details.\n";
    exit(1);
}