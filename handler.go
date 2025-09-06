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