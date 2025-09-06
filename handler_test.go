package cadsock

import (
	"context"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func TestValidateAuthEndpoint(t *testing.T) {
	tests := []struct {
		name        string
		authEndpoint string
		expectError bool
		errorContains string
	}{
		{
			name:        "Localhost endpoint",
			authEndpoint: "http://localhost:8080/auth",
			expectError: false,
		},
		{
			name:        "127.0.0.1 endpoint",
			authEndpoint: "http://127.0.0.1:8080/auth",
			expectError: false,
		},
		{
			name:        "Invalid scheme - file://",
			authEndpoint: "file:///etc/passwd",
			expectError: true,
			errorContains: "must use http or https scheme",
		},
		{
			name:        "Invalid scheme - ftp://",
			authEndpoint: "ftp://example.com/data",
			expectError: true,
			errorContains: "must use http or https scheme",
		},
		{
			name:        "Private IP range - 10.0.0.1",
			authEndpoint: "http://10.0.0.1/auth",
			expectError: true,
			errorContains: "resolves to a private IP address",
		},
		{
			name:        "Private IP range - 192.168.1.1",
			authEndpoint: "http://192.168.1.1/auth",
			expectError: true,
			errorContains: "resolves to a private IP address",
		},
		{
			name:        "Private IP range - 172.16.0.1",
			authEndpoint: "http://172.16.0.1/auth",
			expectError: true,
			errorContains: "resolves to a private IP address",
		},
		{
			name:        "Non-resolvable host (should error on lookup)",
			authEndpoint: "http://nonexistent-domain-12345.com/auth",
			expectError: true,
			errorContains: "failed to lookup IP",
		},
		{
			name:        "Empty endpoint",
			authEndpoint: "",
			expectError: true,
			errorContains: "auth_endpoint cannot be empty",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			h := &GoHandler{
				AuthEndpoint: tt.authEndpoint,
				log:          zap.NewNop(),
			}

			err := h.validateAuthEndpoint()

			if tt.expectError {
				if err == nil {
					t.Errorf("Expected an error but got none for endpoint: %s", tt.authEndpoint)
				} else if tt.errorContains != "" && !strings.Contains(err.Error(), tt.errorContains) {
					t.Errorf("Expected error containing '%s' but got: %v", tt.errorContains, err)
				}
			} else {
				if err != nil {
					t.Errorf("Did not expect an error but got: %v for endpoint: %s", err, tt.authEndpoint)
				}
			}
		})
	}
}

type MockHub struct {
	register    chan *Client
	unregister  chan *Client
	subscribe   chan subscription
	unsubscribe chan subscription
	shutdown    chan struct{}
	log         *zap.Logger
	ctx         context.Context
}

func (m *MockHub) Run() {}
func (m *MockHub) Shutdown() { close(m.shutdown) }