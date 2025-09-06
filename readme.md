# cadsock

A high-performance, language-agnostic WebSocket module for the Caddy web server. It provides a resilient, real-time messaging hub that can be integrated with any backend application capable of making HTTP requests.

The module is built in Go and leverages Caddy's powerful, managed lifecycle to offer a scalable and efficient solution for adding real-time features to your web applications.

## Core Concepts

The module operates by exposing two primary endpoints, both managed by the `go_handler` directive:

1.  `/ws`: The WebSocket endpoint where clients establish a persistent connection.
2.  `/internal/broadcast`: A secure, internal HTTP endpoint your backend calls to publish messages to connected clients.

### The Authentication Flow

`cadsock` delegates authentication entirely to your existing backend application, acting as a secure gatekeeper. This allows you to reuse your application's session and user validation logic without modification.

1.  A client attempts to open a WebSocket connection to `/ws`.
2.  The module intercepts this request and makes an internal, server-to-server HTTP `GET` request to the configured `auth_endpoint`. For security, only a **safe subset of headers** from the original client request are forwarded, including `Cookie`, `Authorization`, `User-Agent`, and IP-forwarding headers.
3.  Your backend application at the `auth_endpoint` receives this request. It is responsible for validating the user's credentials (e.g., by decoding a JWT, checking a session cookie, or validating an API key). Your backend **must** handle logic such as token expiration.
4.  If the user is valid, your backend **must** respond with a `200 OK` status and a JSON body containing a unique user identifier, such as `{"id": "user-123"}`.
5.  Any other response status or a malformed JSON body is treated as an authentication failure. If authentication succeeds, `cadsock` upgrades the client's connection to a WebSocket; otherwise, the connection is rejected.

### The Broadcast Flow

Broadcasting is designed for secure server-to-server communication.

1.  An event occurs in your backend application (e.g., a new order is placed).
2.  Your backend sends an HTTP `POST` request to the module's `/internal/broadcast` endpoint.
3.  This request **must** include a secret token in the `X-Broadcast-Secret` header to authenticate the broadcast request itself.
4.  The body of the POST request must contain two form fields: `channel` (the topic to publish to) and `message` (the payload, which must be a valid JSON value).
5.  `cadsock` validates the secret. If valid, it publishes the message to the configured broker (In-Memory or Redis).
6.  The broker distributes the message to all clients currently subscribed to that channel across all server instances.

## Features

-   **Language-Agnostic:** Your backend can be written in PHP, Python, Node.js, Ruby, or any other language capable of making HTTP requests.
-   **Secure Authentication Hook:** Forwards a safe whitelist of headers (`Cookie`, `Authorization`, etc.) to your backend, supporting virtually any authentication scheme.
-   **Security-Conscious Design:**
    -   The critical `/internal/broadcast` endpoint is protected by a mandatory shared secret.
    -   The `auth_endpoint` configuration is validated to prevent SSRF vulnerabilities.
-   **Robust Broker Reconnection:** Automatically reconnects to the message broker (e.g., Redis) with exponential backoff, ensuring resilience against network partitions or broker restarts.
-   **Scalable:** Start with a simple in-memory broker for single-instance deployments and scale horizontally to a Redis Pub/Sub cluster with a single line of configuration.
-   **Comprehensive Unit Tests:** The central hub logic (client registration, subscriptions, broadcasting) is covered by an extensive suite of unit tests, ensuring reliability and simplifying maintenance.
-   **Flexible Origin Control:** Use the `allowed_origins` directive to precisely control which domains can establish WebSocket connections.

## Usage Guide

### 1. Build Caddy with the Module

You must compile a custom Caddy binary that includes this module. The recommended way is to use `xcaddy`.

```console
# From anywhere
xcaddy build \
    --with github.com/y-l-g/cadsock
```

### 2. Configure Your Caddyfile

Add a `handle` block to your `Caddyfile` to configure and activate the module.

```caddyfile
@cadsock_paths path /ws /internal/broadcast

handle @cadsock_paths {
    go_handler {
        # The shared secret for securing the broadcast endpoint.
        # CRITICAL: This MUST be loaded from an environment variable in production.
        broadcast_secret {$BROADCAST_SECRET_KEY}

        # The internal URL for the authentication webhook.
        auth_endpoint http://localhost:8080/auth.php

        # (Optional) A space-separated list of allowed WebSocket origins.
        # Defaults to a same-origin policy if not set.
        allowed_origins http://localhost:8080 http://localhost:3000

        # (Optional) The broadcast backend driver ("memory" or "redis").
        # driver redis

        # (Optional) The address of the Redis server if driver is "redis".
        # redis_address localhost:6379
    }
}
```

#### Configuration Directives

| Directive          | Description                                                    | Default Value                      |
| :----------------- | :------------------------------------------------------------- | :--------------------------------- |
| `broadcast_secret` | **(Required)** The shared secret sent in the `X-Broadcast-Secret` header. | (none)                             |
| `auth_endpoint`    | The internal URL for the authentication webhook.               | `http://localhost:8080/auth.php`   |
| `allowed_origins`  | A space-separated list of allowed WebSocket origins.           | (Same-origin policy)               |
| `driver`           | The broadcast backend (`memory` or `redis`).                   | `memory`                           |
| `redis_address`    | The address of the Redis server.                               | `localhost:6379`                   |

### 3. Implement Backend Endpoints

Your application is responsible for two key pieces of logic:

1.  **Authentication Endpoint (`auth_endpoint`)**
    -   Must inspect incoming headers (e.g., `Cookie`, `Authorization`) to validate the user.
    -   On success, must respond with `200 OK` and a JSON body: `{"id": "some-user-id"}`.
    -   On failure, must respond with a non-200 status code.

2.  **Broadcasting Logic**
    -   To send a message, make a `POST` request to `/internal/broadcast`.
    -   The request must include the header: `X-Broadcast-Secret: your-very-strong-and-secret-key`.
    -   The request body must be `application/x-www-form-urlencoded` with two fields:
        -   `channel`: The target channel name (e.g., `orders`).
        -   `message`: The message payload, **which must be a valid JSON value** (e.g., a JSON-encoded object `{"foo":"bar"}`).

## Communication Protocol

### Client-to-Server (JSON)

Clients send JSON messages to the `/ws` endpoint to manage subscriptions.

-   **Subscribe:**
    ```json
    { "action": "subscribe", "channel": "channel_name" }
    ```
-   **Unsubscribe:**
    ```json
    { "action": "unsubscribe", "channel": "channel_name" }
    ```

### Server-to-Client (JSON)

The server sends structured JSON messages to clients. All messages from the server have a `type` field.

-   **Subscription Confirmation:**
    ```json
    { "type": "subscribed", "channel": "channel_name" }
    ```
-   **Broadcast Message:**
    ```json
    {
      "type": "message",
      "channel": "channel_name",
      "payload": { "your": "json-object" }
    }
    ```
-   **Error Message:** Sent when the client sends a malformed or invalid request.
    ```json
    { "type": "error", "error": "a description of the error" }
    ```

## Example Application

A complete example of a backend application using **FrankenPHP** is provided in the `examples/frankenphp-app` directory. It includes a working `Caddyfile` and all necessary PHP scripts to demonstrate the authentication and broadcast flows, following best practices.

To run the example, first build the custom Caddy binary with FrankenPHP support. This command is complex because it statically links the PHP interpreter.

```console
CGO_ENABLED=1 \
XCADDY_GO_BUILD_FLAGS="-ldflags='-w -s'" \
CGO_CFLAGS=$(php-config --includes) \
CGO_LDFLAGS="$(php-config --ldflags) $(php-config --libs)" \
xcaddy build \
    --output examples/frankenphp-app/frankenphp \
    --with github.com/y-l-g/cadsock=. \
    --with github.com/dunglas/frankenphp/caddy
```

Then, from the project root:

```console
cd examples/frankenphp-app
JWT_SECRET_KEY='your-super-secret-key' \
BROADCAST_SECRET_KEY='your-very-strong-and-secret-key' \
./frankenphp run
```

Then visit `http://localhost:8080` to see the client and `http://localhost:8080/send.php` to broadcast messages.

## Roadmap & Future Work

This module is functional but has room for improvement. The following areas are key priorities for moving towards a production-ready state. Contributions are welcome.

-   **Hardening & Performance Tuning:**
    -   Conduct load testing to identify and eliminate bottlenecks.
    -   Optimize buffer sizes and goroutine management for high-concurrency scenarios.
    -   Perform security audits and third-party dependency reviews.

-   **Integration & End-to-End Testing:**
    -   While the core logic is unit-tested, a suite of integration tests is needed to validate behavior across different Caddy versions, with a real Redis instance, and against various client libraries.

-   **No Presence Management (By Design):**
    -   The module is stateless regarding user presence (e.g., "who's online in this channel"). This is a deliberate design choice to keep the module simple and horizontally scalable. Presence features must be built within your main application, likely using an external state store like Redis or a database.

-   **Advanced Protocol Features:**
    -   The client-server protocol could be extended to include message acknowledgements (QoS), request IDs for RPC-style communication, or support for binary payloads.