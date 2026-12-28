# Lite Mail MCP

**Send email from any compatible MCP client through your own SMTP provider.**

Lite Mail MCP is a self-hosted email bridge for AI agents. Deploy one container behind HTTPS, configure SMTP in the dashboard, and connect an MCP client with OAuth. The server runs as a single Go binary with an embedded vanilla web interface and a local data volume.

[Quick start](#quick-start) · [Connect a client](#connect-a-client) · [Email tools](#email-tools) · [Operations](#operations) · [Development](#development)

| | |
| --- | --- |
| **Send** | Individual emails and personalized batches, with To, CC, BCC, Reply-To and attachments |
| **Connect** | Streamable HTTP, OAuth discovery, S256 PKCE, client metadata documents and dynamic client registration |
| **Manage** | SMTP testing, connection revocation, sending limits and a dark-mode dashboard |
| **Deploy** | One container, one volume, and any standard HTTPS reverse proxy |

![Lite Mail dashboard showing the MCP endpoint, SMTP status, connections, and sending activity](docs/dashboard.png)

## Quick start

You need Docker Compose and an SMTP account or relay you can reach from the host. For a remote client, use a stable HTTPS origin that the client can reach.

```sh
git clone https://github.com/KartikJain14/lite-mail-mcp.git
cd lite-mail-mcp
cp .env.example .env
```

Set `SETUP_KEY` in `.env` to a random secret. You can generate one with `openssl rand -hex 32`. The server requires this variable at startup.

Set `PUBLIC_URL=https://mail.example.com` in `.env`, and route that hostname to the app using your HTTPS reverse proxy. For loopback testing, leave `PUBLIC_URL=http://localhost:8080`.

```sh
docker compose up -d --build
```

1. In your MCP client, add `https://mail.example.com/mcp` and start OAuth. You can also open the dashboard at `https://mail.example.com/` and set up SMTP first.
2. On the setup page, enter the `SETUP_KEY` value from `.env` and choose an admin password.
3. Enter your SMTP hostname, port, username, password, sender address, sender name, and encryption mode. Select **Test connection**, then **Save and continue**.
4. Review the client's sending permission and select **Authorize client**. Later connections reuse the saved SMTP settings.

The connection test opens an SMTP session, verifies TLS and authentication as configured, checks `MAIL FROM`, and resets the transaction. It sends no message.

### HTTPS reverse proxy

Compose publishes the app on `127.0.0.1:8080`. If Caddy already runs on the same host, this is enough to route a dedicated hostname.

```caddyfile
mail.example.com {
    reverse_proxy 127.0.0.1:8080
}
```

With Nginx, Traefik, a NAS proxy, or a managed ingress, route the entire origin to the app and preserve the public `Host` header, including any non-default port. Forward `Authorization`, permit uploads up to the configured MCP request limit, and allow at least 110 seconds for tool responses. Keep the upstream HTTP port private. For an ingress on a shared Docker network, route to `mail:8080` and omit the host port mapping if direct host access is unnecessary.

| Setting | Default | Purpose |
| --- | --- | --- |
| `SETUP_KEY` | Required | Deployment secret entered on the initial setup page. |
| `PUBLIC_URL` | `http://localhost:8080` | Canonical public origin for OAuth and the dashboard. HTTPS is required outside loopback. |
| `HOST_PORT` | `8080` | Loopback port published by Compose. |
| `DATA_DIR` | `/data` in Docker, `data` for the binary | Persistent storage directory. |
| `LISTEN_ADDR` | `0.0.0.0:8080` in Docker, `127.0.0.1:8080` for the binary | Internal HTTP listen address. |

On another Docker-compatible platform, build the supplied Dockerfile, mount a writable persistent volume at `/data`, and set `SETUP_KEY` and `PUBLIC_URL` in the container environment. The image runs as UID and GID 65532. If using a bind mount, give that user write access to the mount.

## Connect a client

### ChatGPT

Add a custom MCP server in [ChatGPT Plugins](https://chatgpt.com/plugins), enter the full HTTPS URL ending in `/mcp`, and select OAuth. Complete the browser authorization and enable the tools for your conversation. Your account or workspace may need permission to connect custom MCP servers. See the official [ChatGPT connection guide](https://developers.openai.com/plugins/deploy/connect-chatgpt) and [OAuth guide](https://developers.openai.com/plugins/build/auth).

### Claude

In **Customize → Connectors**, add a custom web connector with the full HTTPS URL ending in `/mcp`. Select OAuth and **Use Claude's published identity**. Automatic registration also works if you prefer DCR. See the [Claude custom connector guide](https://support.claude.com/en/articles/11175166-get-started-with-custom-connectors-using-remote-mcp).

### Other MCP clients

Use the same URL with the client's **Streamable HTTP** transport and OAuth discovery. If the client requires manual registration, POST to the registration endpoint listed in authorization metadata. Supply the exact redirect URI provided by your client.

```sh
curl -sS 'https://mail.example.com/oauth/register' \
  -H 'Content-Type: application/json' \
  -d '{
    "client_name": "My MCP client",
    "redirect_uris": ["http://127.0.0.1:3334/callback"],
    "grant_types": ["authorization_code", "refresh_token"],
    "token_endpoint_auth_method": "none"
  }'
```

The server implements stateless MCP `2026-07-28` and initialization-based Streamable HTTP for `2025-11-25`, `2025-06-18`, and `2025-03-26`. Clients can discover the protected resource at `/.well-known/oauth-protected-resource/mcp` and the authorization server at `/.well-known/oauth-authorization-server`. Client identification supports public Client ID Metadata Documents and Dynamic Client Registration with public or client-secret authentication. Use S256 PKCE, the discovered `/mcp` resource, and the `email:send` scope.

Authorization grants the client direct sending access. Individual sends and batches execute without another server-side consent step. A client can independently ask for confirmation.

## Email tools

### `send_email`

```json
{
  "to": ["Mina <mina@example.net>"],
  "cc": ["team@example.net"],
  "bcc": ["archive@example.net"],
  "reply_to": "support@example.com",
  "subject": "Your July receipt",
  "text": "Hi Mina, your receipt is attached.",
  "html": "<p>Hi Mina, your receipt is attached.</p>",
  "attachments": [
    {
      "filename": "receipt.txt",
      "mime_type": "text/plain",
      "content_base64": "UmVjZWlwdCAjMTIzCg=="
    }
  ],
  "idempotency_key": "receipt-123"
}
```

Provide a subject, at least one recipient across To, CC and BCC, and a text or HTML body. Supplying both body types creates a multipart alternative. Attachments are passed as standard base64 and mixed with the message body. Mailbox display names, bodies, subjects and filenames support Unicode. Internationalized mailbox addresses require your SMTP server to advertise `SMTPUTF8`.

### `send_batch_emails`

Pass an array of independent messages. Each item can have its own recipients, subject, body, attachments and idempotency key.

```json
{
  "messages": [
    {
      "to": ["mina@example.net"],
      "subject": "Mina's receipt",
      "text": "Your receipt is ready, Mina.",
      "idempotency_key": "receipt-123-mina"
    },
    {
      "to": ["leo@example.net"],
      "subject": "Leo's receipt",
      "text": "Your receipt is ready, Leo.",
      "idempotency_key": "receipt-124-leo"
    }
  ]
}
```

Batch results are returned in input order even when SMTP transactions run concurrently. Both tools report the SMTP outcome in `status` and share the same Sent archive path. Each SMTP transaction includes a Message-ID and, when available, an SMTP code.

| Status | Meaning |
| --- | --- |
| `accepted` | SMTP accepted the message for all recipients. Final delivery is determined by the mail provider. |
| `partial` | SMTP accepted the message for some recipients. Rejections identify the input field, zero-based index and SMTP code. |
| `failed` | The message was not accepted. Check the reported validation, rate, connection or SMTP error before retrying. |
| `unknown` | The server could not determine SMTP acceptance. Check the provider using the Message-ID before attempting another send. |

Reuse a per-message `idempotency_key` for a retry of the same payload. The server remembers accepted, partially accepted, or uncertain keyed attempts for seven days, including across restarts. An identical message also has a two-minute duplicate window without a key. Pending archive jobs and SMTP-uncertain jobs with a staged archive also preserve their duplicate records while the jobs are retained. A retry of the same keyed payload returns the previous result, with `duplicate: true`. For partial acceptance, send a new message containing only the recipients you intend to retry, with a new key.

### Sent archive and `get_status`

Authenticated SMTP sends automatically archive one copy per accepted message, including partial acceptance. The bridge builds the MIME once and uses the same bytes for SMTP and IMAP, preserving the Date and Message-ID. The `archive` result reports:

| Archive status | Meaning |
| --- | --- |
| `archived` | The message is in the reported Sent folder. `uid` is included when the server supplies it or the bridge finds it through a Message-ID lookup. |
| `pending` | SMTP accepted the message and the encrypted job is queued for IMAP retry. `stage` identifies where the last archive attempt stopped when available. |
| `awaiting_smtp` | SMTP acceptance is in progress, uncertain, or could not be recorded durably. The job is held for reconciliation using the Message-ID. |
| `unavailable` | The SMTP connection uses an anonymous relay and has no authenticated IMAP identity. |
| `not_applicable` | The SMTP transaction did not accept the message. |

The worker retries pending jobs after a restart and backs off on failures. It opens the recorded IMAP account, checks the chosen Sent folder for the Message-ID, and appends only when it finds no copy. The folder is recorded before the first APPEND attempt. The worker has no SMTP send path. SMTP and local storage cannot share a transaction. If the process stops after the SMTP server accepts DATA but before acceptance is saved locally, the staged job stays held and duplicate protection remains active. Check the provider logs before taking any action on a held result. Existing messages are outside the archive queue.

`get_status` appears in the authenticated MCP `tools/list` response with `readOnlyHint: true`. Call it with no arguments using the same OAuth grant as the send tools. It checks the SMTP connection and authentication, then opens the Sent folder read-only over IMAP when archiving is enabled. The check sends no email and reads or changes no messages.

```json
{
  "status": "ok",
  "configured_sender": "sender@example.com",
  "smtp_connected": true,
  "imap_connected": true,
  "sent_archive_enabled": true,
  "sent_folder": "Sent",
  "checked_at": "2026-12-29T12:00:00Z"
}
```

`sent_archive_enabled` reflects the configuration. An anonymous SMTP relay has archiving disabled and skips IMAP. `imap_connected` indicates successful IMAP authentication. If the Sent folder cannot be opened, the check reports `failed` even when `imap_connected` is true. An unavailable SMTP configuration reports `unconfigured`. Both failure statuses include a sanitized `error` field. `sent_folder` is an empty string when the folder is unknown. APPEND permission and quota are confirmed by an actual archive operation.

The OAuth-protected `GET /api/status` endpoint uses the same probes and retains its existing response format.

## Operations

- **SMTP.** STARTTLS commonly uses port 587 and implicit TLS commonly uses port 465. The server verifies certificates and supports PLAIN, LOGIN, and CRAM-MD5 authentication. A trusted anonymous relay can use SMTP without TLS. If your provider requires an app password or a verified sender, configure those on the provider side.
- **IMAP Sent archive.** IMAP uses certificate-verified implicit TLS with the existing SMTP username and password. It defaults to the SMTP hostname on port 993. Set `IMAP_HOST` and `IMAP_PORT` in the service environment if needed. The bridge discovers a unique selectable `\Sent` folder in the authenticated account. Set `IMAP_SENT_FOLDER` to the exact server mailbox name as shown by IMAP LIST to override discovery. For an IMAP4rev1 server, use its wire mailbox name for non-ASCII folders. Pending jobs can use rotated credentials for the original IMAP account. An account or endpoint change leaves old jobs pending until that endpoint and login are restored.
- **Default limits.** 60 SMTP attempts per rolling minute, four concurrent SMTP connections, 12 MiB per MCP request, 8 MiB of decoded attachments per message, and 20 messages per batch. Change these under **Instance settings**. Individual messages can contain up to 100 recipients and 20 attachments. Base64 and JSON count toward the request limit.
- **Authorization.** Access tokens last up to 15 minutes. Refresh tokens rotate and last up to 30 days. Grants expire after 90 days. Revoke a connection from **Connections** to invalidate its tokens immediately. The standardized `/oauth/revoke` endpoint is also available.
- **Data and backups.** Keep `master.key` and `state.json` together. To capture a consistent backup, stop the app and back up the entire data volume. Protect the backup as a secret. SMTP settings are encrypted with AES-256-GCM, the admin password uses PBKDF2-SHA256, and OAuth secrets and tokens are stored as hashes. The server retains up to 500 recent SMTP outcomes for 30 days. The archive queue stores encrypted MIME while jobs are staged, pending, or held for an uncertain SMTP outcome. Completed archives and definitively failed SMTP transactions release their MIME. The queue is capped at 128 MiB of encrypted payloads. When full, the bridge refuses new authenticated sends before starting SMTP.
- **Upgrades.** Add `SETUP_KEY` to `.env` if you are upgrading from a version that generated a setup key. Run `git pull` and `docker compose up -d --build`. Keep the named volume and use one running instance per volume. If you change the public origin, reconnect your OAuth clients.
- **Health.** `GET /healthz` returns 204 when the service is running. Use the dashboard's SMTP test to check credentials and reachability.

| Symptom | Check |
| --- | --- |
| Client cannot reach the server | Verify public DNS, HTTPS, proxy routing and the complete URL ending in `/mcp`. |
| Client metadata could not be loaded | Check that the server can reach the client's public HTTPS metadata endpoint. You can also select automatic registration if your client offers it. |
| OAuth callback URL does not match | Confirm that your client uses the exact callback in its published metadata or registration. |
| SMTP test fails | Check outbound ports, encryption mode, certificate hostname and SMTP credentials. Some hosts block outbound SMTP. |
| Request returns 413 | Raise both the proxy upload limit and the app request limit, or split the batch. |
| Provider accepted the send but the email is missing | Use the Message-ID to check provider logs, delivery rules and spam filtering. |

## Development

Requires Go 1.24 or later. The app uses the Go standard library and embeds the web assets at build time.

```sh
export SETUP_KEY='replace-with-your-random-setup-key'
go run ./cmd/lite-mail-mcp
go test ./...
go vet ./...
```

Open [http://localhost:8080](http://localhost:8080) and enter the configured `SETUP_KEY`. The integration tests use a local SMTP fixture and do not send real email.

```text
cmd/lite-mail-mcp/     CLI entry point
internal/bridge/       SMTP, MIME, OAuth, MCP, storage and integration tests
internal/bridge/web/   Embedded dashboard, setup and consent pages
.github/workflows/    Automated Go checks and container build
```

Protocol references include [MCP Streamable HTTP](https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http) and [MCP authorization](https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization).

## License

[MIT](LICENSE)
