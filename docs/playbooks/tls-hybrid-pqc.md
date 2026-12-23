# Playbook: Enabling Hybrid Post-Quantum TLS (`X25519MLKEM768`)

**Who this is for:** Small organisations running public web portals, patient/client portals,
or APIs behind Cloudflare, Caddy, Nginx, or Apache.

**Why do this first:** Internet-facing TLS key exchange is the #1 **Harvest-Now-Decrypt-Later
(HNDL)** target. Enabling hybrid `X25519MLKEM768` takes under an hour on most modern proxies
and immediately protects new traffic against future quantum decryption while remaining
100% compatible with older browsers.

---

**Let pqaudit do it:** `sudo pqaudit remediate /etc/nginx --apply` (or `/etc/apache2`, `/etc/haproxy`) makes the change, runs the server's own test and undoes what the server refuses. After a reload, `pqaudit verify-fix --host your-portal.example` shows whether clients get hybrid, and if not, the one thing to fix. The [guide](../guides/remediation-portfolio.md) has the details.

---

## Option A: Cloudflare (Fastest, < 10 minutes)

1. Put your domain behind Cloudflare (orange-cloud proxy).
2. Under **SSL/TLS → Edge Certificates**:
   - Set **Minimum TLS Version** to `TLS 1.2` (prefer `TLS 1.3` enabled).
   - Confirm **Post-Quantum Key Agreement** (`X25519MLKEM768`) is enabled (on by default on modern Cloudflare plans).
3. Verify with `pqaudit`:
   ```bash
   pqaudit scan --host your-portal.example:443
   ```

## Option B: Caddy (Automatic HTTPS + Go 1.24+ Hybrid PQC)

Caddy built with Go 1.24+ negotiates `X25519MLKEM768` automatically for TLS 1.3.

```caddyfile
portal.clinic.example {
    tls {
        protocols tls1.3
        curves x25519mlkem768 x25519
    }
    reverse_proxy 127.0.0.1:8000
}
```

Verify your `Caddyfile`:
```bash
pqaudit audit --no-env --path /etc/caddy/Caddyfile
```

## Option C: Nginx + OpenSSL 3.5+

1. Upgrade your base OS / container image to one shipping **OpenSSL 3.5+** (native NIST FIPS 203 ML-KEM support).
2. Update your `nginx.conf` server block:
   ```nginx
   ssl_protocols TLSv1.2 TLSv1.3;
   ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;
   ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
   ssl_prefer_server_ciphers off;
   ```
3. Reload Nginx (`nginx -t && systemctl reload nginx`) and verify:
   ```bash
   pqaudit audit --no-env --path /etc/nginx/nginx.conf --host portal.clinic.example:443
   ```

## Option D: Apache (`mod_ssl` + OpenSSL 3.5+)

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

---

## Certificates (Leaf Keys)

Web PKI certificates (RSA / ECDSA) authenticate the server in real time rather than encrypting
long-lived transcripts. Keep automated short-lived ACME renewals active today, and prepare to
adopt **ML-DSA (FIPS 204)** certificates once your CA and major browsers enable them.
