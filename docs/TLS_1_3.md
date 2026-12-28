# Transporte Cifrado TLS 1.3 en PymeGuard IAM

## 1. Propósito de seguridad
PymeGuard IAM transmite credenciales, tokens JWT (`access_token`, `refresh_token`, `sso_token`) y secretos temporales 2FA. Para protegerlos frente a interceptación en red (MITM) y robo de sesión, todo despliegue fuera de entorno local debe operar exclusivamente bajo **HTTPS con TLS 1.3** y cabecera **HSTS**.

---

## 2. Desarrollo local con HTTPS (Windows sin OpenSSL)

1. Genera el certificado autofirmado local (con SAN para `localhost` y `127.0.0.1`):
   ```powershell
   .\backend\.venv\Scripts\python.exe .\scripts\generar_cert_tls.py
   ```
   Esto crea `certs/localhost.pem` y `certs/localhost-key.pem` (excluidos de Git y del `.zip` de entrega).

2. Inicia el backend por HTTPS:
   ```powershell
   .\scripts\iniciar_https.ps1
   ```

3. Actualiza la URL del backend en `frontend/js/config.js`:
   ```js
   export const API_BASE_URL = "https://127.0.0.1:8000";
   ```

> **Nota:** Al tratarse de un certificado autofirmado de desarrollo, abre primero `https://127.0.0.1:8000/health` en el navegador y acepta la advertencia temporal del certificado local.

---

## 3. Configuración recomendada de producción (TLS 1.3 obligatorio + HSTS)

En producción, Uvicorn debe escuchar únicamente en loopback (`127.0.0.1:8000`) detrás de un proxy inverso que termine TLS 1.3.

### Opción A: Caddy (TLS 1.3 automático con Let's Encrypt)

```caddyfile
iam.tuempresa.com {
    encode gzip

    header {
        Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
        X-Content-Type-Options "nosniff"
        X-Frame-Options "DENY"
        Referrer-Policy "strict-origin-when-cross-origin"
    }

    tls {
        protocols tls1.3
    }

    reverse_proxy 127.0.0.1:8000
}
```

### Opción B: Nginx (forzando `TLSv1.3` y HSTS)

```nginx
server {
    listen 443 ssl http2;
    server_name iam.tuempresa.com;

    ssl_certificate     /etc/letsencrypt/live/iam.tuempresa.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/iam.tuempresa.com/privkey.pem;

    # Exigir únicamente TLS 1.3
    ssl_protocols TLSv1.3;
    ssl_prefer_server_ciphers off;

    # HSTS (1 año) y cabeceras defensivas
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;
    add_header X-Content-Type-Options "nosniff" always;
    add_header X-Frame-Options "DENY" always;

    location / {
        proxy_pass http://127.0.0.1:8000;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}

server {
    listen 80;
    server_name iam.tuempresa.com;
    return 301 https://$host$request_uri;
}
```
