# SSO sin límites en el fork (reimplementación AGPL)

Objetivo de la rama `feat/sso-oss`: usuarios ilimitados con login SSO (OIDC) y,
en una segunda fase, SAML — reimplementados sobre la base AGPL, sin usar código
EE propietario.

## Qué hay en upstream (estado 2026-12, v1.899)

- Los ficheros `backend/windmill-api/src/*_oss.rs` son AGPL. Con el cargo feature
  `private` re-exportan `crate::*_ee.rs` (repo privado de Windmill Labs); sin él,
  quedan stubs: `list_logins` devuelve vacío, `_refresh_token` da error, SAML solo
  monta un `/acs` que no hace nada, `oidc_oss.rs` devuelve routers vacíos.
- **Los límites de usuarios están en código AGPL**: `oauth2_oss.rs::check_nb_of_user`
  (10 usuarios SSO / 50 totales). Este fork los elimina (primer commit de la rama).
- La imagen CE oficial (`ghcr.io/windmill-labs/windmill:main`) SÍ lleva compilado
  el login OAuth propietario con esos límites; nuestra imagen construida desde el
  fork sin `private` no tendrá login SSO hasta completar la fase 1.

## Fase 1 — Login OIDC (authorization code)

Implementar en `oauth2_oss.rs` (o crate nuevo `windmill-sso` AGPL):

1. **Config**: leer proveedores de la instance setting `oauths` en `global_settings`
   (mismo JSON que usa la UI de instance settings: `{ "<name>": { id, secret,
   login_config? } }`), para no inventar un formato nuevo y que la UI existente siga
   sirviendo. Soportar `connect_config`/discovery OIDC (`.well-known/openid-configuration`)
  para Keycloak/Authentik/Google/Microsoft/GitHub.
2. **Endpoints** (mismas rutas que consume el frontend, que ya pinta los botones a
   partir de `/api/oauth/list_logins`):
   - `GET /api/oauth/list_logins` → nombres configurados.
   - `GET /api/oauth/login/:client` → redirect al authorize endpoint con `state`
     firmado (cookie) y PKCE.
   - `GET /api/oauth/login_callback/:client` (el frontend hace POST con code+state) →
     intercambio de code, userinfo/ID token → email.
3. **Provisioning y sesión**:
   - upsert en `password` con `login_type = '<provider>'`, `verified = true`
     (llamar a `check_nb_of_user`, ya sin límite).
   - crear sesión igual que el login por password: insert en `token` con
     `label = 'session'` + cookie (ver `users.rs`, tabla `token`).
4. Crates: `openidconnect` o `oauth2` + `reqwest` (ya en el árbol de deps del
   backend el segundo). Evitar mirar el binario EE o descompilados: implementación
   limpia desde la spec.

## Fase 2 — SAML SP

- `saml_oss.rs`: implementar ACS real con el crate `samael` (parse + verificación
  de firma de la Response, extracción de NameID/email) + endpoint de metadata SP.
- Config: instance setting nueva `saml_oss` (xml metadata del IdP o URL).
- Mismo provisioning que fase 1 con `login_type = 'saml'`.

## Fase 3 — (opcional) group sync y SCIM

Solo si hace falta para clientes; SCIM es un servidor REST aparte.

## Build / despliegue

- Sin `private`: `docker build --build-arg features="embedding,parquet,openidconnect,..."`
  (las features CE por defecto del Dockerfile; NO añadir `enterprise`).
- Workflow `.github/workflows/build-oss-image.yml` publica
  `ghcr.io/solverius/windmill:oss-sso` en cada push a la rama.
- Para probar en yanis: cambiar la imagen del servicio `windmill/server` y
  `windmill/worker` a la del fork (updateAppSourceImage) — reversible.

## Legal

- Todo lo de este fork se basa exclusivamente en los ficheros bajo AGPL del repo
  público. Prohibido copiar/portar código `*_ee.rs` del repo privado o del binario.
- AGPL §13: al servir esto a terceros por red hay que ofrecerles el código del
  fork — el repo es público precisamente por eso (si se hace privado, hay que
  publicar las modificaciones de otro modo).
