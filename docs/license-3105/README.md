# Fax Aura — Panel de licencias para 3105

Paquete adaptado del panel adjunto para crear y administrar keys de **FaxAura 3105**. La opción solicitada, **5 horas**, usa una duración fija de **18.000 segundos**, medida desde la creación en el servidor. Pausar congela el saldo; reanudar consume solo el saldo que quedaba.

## Aislamiento respecto de 3106

La migración crea `public."Aura3105"`, RPC `aura3105_*` y allowlist propia `private.faxaura3105_admins`. No altera la tabla `public."Aura"`, keys existentes, ni funciones/allowlist de la otra app. No incluye la migración legacy ni su archivo de hardening, para evitar ejecutar SQL sobre el almacenamiento compartido anterior.

## Configuración

1. Publica `index.html` en un hosting HTTPS (por ejemplo, Netlify).
2. En Supabase, abre el proyecto ya configurado en el panel. En **SQL Editor**, ejecuta una sola vez `FaxAura-3105-Keys.sql`.
3. En **Authentication → Users**, crea tu usuario para administrar el panel. Copia su UUID, reemplaza el UUID de ceros en `FaxAura-3105-Admin-Template.sql` y ejecuta esa plantilla una sola vez. Es una autorización separada de 3106.
4. Abre el panel publicado e inicia sesión con ese usuario. Selecciona **5 horas** y crea una key.
5. Instala la IPA 3105 nueva e introduce la key. La IPA valida mediante `aura3105_validate`.

La migración **no se ha ejecutado automáticamente** en Supabase. Hay que aplicarla antes de que las RPC existan; hasta entonces, la activación de la app no podrá completarse.

## Qué incluye

- `index.html`: interfaz original adaptada, con cinco horas, vista de keys, tiempo restante, pausa/reanudación, baja, liberación y eliminación.
- `FaxAura-3105-Keys.sql`: almacenamiento y funciones RPC dedicados, con lectura/escritura directa de la tabla denegada a roles públicos y administrativos.
- `FaxAura-3105-Admin-Template.sql`: autorización opcional para el usuario del panel 3105.

## Notas

El panel solo contiene la clave pública `anon` de Supabase, nunca una `service_role`. La key se almacena en la IPA mediante Keychain y se vincula a un ID de instalación de la app; no es IMEI ni número de serie. La sesión necesita conexión para validar. Una baja o pausa se detecta en la siguiente revalidación, no revierte cambios ya aplicados por la app. La IPA producida por el workflow está **sin firma** y requiere el método de firma habitual antes de instalarse.
