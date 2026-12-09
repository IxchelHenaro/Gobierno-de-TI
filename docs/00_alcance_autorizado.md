# Alcance autorizado y regla de ética

> **REGLA DE ÉTICA (no negociable):** el entorno objetivo es **siempre de
> laboratorio y autorizado**. Todo el ejercicio se ejecuta exclusivamente contra
> `finvia-staging.internal`, infraestructura **ficticia y propiedad del equipo**,
> desplegada de forma local y contenedorizada. Trabajar sobre sistemas de
> terceros sin autorización anula el proyecto.

## Organización (ficticia)
**Finvia S.A. de C.V.** — organización ficticia de pagos electrónicos en México,
sujeta en la narrativa a **CNBV, Banxico y Ley FinTech**. Toda dirección, dato,
CLABE, credencial y saldo es inventado y vive únicamente dentro de los
contenedores del laboratorio.

## Entorno objetivo autorizado (`finvia-staging.internal`)
1. **API de pagos y portal web de clientes** (versión de pruebas).
2. **Instancias/servicios de nube simulados:** servicio de metadatos (IMDS) y
   bucket de objetos `finvia-staging-assets`, todos simulados en contenedores.
3. **Módulo de webhooks y endpoints de autenticación.**

## Tipo de prueba y marcos
- **Pentest interno de caja gris** (con usuario registrado) sobre: autenticación,
  control de acceso, validación de entradas, configuración de la nube y
  dependencias de software. Duración operativa modelada: **5 días**.
- **Metodologías:** PTES y OWASP Testing Guide v4.2.
- **Severidad:** CVSS v3.1. **TTP:** MITRE ATT&CK.
- **Gobierno y riesgos:** ISO/IEC 27001:2022 (Anexo A), NIST CSF; apetito de
  riesgo **≤ 90 días para críticos y altos**.

## Fuera de alcance (estrictamente excluido)
- Sistemas de **producción** y **datos reales** de clientes.
- **Denegación de servicio** (DoS/DDoS).
- **Ingeniería social** contra empleados.
- **Sistemas de terceros** (proveedor de nube real, procesador de tarjetas).

## Regla de oro
**Si no puedes explicarlo y reproducirlo en vivo dentro del entorno autorizado,
no se entrega.** Todo el repositorio cumple este criterio: el entorno levanta con
un comando, los ataques y la detección se reproducen de forma determinista y la
evidencia se regenera.
