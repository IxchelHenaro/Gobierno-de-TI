# Arquitectura de seguridad de referencia — Confianza Cero (Zero Trust)

**Responsable de la fase:** Aguilar Solorzano Axel Yahel · **Equipo 10 · 6CV1**
**Base:** NIST SP 800-207 (Zero Trust Architecture). Principio rector:
**"nunca confiar, siempre verificar"** — ninguna petición es confiable por
provenir de la red interna.

## 1. Problema con la arquitectura actual (observado en Fase 1)
El entorno actual asume que "dentro de la red = confiable", lo que permitió la
cadena SSRF→IMDS→bucket (FINV-001/006) y que un token forjado accediera a datos
admin (FINV-004/005). La autenticación es débil y no hay verificación por
petición ni segmentación de egress.

```mermaid
flowchart LR
    C[Cliente] --> APP[API de pagos]
    APP -->|sin restriccion de egress| IMDS[(Metadata IMDS)]
    APP -->|sin auth| S3[(Bucket interno)]
    APP --> DB[(BD)]
    style IMDS fill:#ffd5d5,stroke:#c1121f
    style S3 fill:#ffd5d5,stroke:#c1121f
```

## 2. Principios de Zero Trust aplicados a Finvia
1. **Identidad fuerte y verificada por petición:** MFA, tokens de vida corta,
   firma asimétrica; validar identidad y autorización en **cada** solicitud
   *(remedia FINV-003/004/005)*.
2. **Mínimo privilegio y microsegmentación:** cada servicio solo habla con lo que
   necesita; la app de pagos **no** puede alcanzar IMDS ni el bucket *(FINV-001/006)*.
3. **Autorización dinámica (PDP/PEP):** un *Policy Decision Point* evalúa cada
   acceso según identidad, rol resuelto en servidor, contexto y riesgo; un
   *Policy Enforcement Point* lo aplica *(FINV-002/005)*.
4. **Asumir la brecha / monitoreo continuo:** toda petición se registra y evalúa
   (el SIEM de la Fase 2 es el plano de telemetría) *(R-08)*.
5. **Gestión de secretos centralizada:** secretos en Vault/KMS, nunca en archivos
   ni con valores débiles *(FINV-004/006)*.

## 3. Arquitectura objetivo
```mermaid
flowchart TB
    subgraph Identidad
      IDP[IdP + MFA]
      PDP[PDP - politicas de acceso]
    end
    subgraph Perimetro_de_identidad
      GW[API Gateway / PEP\nmTLS + validacion JWT RS256]
    end
    C[Cliente] -->|MFA| IDP
    C --> GW
    GW -->|consulta decision| PDP
    GW -->|autorizado, minimo privilegio| APP[API de pagos]
    APP -->|solo destinos permitidos| DB[(BD cifrada)]
    APP -->|token IMDSv2, rol minimo| CLOUD[Servicios de nube]
    APP -->|secretos en runtime| VAULT[(Gestor de secretos)]
    APP -. egress bloqueado .-x IMDS[(Metadata)]
    APP -. sin acceso directo .-x S3PRIV[(Bucket privado)]
    APP --> LOG[Telemetria -> SIEM]
    LOG --> SOC[SOC / Deteccion y Respuesta]
    style IMDS fill:#d5f5d5,stroke:#1a7f37
    style S3PRIV fill:#d5f5d5,stroke:#1a7f37
```

## 4. Componentes y controles
| Componente ZT | Función | Control ISO/NIST | Mitiga |
|---|---|---|---|
| IdP + MFA | Identidad fuerte por petición | A.8.5 / PR.AC-7 | FINV-003 |
| API Gateway (PEP) + mTLS | Punto único de aplicación de políticas | A.8.20-23 / PR.AC-5 | FINV-001/005 |
| PDP (políticas RBAC/ABAC) | Decisión de autorización dinámica | A.5.15, A.8.3 / PR.AC-4 | FINV-002/005 |
| JWT RS256 + vida corta | Tokens verificables, sin `alg=none` | A.8.24 / PR.DS-2 | FINV-004 |
| Microsegmentación / egress | La app no alcanza IMDS/almacenamiento | A.8.22 / PR.PT-4 | FINV-001/006 |
| Gestor de secretos (Vault/KMS) | Secretos fuera del código | A.8.24, A.8.9 / PR.DS-1 | FINV-006 |
| IMDSv2 + rol mínimo | Metadatos con token y permisos acotados | A.5.23 / PR.AC-6 | FINV-001 |
| SIEM + SOC | Monitoreo y respuesta continuos | A.8.15/16 / DE.CM-1 | R-08 |

## 5. Hoja de ruta de adopción (alineada al apetito de riesgo)
1. **0–30 días:** rechazar `alg=none` y rotar secretos; rate limiting + bloqueo;
   verificación de propiedad (quick wins de FINV-002/003/004).
2. **30–60 días:** gestor de secretos, bucket privado, IMDSv2, egress controlado.
3. **60–90 días:** API Gateway con PEP, MFA en privilegiadas, PDP con políticas.
4. **Continuo:** afinamiento del SIEM, re-pentest y revisión trimestral del SGSI.
