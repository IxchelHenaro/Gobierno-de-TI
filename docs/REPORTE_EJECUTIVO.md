# Reporte ejecutivo — Evaluación de seguridad de Finvia (staging)
**Para:** Dirección / Alta gerencia de Finvia · **De:** Equipo 10 (6CV1, ESCOM-IPN)
**Fecha:** diciembre de 2026 · **Clasificación:** Confidencial — uso interno

## Qué hicimos
Evaluamos la seguridad del entorno de pruebas de pagos de Finvia
(`finvia-staging.internal`, autorizado y de laboratorio) recorriendo el ciclo
completo: lo atacamos de forma controlada, montamos su detección y definimos cómo
gobernarlo. El ejercicio fue de **caja gris** (con una cuenta de cliente normal) y
excluyó producción, datos reales y servicios de terceros.

## Hallazgo principal (en lenguaje de negocio)
**Con una cuenta de cliente básica es posible tomar el control administrativo del
entorno y acceder a los datos de todos los clientes.** Esto ocurre por una
combinación de debilidades en la autenticación y el control de acceso. En una
fintech regulada, esto se traduce en riesgo de **fraude, fuga de datos personales
y financieros, e incumplimiento ante CNBV/Banxico**.

## Resultados clave
- **6 vulnerabilidades**: 2 **críticas**, 3 **altas**, 1 media (CVSS v3.1).
- Demostramos una cadena real: cliente → ver datos ajenos → robar **credenciales
  de la nube** → controlar la cuenta de administrador → **exportar toda la base**.
- Montamos un monitoreo que **detecta hoy el 100 %** de los ataques probados
  (17 alertas, 10 de 10 técnicas), con un plan de respuesta a incidentes.

## Riesgos prioritarios y recomendación
| Prioridad | Riesgo | Acción | Plazo |
|---|---|---|---|
| 1 | Toma de cuenta admin (login sin límites) | Límite de intentos + **MFA** | ≤ 90 días |
| 2 | Suplantación por tokens inseguros | Corregir firma JWT, rotar secretos | ≤ 90 días |
| 3 | Salto a la nube (SSRF) y secretos expuestos | Segmentar red, gestor de secretos | ≤ 90 días |
| 4 | Fuga de datos de clientes (control de acceso) | Verificación de propiedad por petición | ≤ 90 días |

Todas las acciones caben en el **apetito de riesgo** de la organización
(críticos/altos en ≤ 90 días) y no requieren inversión mayor, sino corrección de
configuración y de controles de autenticación/acceso.

## Conclusión
El entorno es **defendible**: las fallas son conocidas, priorizadas y con
remediación clara. Recomendamos ejecutar las cuatro acciones dentro de 90 días,
mantener el monitoreo ya construido y avanzar hacia la **arquitectura de Confianza
Cero** propuesta. El detalle técnico está en el reporte final.
