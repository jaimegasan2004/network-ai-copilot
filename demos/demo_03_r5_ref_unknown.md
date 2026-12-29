# Informe de Validación de Cambio — branch_ecmp_policy

*Política para la nueva topología sintética de 4 routers con ECMP (gw-hq, core-a, core-b, gw-branch), direccionamiento 172.16.x.x y filtro de salida ACL_BRANCH_OUT.*

## 1. Resumen Ejecutivo
- **Snapshot referencia:** `cand_routing_break` (Completo: `True`)
- **Snapshot candidato:** `ref_ecmp_ok` (Completo: `True`)
- **Límite configurado de trazas (`max_traces`):** `256`
- **Estado global:** **`UNKNOWN`**
- **Clasificación del cambio:** **`UNKNOWN_REFERENCE_POLICY_INDETERMINATE`**
- **Cumplimiento absoluto:** Referencia=`FAIL` | Candidato=`PASS`
- **Interpretación de impacto:** El candidato cumple todas las políticas evaluadas (cumplimiento absoluto PASS), pero la referencia es UNKNOWN en ['B3_RDP_DENY']: no se puede certificar PASS global sobre una comparación indeterminada.
- **Conteo por política (referencia):** PASS=0 | FAIL=2 | UNKNOWN=1
- **Conteo por política (candidato):** PASS=3 | FAIL=0 | UNKNOWN=0
- **Desglose simultáneo de transiciones:** regresiones=`[]` | correcciones=`['B1_SSH_ALLOW', 'B2_HTTP_ALLOW']` | preexistentes=`[]` | indeterminadas=`['B3_RDP_DENY']`
- **Incertidumbres registradas:** ref_unknown=`['B3_RDP_DENY']` | cand_unknown=`[]`
- **Diferencias funcionales observadas en alcance:** `True` (consultas nativas=`True`, impacto en políticas=`True`, fuentes=`['differential_reachability', 'routes_differential', 'policy_behavior_changes']`)
- **SHA-256 determinista:** `5b11ba051433c1b5629c228c4cfa29e8e45e746673b283e4db7955a150049353`
- **Huellas SHA-256 de entradas:** ref=`c22172b99bd9c978d4594cfba368d0050eb4762daa3b24b390665da174c4f93e` (6 archivos) | cand=`547b4ed9f9f75fabacbd75db891bdb2e2b8f8dc3d748b54faf765f6bd49f576a` (6 archivos) | política=`281f3c484597b5fa5f7b695ff0de540942469fd1e962c46bd769187d77bb3ad6`
- **Huellas SHA-256 de archivos analizados por Batfish:** ref=`c22172b99bd9c978d4594cfba368d0050eb4762daa3b24b390665da174c4f93e` (6 archivos) | cand=`547b4ed9f9f75fabacbd75db891bdb2e2b8f8dc3d748b54faf765f6bd49f576a` (6 archivos) | integridad_staging=`True`
- **Versiones:** Python=`3.14.1` | Pybatfish=`2026.09.17.3748` | Batfish=`2026.08.27.3685`

## 2. Completitud y Calidad de Parsing (Ambos Snapshots)
- **Referencia (`cand_routing_break`):** `complete=True` | nodos faltantes=`[]` | filtros faltantes=`0` | hosts desconectados=`[]` | bad_parse_files=`0` | parse warnings relevantes=`0` | initIssues=`0` | undefinedRefs=`0`
- **Candidato (`ref_ecmp_ok`):** `complete=True` | nodos faltantes=`[]` | filtros faltantes=`0` | hosts desconectados=`[]` | bad_parse_files=`0` | parse warnings relevantes=`0` | initIssues=`0` | undefinedRefs=`0`

## 3. Resultados por Política (PASS / FAIL / UNKNOWN)
| Política | Flujo | Esperado | Ref | Cand | Transición | Cobertura Cand (rec/disp) | Trazas Cand |
|---|---|---|---|---|---|---|---|
| `B1_SSH_ALLOW` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:22) | `allow` | `FAIL` | **`PASS`** | `REMEDIATED` | 2/2 (`complete=True`) | `ACCEPTED, ACCEPTED` |
| `B2_HTTP_ALLOW` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:80) | `allow` | `FAIL` | **`PASS`** | `REMEDIATED` | 2/2 (`complete=True`) | `ACCEPTED, ACCEPTED` |
| `B3_RDP_DENY` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:3389) | `deny` | `UNKNOWN` | **`PASS`** | `INDETERMINATE_REF_UNKNOWN_CAND_PASS` | 2/2 (`complete=True`) | `DENIED_OUT, DENIED_OUT` |

## 4. Evidencias Técnicas por Política
### `B1_SSH_ALLOW` — Permitir gestión SSH (TCP/22) desde host-hq (172.16.10.20) hacia host-branch (172.16.40.20)
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`FAIL`):** Tráfico permitido esperado pero ninguna traza fue ACCEPTED (disposiciones concluyentes observadas: ['NO_ROUTE']).
- **Candidato (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED.
- **Clasificación diferencial:** `REMEDIATED` (filas `differentialReachability`: `1`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `ACCEPTED`
  - Traza 2: `ACCEPTED`

### `B2_HTTP_ALLOW` — Permitir portal interno HTTP (TCP/80) desde host-hq hacia host-branch por todos los caminos ECMP
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`FAIL`):** Tráfico permitido esperado pero ninguna traza fue ACCEPTED (disposiciones concluyentes observadas: ['NO_ROUTE']).
- **Candidato (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED.
- **Clasificación diferencial:** `REMEDIATED` (filas `differentialReachability`: `1`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `ACCEPTED`
  - Traza 2: `ACCEPTED`

### `B3_RDP_DENY` — Bloquear RDP (TCP/3389) desde host-hq hacia host-branch mediante ACL_BRANCH_OUT
- **Modo de bloqueo exigido:** `any_filter` (`cualquier filtro`)
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`UNKNOWN`):** No se puede confirmar cumplimiento del bloqueo por filtro/ACL: disposiciones observadas ['NO_ROUTE'] (NO_ROUTE o disposición ambigua no constituye prueba suficiente de bloqueo por política).
- **Candidato (`PASS`):** Bloqueo explícito verificado por filtro en todas las trazas (2/2: ['DENIED_OUT']). [filtros observados: gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)]
- **Filtros de bloqueo observados (candidato):** `gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)`
- **Clasificación diferencial:** `INDETERMINATE_REF_UNKNOWN_CAND_PASS` (filas `differentialReachability`: `0`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `DENIED_OUT`
  - Traza 2: `DENIED_OUT`

## 5. Evidencias Diferenciales Globales (Consultas Nativas)
### Estado de consultas diferenciales
- **`compare_filters` (`INCOMPLETE`):** Alcance acotado a compare_filter_nodes=['gw-branch'] / compare_filter_names=['ACL_BRANCH_OUT'] (no cubre filtros nuevos ni nodos fuera del alcance).
- **`differential_reachability` (`EXECUTED`):** 3/3 políticas consultadas.
- **`interface_properties_differential` (`EXECUTED`):** Ejecutada sobre todas las interfaces comunes (filtros in/out, estado y Description).
- **`routes_differential` (`EXECUTED`):** Ejecutada sobre el inventario completo común.

- **`compareFilters` (`INCOMPLETE`):** `0` diferencia(s)
- **`routes` diferencial (`EXECUTED`):** `4` cambio(s) en RIB
  - `core-a` [`default`] `172.16.40.0/24` (`Only in Snapshot`): Ref(`None` / `None`) → Cand(`ospf` / `interface GigabitEthernet0/1 ip 10.103.0.2`)
  - `core-b` [`default`] `172.16.40.0/24` (`Only in Snapshot`): Ref(`None` / `None`) → Cand(`ospf` / `interface GigabitEthernet0/1 ip 10.104.0.2`)
  - `gw-hq` [`default`] `172.16.40.0/24` (`Only in Snapshot`): Ref(`None` / `None`) → Cand(`ospf` / `interface GigabitEthernet0/1 ip 10.101.0.2`)
  - `gw-hq` [`default`] `172.16.40.0/24` (`Only in Snapshot`): Ref(`None` / `None`) → Cand(`ospf` / `interface GigabitEthernet0/2 ip 10.102.0.2`)
- **Cambios de filtros ACL en interfaces (`Incoming`/`Outgoing_Filter_Name`):** `0` cambio(s)
- **Cambios cosméticos de `Description` en interfaces:** `[]`

## 6. Aviso Metodológico
> Este informe refleja exclusivamente **conectividad y filtrado modelados offline** dentro del alcance consultado en Batfish. No demuestra ausencia absoluta de impacto fuera de dicho alcance ni sustituye pruebas en plano físico, estado dinámico en tiempo real ni verificaciones de servicios de aplicación.
