# Informe de Validación de Cambio — lab01_specific_acl_policy

*Variante explícita M03 de LAB-01: migrar HTTP (80) a HTTPS (443) exigiendo identidad de destino host-branch y bloqueo explícito en gw-branch[GigabitEthernet0/2] ACL_BRANCH_OUT (out).*

## 1. Resumen Ejecutivo
- **Snapshot referencia:** `01_referencia` (Completo: `True`)
- **Snapshot candidato:** `02_candidato_ejercicio` (Completo: `True`)
- **Límite configurado de trazas (`max_traces`):** `256`
- **Estado global:** **`PASS`**
- **Clasificación del cambio:** **`PASS_REMEDIATED`**
- **Cumplimiento absoluto:** Referencia=`FAIL` | Candidato=`PASS`
- **Interpretación de impacto:** Todas las políticas cumplen en candidato con corrección(es) verificada(s): ['L2_HTTPS_ALLOW', 'L3_HTTP_DENY'].
- **Conteo por política (referencia):** PASS=2 | FAIL=2 | UNKNOWN=0
- **Conteo por política (candidato):** PASS=4 | FAIL=0 | UNKNOWN=0
- **Desglose simultáneo de transiciones:** regresiones=`[]` | correcciones=`['L2_HTTPS_ALLOW', 'L3_HTTP_DENY']` | preexistentes=`[]` | indeterminadas=`[]`
- **Diferencias funcionales observadas en alcance:** `True` (consultas nativas=`True`, impacto en políticas=`True`, fuentes=`['differential_reachability', 'compare_filters', 'policy_behavior_changes']`)
- **SHA-256 determinista:** `03c6c5aa2c3c19d6d0c25c70dd8043a69d754b1c25cc8614c5b290f9d83b3e39`
- **Huellas SHA-256 de entradas:** ref=`547b4ed9f9f75fabacbd75db891bdb2e2b8f8dc3d748b54faf765f6bd49f576a` (6 archivos) | cand=`7b52b942c5b7e8bc307334f43310dfb2e141658add9d1968793bedaaa04f25b1` (6 archivos) | política=`e04bd98524aa9bd5d6b4a479f4063b7ee97abb733e4de96582810c47b4836601`
- **Huellas SHA-256 de archivos analizados por Batfish:** ref=`547b4ed9f9f75fabacbd75db891bdb2e2b8f8dc3d748b54faf765f6bd49f576a` (6 archivos) | cand=`7b52b942c5b7e8bc307334f43310dfb2e141658add9d1968793bedaaa04f25b1` (6 archivos) | integridad_staging=`True`
- **Versiones:** Python=`3.14.1` | Pybatfish=`2026.09.17.3748` | Batfish=`2026.08.27.3685`

## 2. Completitud y Calidad de Parsing (Ambos Snapshots)
- **Referencia (`01_referencia`):** `complete=True` | nodos faltantes=`[]` | filtros faltantes=`0` | hosts desconectados=`[]` | bad_parse_files=`0` | parse warnings relevantes=`0` | initIssues=`0` | undefinedRefs=`0`
- **Candidato (`02_candidato_ejercicio`):** `complete=True` | nodos faltantes=`[]` | filtros faltantes=`0` | hosts desconectados=`[]` | bad_parse_files=`0` | parse warnings relevantes=`0` | initIssues=`0` | undefinedRefs=`0`

## 3. Resultados por Política (PASS / FAIL / UNKNOWN)
| Política | Flujo | Esperado | Ref | Cand | Transición | Cobertura Cand (rec/disp) | Trazas Cand |
|---|---|---|---|---|---|---|---|
| `L1_SSH_ALLOW` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:22) | `allow` | `PASS` | **`PASS`** | `UNCHANGED_COMPLIANT` | 2/2 (`complete=True`) | `ACCEPTED, ACCEPTED` |
| `L2_HTTPS_ALLOW` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:443) | `allow` | `FAIL` | **`PASS`** | `REMEDIATED` | 2/2 (`complete=True`) | `ACCEPTED, ACCEPTED` |
| `L3_HTTP_DENY` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:80) | `deny` | `FAIL` | **`PASS`** | `REMEDIATED` | 2/2 (`complete=True`) | `DENIED_OUT, DENIED_OUT` |
| `L4_RDP_DENY` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:3389) | `deny` | `PASS` | **`PASS`** | `UNCHANGED_COMPLIANT` | 2/2 (`complete=True`) | `DENIED_OUT, DENIED_OUT` |

## 4. Evidencias Técnicas por Política
### `L1_SSH_ALLOW` — Permitir SSH (TCP/22) desde host-hq hacia host-branch por todos los caminos ECMP
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED en destino 'host-branch'.
- **Candidato (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED en destino 'host-branch'.
- **Clasificación diferencial:** `UNCHANGED_COMPLIANT` (filas `differentialReachability`: `0`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `ACCEPTED`
  - Traza 2: `ACCEPTED`

### `L2_HTTPS_ALLOW` — Permitir HTTPS (TCP/443) desde host-hq hacia host-branch por todos los caminos ECMP
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`FAIL`):** Tráfico permitido esperado pero ninguna traza fue ACCEPTED (disposiciones concluyentes observadas: ['DENIED_OUT']).
- **Candidato (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED en destino 'host-branch'.
- **Clasificación diferencial:** `REMEDIATED` (filas `differentialReachability`: `1`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `ACCEPTED`
  - Traza 2: `ACCEPTED`

### `L3_HTTP_DENY` — Bloquear HTTP (TCP/80) exigiendo ACL_BRANCH_OUT en salida de gw-branch[GigabitEthernet0/2]
- **Modo de bloqueo exigido:** `specific_acl` (`gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)`)
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`FAIL`):** Vulneración de política de bloqueo: 2/2 trazas permitidas (['ACCEPTED']); disposiciones totales: ['ACCEPTED'].
- **Candidato (`PASS`):** Bloqueo verificado en la ACL exigida gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out) en todas las trazas (2/2).
- **Filtros de bloqueo observados (candidato):** `gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)`
- **Clasificación diferencial:** `REMEDIATED` (filas `differentialReachability`: `1`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `DENIED_OUT`
  - Traza 2: `DENIED_OUT`

### `L4_RDP_DENY` — Bloquear RDP (TCP/3389) exigiendo ACL_BRANCH_OUT en salida de gw-branch[GigabitEthernet0/2]
- **Modo de bloqueo exigido:** `specific_acl` (`gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)`)
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`PASS`):** Bloqueo verificado en la ACL exigida gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out) en todas las trazas (2/2).
- **Candidato (`PASS`):** Bloqueo verificado en la ACL exigida gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out) en todas las trazas (2/2).
- **Filtros de bloqueo observados (candidato):** `gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)`
- **Clasificación diferencial:** `UNCHANGED_COMPLIANT` (filas `differentialReachability`: `0`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `DENIED_OUT`
  - Traza 2: `DENIED_OUT`

## 5. Evidencias Diferenciales Globales (Consultas Nativas)
### Estado de consultas diferenciales
- **`compare_filters` (`INCOMPLETE`):** Alcance acotado a compare_filter_nodes=['gw-branch'] / compare_filter_names=['ACL_BRANCH_OUT'] (no cubre filtros nuevos ni nodos fuera del alcance).
- **`differential_reachability` (`EXECUTED`):** 4/4 políticas consultadas.
- **`interface_properties_differential` (`EXECUTED`):** Ejecutada sobre todas las interfaces comunes (filtros in/out, estado y Description).
- **`routes_differential` (`EXECUTED`):** Ejecutada sobre el inventario completo común.

- **`compareFilters` (`INCOMPLETE`):** `2` diferencia(s)
  - `gw-branch` / `ACL_BRANCH_OUT`: Ref(`permit tcp 172.16.10.0 0.0.0.255 172.16.40.0 0.0.0.255 eq 80`) → Cand(`deny ip any any`, acción `DENY`)
  - `gw-branch` / `ACL_BRANCH_OUT`: Ref(`deny ip any any`) → Cand(`permit tcp 172.16.10.0 0.0.0.255 172.16.40.0 0.0.0.255 eq 443`, acción `PERMIT`)
- **`routes` diferencial (`EXECUTED`):** `0` cambio(s) en RIB
- **Cambios de filtros ACL en interfaces (`Incoming`/`Outgoing_Filter_Name`):** `0` cambio(s)
- **Cambios cosméticos de `Description` en interfaces:** `[]`

## 6. Aviso Metodológico
> Este informe refleja exclusivamente **conectividad y filtrado modelados offline** dentro del alcance consultado en Batfish. No demuestra ausencia absoluta de impacto fuera de dicho alcance ni sustituye pruebas en plano físico, estado dinámico en tiempo real ni verificaciones de servicios de aplicación.
