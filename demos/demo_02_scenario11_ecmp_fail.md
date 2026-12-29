# Informe de Validación de Cambio — branch_ecmp_policy

*Política para la nueva topología sintética de 4 routers con ECMP (gw-hq, core-a, core-b, gw-branch), direccionamiento 172.16.x.x y filtro de salida ACL_BRANCH_OUT.*

## 1. Resumen Ejecutivo
- **Snapshot referencia:** `ref_ecmp_ok` (Completo: `True`)
- **Snapshot candidato:** `cand_ecmp_partial_block` (Completo: `True`)
- **Límite configurado de trazas (`max_traces`):** `256`
- **Estado global:** **`FAIL`**
- **Clasificación del cambio:** **`FAIL_NEW_REGRESSION`**
- **Cumplimiento absoluto:** Referencia=`PASS` | Candidato=`FAIL`
- **Interpretación de impacto:** Regresión(es) nueva(s) demostrada(s) en candidato: ['B2_HTTP_ALLOW'].
- **Conteo por política (referencia):** PASS=3 | FAIL=0 | UNKNOWN=0
- **Conteo por política (candidato):** PASS=2 | FAIL=1 | UNKNOWN=0
- **Desglose simultáneo de transiciones:** regresiones=`['B2_HTTP_ALLOW']` | correcciones=`[]` | preexistentes=`[]` | indeterminadas=`[]`
- **Diferencias funcionales observadas en alcance:** `True` (consultas nativas=`True`, impacto en políticas=`True`, fuentes=`['interface_filter_attachment_changes', 'policy_behavior_changes']`)
- **SHA-256 determinista:** `dca4ecaf9a2bfe6ed465ad61c32ccab885f31ba86c65ca671fedfdb03cd03a64`
- **Huellas SHA-256 de entradas:** ref=`547b4ed9f9f75fabacbd75db891bdb2e2b8f8dc3d748b54faf765f6bd49f576a` (6 archivos) | cand=`b70d44eb309eea9c415c0fbc18a7343b2af35c81123e42496a0e0e28b1889be5` (6 archivos) | política=`281f3c484597b5fa5f7b695ff0de540942469fd1e962c46bd769187d77bb3ad6`
- **Huellas SHA-256 de archivos analizados por Batfish:** ref=`547b4ed9f9f75fabacbd75db891bdb2e2b8f8dc3d748b54faf765f6bd49f576a` (6 archivos) | cand=`b70d44eb309eea9c415c0fbc18a7343b2af35c81123e42496a0e0e28b1889be5` (6 archivos) | integridad_staging=`True`
- **Versiones:** Python=`3.14.1` | Pybatfish=`2026.09.17.3748` | Batfish=`2026.08.27.3685`

## 2. Completitud y Calidad de Parsing (Ambos Snapshots)
- **Referencia (`ref_ecmp_ok`):** `complete=True` | nodos faltantes=`[]` | filtros faltantes=`0` | hosts desconectados=`[]` | bad_parse_files=`0` | parse warnings relevantes=`0` | initIssues=`0` | undefinedRefs=`0`
- **Candidato (`cand_ecmp_partial_block`):** `complete=True` | nodos faltantes=`[]` | filtros faltantes=`0` | hosts desconectados=`[]` | bad_parse_files=`0` | parse warnings relevantes=`0` | initIssues=`0` | undefinedRefs=`0`

## 3. Resultados por Política (PASS / FAIL / UNKNOWN)
| Política | Flujo | Esperado | Ref | Cand | Transición | Cobertura Cand (rec/disp) | Trazas Cand |
|---|---|---|---|---|---|---|---|
| `B1_SSH_ALLOW` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:22) | `allow` | `PASS` | **`PASS`** | `UNCHANGED_COMPLIANT` | 2/2 (`complete=True`) | `ACCEPTED, ACCEPTED` |
| `B2_HTTP_ALLOW` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:80) | `allow` | `PASS` | **`FAIL`** | `NEW_REGRESSION` | 2/2 (`complete=True`) | `ACCEPTED, DENIED_IN` |
| `B3_RDP_DENY` | `host-hq` (172.16.10.20 → 172.16.40.20 TCP:3389) | `deny` | `PASS` | **`PASS`** | `UNCHANGED_COMPLIANT` | 2/2 (`complete=True`) | `DENIED_OUT, DENIED_OUT` |

## 4. Evidencias Técnicas por Política
### `B1_SSH_ALLOW` — Permitir gestión SSH (TCP/22) desde host-hq (172.16.10.20) hacia host-branch (172.16.40.20)
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED.
- **Candidato (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED.
- **Clasificación diferencial:** `UNCHANGED_COMPLIANT` (filas `differentialReachability`: `0`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `ACCEPTED`
  - Traza 2: `ACCEPTED`

### `B2_HTTP_ALLOW` — Permitir portal interno HTTP (TCP/80) desde host-hq hacia host-branch por todos los caminos ECMP
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`PASS`):** Todas las trazas (2/2) terminaron en ACCEPTED.
- **Candidato (`FAIL`):** Fallo parcial multicamino (ECMP): 1/2 trazas ACCEPTED, pero 1/2 fallaron de forma concluyente (['DENIED_IN']).
- **Filtros de bloqueo observados (candidato):** `core-b[GigabitEthernet0/0]/ACL_CORE_B_BLOCK_HTTP(in)`
- **Clasificación diferencial:** `NEW_REGRESSION` (filas `differentialReachability`: `0`, estado consulta: `EXECUTED`)
- **Trazas en candidato:**
  - Traza 1: `ACCEPTED`
  - Traza 2: `DENIED_IN`

### `B3_RDP_DENY` — Bloquear RDP (TCP/3389) desde host-hq hacia host-branch mediante ACL_BRANCH_OUT
- **Modo de bloqueo exigido:** `any_filter` (`cualquier filtro`)
- **Identidad del flujo verificada:** Ref=`True` | Cand=`True`
- **Referencia (`PASS`):** Bloqueo explícito verificado por filtro en todas las trazas (2/2: ['DENIED_OUT']). [filtros observados: gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)]
- **Candidato (`PASS`):** Bloqueo explícito verificado por filtro en todas las trazas (2/2: ['DENIED_OUT']). [filtros observados: gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)]
- **Filtros de bloqueo observados (candidato):** `gw-branch[GigabitEthernet0/2]/ACL_BRANCH_OUT(out)`
- **Clasificación diferencial:** `UNCHANGED_COMPLIANT` (filas `differentialReachability`: `0`, estado consulta: `EXECUTED`)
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
- **`routes` diferencial (`EXECUTED`):** `0` cambio(s) en RIB
- **Cambios de filtros ACL en interfaces (`Incoming`/`Outgoing_Filter_Name`):** `1` cambio(s)
  - `core-b[GigabitEthernet0/0]` (`in`): `None` → `ACL_CORE_B_BLOCK_HTTP`
- **Cambios cosméticos de `Description` en interfaces:** `[]`

## 6. Aviso Metodológico
> Este informe refleja exclusivamente **conectividad y filtrado modelados offline** dentro del alcance consultado en Batfish. No demuestra ausencia absoluta de impacto fuera de dicho alcance ni sustituye pruebas en plano físico, estado dinámico en tiempo real ni verificaciones de servicios de aplicación.
