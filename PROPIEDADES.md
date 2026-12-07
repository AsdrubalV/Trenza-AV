# Trenza-AV 0.4 — Propiedades, codificaciones y límites

Este documento fija qué pretende garantizar el prototipo, qué no, y el
formato exacto de cada dato. Las cifras y cadenas que aparecen aquí se
comprueban contra el código en `tests/test_docs.py`.

## 1. Qué se afirma y qué no

| Parte | Propiedad buscada | Estado |
|---|---|---|
| Acuerdo de clave | La clave de sesión se mantiene secreta frente a un atacante activo (IND-CCA) mientras al menos uno de los tres componentes resista | Intención de diseño. Sigue la forma de NIST SP 800-227, ecuación (15). **Sin demostración propia** para tres componentes |
| Acuerdo de clave con PSK (suites `0x06` y `0x07`) | La clave de sesión se mantiene secreta aunque caigan los tres componentes, mientras la clave precompartida siga secreta | Intención de diseño. Comprobado que la clave depende de la PSK. **Sin demostración** |
| Acuerdo de clave | La clave queda atada a cada texto cifrado, cada clave pública y la suite | Comprobado con pruebas de dependencia. No demostrado formalmente como propiedad de ligadura |
| Firma | Las propiedades de SLH-DSA según FIPS 205 | Heredadas. La firma es la del algoritmo estándar, sin modificar |
| Canal | Confidencialidad e integridad de AES-256-GCM, con rechazo de registros repetidos o desordenados | Uso estándar de la primitiva. El conjunto no está analizado |
| Handshake | Ninguna | **Solo demostración.** No se hace ninguna afirmación de seguridad |

**No se afirma:**

- Que el combinador de tres componentes sea seguro. La demostración que
  cita la norma cubre dos componentes KEM en el modelo de oráculo aleatorio.
- Resistencia a canales laterales ni ejecución en tiempo constante.
- Que la versión de HQC de la biblioteca coincida con el estándar final
  (FIPS 207, aún sin publicar).
- Nada sobre el efecto de resultados criptoanalíticos recientes o no
  publicados, ni sobre curvas elípticas ni sobre retículos.
- Que mezclar la clave precompartida de esta forma sea seguro. La norma
  advierte que los esquemas con claves precompartidas son más complejos
  que el caso de dos componentes.
- Interoperabilidad con `draft-preussmattsson-tls-hqckem`, que usa los
  mismos componentes pero concatena los secretos dentro de TLS 1.3.

## 2. Supuestos de los que depende

| Componente | Supuesto | Resiste a un computador cuántico |
|---|---|---|
| X448 | Logaritmo discreto en Curve448 | No |
| ML-KEM | Module-LWE (retículos) | Se cree que sí |
| HQC | Descodificación de síndromes en códigos cuasicíclicos | Se cree que sí |
| Combinador | SHA3-256 modelado como oráculo aleatorio | Se cree que sí |
| SLH-DSA | Propiedades de SHAKE256 | Se cree que sí |
| Clave precompartida | Que sea aleatoria y solo la conozcan las dos partes | Sí: no depende de matemática de clave pública |

Consecuencias:

- El acuerdo de clave necesita que resista uno de los tres primeros **y**
  además SHA3-256.
- En las suites con PSK basta con que resista uno de los tres componentes
  **o** que la clave precompartida siga secreta. SHA3-256 sigue siendo
  necesario en todos los casos.
- La identidad depende de un solo supuesto: la familia SHA-3. Si cayera,
  caerían a la vez la firma y el combinador.
- En las suites con PSK, quien no la conozca no puede completar el
  handshake aunque presente una firma válida.

## 3. Orden y codificaciones fijados

### 3.1 Orden de los componentes

Siempre **X448, ML-KEM, HQC**. Ese orden rige la clave pública, el texto
cifrado, la clave secreta y las entradas del combinador.

### 3.2 Tamaños por suite (bytes)

| | Suite `0x04` (nivel 3) | Suite `0x05` (nivel 5) |
|---|---|---|
| Componentes | X448 + ML-KEM-768 + HQC-192 | X448 + ML-KEM-1024 + HQC-256 |
| Clave pública X448 | 56 | 56 |
| Clave pública ML-KEM | 1.184 | 1.568 |
| Clave pública HQC | 4.514 | 7.237 |
| **Clave pública compuesta** | **5.754** | **8.861** |
| Texto cifrado X448 | 56 | 56 |
| Texto cifrado ML-KEM | 1.088 | 1.568 |
| Texto cifrado HQC | 8.978 | 14.421 |
| **Texto cifrado compuesto** | **10.122** | **16.045** |
| Secreto X448 / ML-KEM / HQC | 56 / 32 / 32 | 56 / 32 / 32 |
| Clave de sesión | 32 | 32 |
| Firma | SLH-DSA-SHAKE-192s | SLH-DSA-SHAKE-256s |
| Clave pública de firma | 48 | 64 |
| **Firma** | **16.224** | **29.792** |

Las suites `0x06` y `0x07` tienen exactamente los mismos tamaños que
`0x04` y `0x05`. La clave precompartida mide 32 bytes y nunca viaja por la
red.

### 3.3 Claves y texto cifrado compuestos

Concatenación directa, sin separadores, porque cada campo tiene tamaño fijo
dentro de una suite:

```
clave_pública  = ek_X448 || ek_ML-KEM || ek_HQC
texto_cifrado  = c_X448  || c_ML-KEM  || c_HQC
clave_secreta  = sk_X448 || sk_ML-KEM || sk_HQC || clave_pública
```

Una entrada de longitud distinta a la de la suite se rechaza.

### 3.4 Combinador

```
K = SHA3-256( L(K1) || L(K2) || L(K3)
           || L(c1) || L(c2) || L(c3)
           || L(ek1) || L(ek2) || L(ek3)
           || L(domain_sep) )

L(x) = longitud de x en 4 bytes, big-endian, seguida de x
```

Los índices 1, 2 y 3 son X448, ML-KEM y HQC. El separador de dominio es la
cadena ASCII exacta:

```
Trenza-KEM-v2/suite-04/X448+ML-KEM-768+HQC-192/SP800-227-eq15/SHA3-256
Trenza-KEM-v2/suite-05/X448+ML-KEM-1024+HQC-256/SP800-227-eq15/SHA3-256
```

Identifica componentes, orden, parámetros, combinador y función hash.

En las suites con clave precompartida, la PSK entra como un secreto más,
inmediatamente después de `K3`:

```
K = SHA3-256( L(K1) || L(K2) || L(K3) || L(PSK)
           || L(c1) || L(c2) || L(c3)
           || L(ek1) || L(ek2) || L(ek3)
           || L(domain_sep) )
```

con estos separadores de dominio:

```
Trenza-KEM-v2/suite-06/X448+ML-KEM-768+HQC-192+PSK/SP800-227-eq15/SHA3-256
Trenza-KEM-v2/suite-07/X448+ML-KEM-1024+HQC-256+PSK/SP800-227-eq15/SHA3-256
```

Como el separador es distinto, las mismas entradas nunca producen la misma
clave con y sin PSK.

### 3.5 X448 como componente

X448 es un intercambio Diffie-Hellman (RFC 7748), no un KEM:

| Papel en el combinador | Valor |
|---|---|
| `K1` | Salida directa de X448, 56 bytes |
| `c1` | Clave pública efímera de quien encapsula |
| `ek1` | Clave pública de quien desencapsula |

Si el punto recibido es degenerado, la operación falla con error.

### 3.6 Firma

La firma son los bytes que produce SLH-DSA, sin prefijo ni envoltorio. El
mensaje se firma tal cual. La cadena de contexto de FIPS 205 es:

```
Trenza-Sig-v2/suite-04/SLH-DSA-SHAKE-192s
Trenza-Sig-v2/suite-05/SLH-DSA-SHAKE-256s
Trenza-Sig-v2/suite-06/SLH-DSA-SHAKE-192s
Trenza-Sig-v2/suite-07/SLH-DSA-SHAKE-256s
```

### 3.7 Mensajes del handshake (solo demostración)

| Mensaje | Campos | Suites `0x04` y `0x06` | Suites `0x05` y `0x07` |
|---|---|---|---|
| ClientHello | versión (1) · suite (1) · aleatorio (32) · clave pública compuesta | 5.788 | 8.895 |
| ServerHello | versión (1) · suite (1) · aleatorio (32) · texto cifrado compuesto · confirmación (32) · firma | 26.412 | 45.903 |
| ClientFinished | confirmación (32) | 32 | 32 |

El byte de versión es `0x01`.

### 3.8 Registro del canal

```
registro = contador (8 bytes, big-endian) || AES-256-GCM(texto) con etiqueta de 16 bytes
nonce    = 00 00 00 00 || contador
datos asociados = contador || datos asociados de la aplicación
```

## 4. Reglas de uso

- **Las claves no se comparten con otros usos.** Una clave de firma de
  Trenza-AV no firma en ningún otro protocolo. Las claves de los
  componentes del acuerdo no se usan por separado.
- **La clave efímera del acuerdo se usa una sola vez.**
- **La suite se configura, no se negocia.** Cada extremo acepta solo la
  suya.
- **Las suites retiradas se rechazan siempre:** `0x01`, `0x02` y `0x03`.
- **Un identificador de suite no se redefine.** Todo cambio de algoritmos
  recibe un identificador nuevo.
- **La clave precompartida** (suites `0x06` y `0x07`):
  - Mide exactamente 32 bytes y es aleatoria y uniforme. Nunca una
    contraseña ni algo derivado de una sin un derivador adecuado.
  - Se entrega por un canal distinto del que se quiere proteger.
  - Una PSK por cada par de partes; no se reutiliza con terceros ni en
    otros protocolos.
  - Una suite con PSK no funciona sin ella, y una suite sin PSK rechaza
    que se le pase una: no hay modo en que la PSK se ignore en silencio.
  - Si la PSK se filtra, la intención de diseño es que la seguridad
    vuelva a ser la de la suite equivalente sin PSK, no menor.
- **Fallos de desencapsulación.** ML-KEM y HQC no devuelven error ante un
  texto cifrado alterado: entregan un secreto distinto, y el fallo aparece
  después, al confirmar la clave. X448 devuelve error solo si el punto
  recibido es degenerado; en otro caso también entrega un secreto distinto.

## 5. Qué falta para una caracterización real

1. Una demostración para el combinador de tres componentes que trate los
   fallos de desencapsulación de HQC y fije el modelo de adversario.
2. Vectores de prueba con entradas y salidas fijas.
3. Sustituir el handshake por un protocolo analizado, como TLS 1.3, o
   analizar este.
4. Revisión de la implementación por especialistas.
5. Revisar tamaños y nombres cuando se publique FIPS 207.
6. Un análisis del combinador con clave precompartida, y un mecanismo
   para identificar y rotar las PSK.

## 6. Origen de las decisiones

La versión 0.3 recoge la revisión pública del prototipo en la lista
pqc-forum del NIST (hilo "Trenza-AV: three-family hybrid prototype",
diciembre de 2026):

| Recomendación recibida | Aplicada en 0.3 |
|---|---|
| Usar X448 en lugar de la curva de 255 bits | Sí |
| Seguir la construcción de SP 800-227, ecuación (15), con SHA-3 | Sí |
| Usar SLH-DSA sola en lugar de una firma compuesta | Sí |
| Fijar orden, codificaciones e identificación de parámetros | Sí, en este documento |
| Tratar el protocolo como parte de la criptografía | Parcial: el handshake queda marcado como demostración |
| Demostrar las propiedades de la construcción concreta | No |

Las recomendaciones recibidas no implican que sus autores respalden este
prototipo.

La versión 0.4 añade las suites con clave precompartida. Esa adición no
procede de la revisión del foro; sigue la idea de los híbridos con clave
precompartida que describe `draft-preussmattsson-tls-hqckem`.
