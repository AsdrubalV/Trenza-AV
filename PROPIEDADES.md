# Trenza-AV 0.5.1 — Propiedades, codificaciones y límites

Este documento fija qué pretende garantizar el prototipo, qué no, y el
formato exacto de cada dato. Las cifras y cadenas que aparecen aquí se
comprueban contra el código en `tests/test_docs.py`.

La referencia de la construcción congelada es `SPEC.md`, en inglés. Si los
dos documentos difieren, vale `SPEC.md`.

## 1. Qué se afirma y qué no

| Parte | Propiedad buscada | Estado |
|---|---|---|
| Acuerdo de clave | La clave de sesión se mantiene secreta frente a un atacante activo (IND-CCA) mientras al menos uno de los tres componentes resista, en las dos partes de 1.2 | Intención de diseño. Sigue la forma de NIST SP 800-227, ecuación (15). **Sin demostración propia** para tres componentes |
| Acuerdo de clave con PSK (suites `0x06` y `0x07`) | Dos propiedades distintas, cada una en su propio modelo: ver 1.1 | Intención de diseño. Comprobado que la clave depende de la PSK. **Sin demostración** |
| Acuerdo de clave | La clave queda atada a cada texto cifrado, cada clave pública y la suite | Comprobado con pruebas de dependencia. No demostrado formalmente como propiedad de ligadura |
| Firma | Las propiedades de SLH-DSA según FIPS 205 | Heredadas. La firma es la del algoritmo estándar, sin modificar |
| Canal | Confidencialidad e integridad de AES-256-GCM, con rechazo de registros repetidos o desordenados | Uso estándar de la primitiva. El conjunto no está analizado |
| Handshake | Ninguna | **Solo demostración.** No se hace ninguna afirmación de seguridad |

### 1.1 Las dos propiedades de las suites con clave precompartida

Hasta la versión 0.4 este documento decía que con PSK «basta con que
resista uno de los tres componentes o que la clave precompartida siga
secreta», y que «quien no la conozca no puede completar el handshake aunque
presente una firma válida». Las dos frases mezclaban modelos distintos. La
formulación que sigue es la que propuso Raymond Chang en la revisión
pública del prototipo (pqc-forum, 7 de diciembre de 2026).

**Propiedad A. Establecimiento de clave.**

- Mientras resista al menos uno de los tres componentes, la propiedad es la
  de las suites sin PSK: la del acuerdo de clave de clave pública.
- Si caen los tres, lo que queda **no** es seguridad de clave pública. Es
  establecimiento de clave autenticado bajo una clave precompartida
  (la clave de sesión la conocen solo quienes tienen la PSK).
- Esa segunda propiedad solo vale bajo los supuestos de la PSK:
  1. Entropía real: 32 bytes aleatorios y uniformes.
  2. No se reutiliza más allá de lo que el combinador ata. El combinador
     ata textos cifrados, claves públicas y suite; no ata la identidad de
     las partes. De ahí la regla de una PSK por cada par de partes.
  3. Se almacena de forma segura en los dos extremos.
- Es un cambio de modelo de amenaza, no un añadido a la demostración del
  acuerdo de clave. La PSK no refuerza el argumento de clave pública: lo
  sustituye por uno simétrico cuando aquel falla.
- En ese modelo no hay secreto hacia adelante respecto de la PSK: quien
  grabe el tráfico, rompa los tres componentes y obtenga la PSK más tarde,
  recupera la clave de sesión.

**Propiedad B. Identidad.**

- La identidad del servidor queda autenticada por SLH-DSA **y** por una
  confirmación de clave ligada a la PSK.
- Que un servidor con firma válida pero sin la PSK no pueda terminar la
  sesión es una propiedad de la confirmación de clave, no de la firma. La
  firma dice lo mismo en las suites con PSK y sin ella.
- La confirmación del cliente es la única autenticación del cliente:
  demuestra que conoce la PSK, no quién es.
- La confirmación de clave pertenece al handshake, que es solo
  demostración. La propiedad B se observa en las pruebas, pero no está
  analizada.

### 1.2 La afirmación de secreto, en dos partes

Hasta la versión 0.5 la afirmación era una sola: basta un componente más
SHA3-256 como oráculo aleatorio. Desde la 0.5.1 se escribe en dos partes,
porque cada una necesita su propia demostración (`SPEC.md`, sección 9.1):

- **Parte clásica (Claim C).** Frente a un atacante clásico, la clave es
  secreta si X448 cumple el supuesto de Diffie-Hellman fuerte y SHA3-256 se
  modela como oráculo aleatorio.
- **Parte cuántica (Claim Q).** Frente a un atacante cuántico, la clave es
  secreta si ML-KEM o HQC es un KEM seguro (IND-CCA2) con probabilidad de
  fallo despreciable para todo mensaje, y SHA3-256, con la disposición de
  entradas de 3.4, es una función pseudoaleatoria cuando su clave es el
  secreto de ese componente y el atacante elige todo lo demás.

La parte cuántica evita el oráculo aleatorio a propósito: la versión de
CryptoVerif válida frente a atacantes cuánticos (Blanchet y Jacomme, CSF
2024) no admite el oráculo aleatorio cuántico. Ninguna de las dos partes
está demostrada.

### 1.3 No se afirma

- Que el combinador de tres componentes sea seguro. La demostración que
  cita la norma cubre dos componentes KEM en el modelo de oráculo aleatorio.
- Resistencia a canales laterales ni ejecución en tiempo constante.
- Que la versión de HQC de la biblioteca coincida con el estándar final
  (FIPS 207, aún sin publicar).
- Nada sobre el efecto de resultados criptoanalíticos recientes o no
  publicados, ni sobre curvas elípticas ni sobre retículos.
- Que SHA3-256 tenga la propiedad que pide la parte cuántica de 1.2.
- Que mezclar la clave precompartida de esta forma sea seguro. La norma
  advierte que los esquemas con claves precompartidas son más complejos
  que el caso de dos componentes.
- Interoperabilidad con `draft-preussmattsson-tls-hqckem`, que usa los
  mismos componentes pero concatena los secretos dentro de TLS 1.3.
- Conformidad con `draft-irtf-cfrg-hybrid-kems`: ver la sección 6.

## 2. Supuestos de los que depende

| Componente | Supuesto | Resiste a un computador cuántico |
|---|---|---|
| X448 | Logaritmo discreto en Curve448 | No |
| ML-KEM | Module-LWE (retículos) | Se cree que sí |
| HQC | Descodificación de síndromes en códigos cuasicíclicos | Se cree que sí |
| Combinador | SHA3-256 modelado como oráculo aleatorio | Se cree que sí |
| SLH-DSA | Propiedades de SHAKE256 | Se cree que sí |
| Clave precompartida | Que sea aleatoria, se guarde bien y solo la conozcan las dos partes | Sí: no depende de matemática de clave pública |

Consecuencias:

- El acuerdo de clave necesita que resista uno de los tres primeros **y**
  además SHA3-256.
- En las suites con PSK, si caen los tres componentes queda la propiedad A
  de 1.1, en su propio modelo. SHA3-256 sigue siendo necesario en todos los
  casos.
- La identidad depende de un solo supuesto: la familia SHA-3. Si cayera,
  caerían a la vez la firma y el combinador.

### 2.1 Qué propiedad del hash usa cada parte

Todo el prototipo descansa en una sola familia de funciones hash (Keccak:
SHA-3 y SHAKE). Raymond Chang señaló en la revisión que eso es aceptable y
que no conviene poner un segundo hash dentro de la construcción; lo que
hay que hacer es dejar escrito qué propiedad usa cada parte, para que un
resultado contra Keccak tenga un alcance definido.

| Uso | Función | Propiedad en la que descansa | Qué se pierde si esa propiedad falla |
|---|---|---|---|
| Combinador: secreto de la clave | SHA3-256 | Comportamiento de oráculo aleatorio (o de función pseudoaleatoria) sobre las entradas | El secreto de la clave de sesión, aunque resistan los tres componentes |
| Combinador: ligadura de la clave | SHA3-256 | Resistencia a colisiones. Con salida de 256 bits son 128 bits como máximo, también en las suites de nivel 5 | La ligadura de la clave a textos cifrados y claves públicas. El secreto no depende de esto |
| Firma SLH-DSA | SHAKE256 | Resistencia a colisiones y a segunda preimagen, más comportamiento pseudoaleatorio en las llamadas internas | La identidad: firmas falsas |
| Handshake: resumen de la transcripción | SHA3-512 | Resistencia a colisiones (256 bits) | Dos transcripciones distintas darían las mismas claves y confirmaciones |
| Handshake: derivación de claves | HKDF con HMAC-SHA3-256 | Comportamiento pseudoaleatorio de HMAC | Las claves del canal y de confirmación |
| Handshake: confirmaciones | HMAC-SHA3-256 | Que la etiqueta no se pueda falsificar sin la clave | La confirmación de clave, y con ella la propiedad B de 1.1 |
| Interior de ML-KEM y HQC | SHA-3 y SHAKE, según sus especificaciones | Las que exige cada especificación. No se analizan aquí | Afecta a esos dos componentes. X448 no usa ningún hash |
| Canal | AES-256-GCM | No usa la familia Keccak | — |

Las filas del combinador (secreto) y de la firma siguen la formulación de
Raymond Chang. La fila de ligadura sigue el análisis de
`draft-irtf-cfrg-hybrid-kems-12`, sección 6.4.2. El resto es lectura propia
del código y no ha sido revisado.

Alcance de un fallo:

- Un ataque de colisiones contra Keccak afecta a la firma, a la ligadura
  del combinador y al resumen de la transcripción. No implica por sí solo
  la pérdida del secreto de la clave de sesión, pero invalida el modelo de
  oráculo aleatorio en el que se apoya ese argumento.
- Un fallo del comportamiento pseudoaleatorio afecta al secreto de la clave
  y a las claves derivadas.
- Solo X448 y AES-256-GCM quedan fuera de la familia Keccak.

La función hash es un parámetro con nombre, no una constante escondida: la
del combinador figura en el separador de dominio (`…/SHA3-256`) y la de la
firma en el nombre del algoritmo de la suite. Sustituir cualquiera de las
dos es un cambio de suite: identificador nuevo y retirada del anterior.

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
clave con y sin PSK. Ningún separador es sufijo de otro.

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

El byte de versión es `0x02`. El valor `0x01`, de las versiones hasta la
0.4, se rechaza.

Qué se firma y de qué dependen las claves:

```
transcripción = L("Trenza-HS-v2") || L(ClientHello) || L(núcleo) || L(identidad)
núcleo        = versión || suite || aleatorio || texto cifrado compuesto
identidad     = clave pública de firma del servidor

firma         = SLH-DSA(transcripción)
resumen       = SHA3-512(transcripción)                       64 bytes
clave_x       = HKDF-SHA3-256(secreto = K, sal = resumen,
                              info = "Trenza-HS-v2 " || etiqueta_x)
conf_servidor = HMAC-SHA3-256(clave_conf_servidor, "server" || resumen)
final         = SHA3-512(resumen || conf_servidor || firma)
conf_cliente  = HMAC-SHA3-256(clave_conf_cliente, "client" || final)
```

Las cuatro etiquetas son `client to server`, `server to client`,
`server confirm` y `client confirm`.

- El servidor firma la transcripción completa. No se calcula un resumen
  antes de firmar: SLH-DSA hace su propio resumen interno, del tamaño que
  corresponde a su nivel.
- Hasta la versión 0.4 se firmaba un resumen SHA3-256 de 32 bytes. Eso
  limitaba la firma a los 128 bits de resistencia a colisiones de ese
  resumen, por debajo de los niveles 3 y 5.
- El resumen que entra en las claves y en las confirmaciones pasó de 256 a
  512 bits por la misma razón.
- Los tamaños de los mensajes no cambian.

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
- **Un identificador de suite no se redefine.** Todo cambio de algoritmos,
  incluida la función hash del combinador o de la firma, recibe un
  identificador nuevo.
- **La clave precompartida** (suites `0x06` y `0x07`):
  - Mide exactamente 32 bytes y es aleatoria y uniforme. Nunca una
    contraseña ni algo derivado de una sin un derivador adecuado.
  - Se entrega por un canal distinto del que se quiere proteger.
  - Una PSK por cada par de partes; no se reutiliza con terceros ni en
    otros protocolos.
  - Se almacena con el mismo cuidado que una clave secreta.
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
2. Vectores de prueba de generación de claves y encapsulación. Desde la
   0.5.1 existen los del combinador (`vectors/combiner.json`); los demás
   no se pueden fijar porque la biblioteca no admite semilla.
3. Sustituir el handshake por un protocolo analizado, como TLS 1.3, o
   analizar este. De él depende la propiedad B de 1.1.
4. Revisión de la implementación por especialistas.
5. Revisar tamaños y nombres cuando se publique FIPS 207.
6. Un análisis del combinador con clave precompartida en su propio modelo
   (propiedad A de 1.1), y un mecanismo para identificar y rotar las PSK.
7. Generar las claves de los componentes a partir de una sola semilla,
   como pide por defecto `draft-irtf-cfrg-hybrid-kems`. La biblioteca usada
   no lo permite.
8. Una cota de fallos de HQC válida para todo mensaje. D. Kirtchakov
   señaló en pqc-forum (15 de diciembre de 2026) que la especificación de
   HQC calcula su tasa de fallos para un mensaje al azar, y que por la regla
   de desempate del decodificador el fallo depende del mensaje. No describe
   ningún ataque. En el modelo de esa nota, para HQC-5 la probabilidad del
   evento que acota queda entre 1 y 8 bits por encima de la tabla de la
   especificación, y para HQC-3 dentro de ella. Las suites `0x05` y `0x07`
   usan HQC-256 (HQC-5); las suites `0x04` y `0x06` usan HQC-192 (HQC-3).
   Según la nota, el equipo de HQC aceptó cambiar la regla de desempate y
   el NIST prevé cambiar parámetros.
9. Seguir la revisión actual de HQC. Comprobado en el código publicado de
   `backbone-hqc` 0.2.0, la implementación en Rust que usa la biblioteca:
   - Sigue la especificación v5.0 de HQC (agosto de 2025), no la v5.1 (9 de
     noviembre de 2026). Su README declara validación byte a byte contra la
     implementación de referencia v5.0.0, y sus pesos y tamaños de clave
     secreta son los de la v5.0.
   - La v5.1 sube en uno el peso ω en los tres conjuntos y ω_r en HQC-1 y
     HQC-5, y no es interoperable con la v5.0. Las suites congeladas usan,
     por tanto, HQC v5.0; pasar a la v5.1 o a FIPS 207 exige suites nuevas.
   - El decodificador interno resuelve un empate exacto a favor del índice más bajo,
     la regla que analiza la nota del punto 8, así que su observación se
     aplica aquí. Se verificó ejecutando el decodificador sobre empates
     construidos (`tools/hqc_tie_check.md`). Las cifras de la nota son para
     los pesos de la v5.1; no se calculó ninguna cota para los de la v5.0.
   - Los defectos corregidos en el decodificador optimizado del equipo de
     HQC son de un código que esta biblioteca no contiene.

## 6. Comparación con `draft-irtf-cfrg-hybrid-kems`

Versión leída: `draft-irtf-cfrg-hybrid-kems-12` (6 de julio de 2026), del
grupo CFRG del IRTF. Es un borrador en curso, no una norma.

**No cubre este caso.** Define combinaciones de exactamente un KEM
poscuántico y un componente tradicional, y declara fuera de alcance los
híbridos de más de dos componentes. Tampoco trata claves precompartidas.
Sí define la misma forma de combinador que usa este prototipo.

| Aspecto | Borrador del CFRG | Trenza-AV |
|---|---|---|
| Componentes | Dos: uno poscuántico y uno tradicional | Tres, y una PSK en `0x06` y `0x07` |
| Combinador | `KDF(ss_PQ ‖ ss_T ‖ ct_PQ ‖ ct_T ‖ ek_PQ ‖ ek_T ‖ label)` (combinador universal) | La misma forma con tres secretos, tres textos cifrados y tres claves |
| Variante reducida | Si el KEM poscuántico cumple C2PRI, permite omitir su texto cifrado y su clave pública. El borrador da C2PRI por mostrada para ML-KEM y HQC, entre otros | No se usa. Siempre entran todos los textos cifrados y claves |
| Componente tradicional | Admite un grupo Diffie-Hellman: el «texto cifrado» es el elemento efímero y la «clave» es la clave pública del receptor | Igual, con X448 (3.5) |
| Orden | Poscuántico primero | Tradicional primero |
| Codificación | Concatenación directa. Exige secretos de longitud fija y no define prefijos de longitud | Prefijo de longitud de 4 bytes en cada entrada. Todas las entradas son además de longitud fija dentro de una suite |
| Etiqueta | Cadena ASCII al final; el conjunto de etiquetas debe ser libre de sufijos; registro en IANA | Separador de dominio ASCII al final, libre de sufijos (comprobado en las pruebas). Sin registro |
| KDF | Debe ser indiferenciable de un oráculo aleatorio; conviene que tenga el nivel del componente más fuerte | SHA3-256. En el nivel 5 la ligadura queda en 128 bits (2.1) |
| Generación de claves | Por defecto, una sola semilla expandida para los dos componentes. Generarlas por separado se permite, pero rebaja la ligadura de MAL-BIND a LEAK-BIND y prohíbe usar las claves de los componentes fuera del híbrido | Por separado, porque la biblioteca no acepta semilla. Como mucho LEAK-BIND. Esa prohibición ya es una regla de la sección 4 |
| Ligadura | Objetivo: LEAK-BIND-K-PK y LEAK-BIND-K-CT. Para el combinador universal basta un KDF resistente a colisiones. Análisis informales | Sin demostrar. Solo pruebas de dependencia |
| Supuestos del componente tradicional | Diffie-Hellman fuerte en el grupo | No analizado |
| Rechazo | La desencapsulación puede devolver error; con un grupo que puede fallar, el híbrido rechaza de forma explícita | Igual: error ante un punto X448 degenerado |

Consecuencias para este prototipo:

- El combinador de las suites `0x04` y `0x05` es la extensión a tres
  componentes del combinador universal del borrador, con otro orden y con
  prefijos de longitud. No es conforme al borrador ni pretende serlo.
- Los análisis del borrador son para dos componentes y no se trasladan
  solos a tres. Para su marco de dos KEM, el borrador se apoya en Giacon,
  Heuer y Poettering, «KEM Combiners» (PKC 2018), que estudia combinadores
  para un número cualquiera de KEM. Es el punto de partida natural para una
  demostración del caso de tres. Aquí no se ha comprobado que sus hipótesis
  se cumplan.
- La diferencia con más efecto es la generación de claves por separado
  (punto 7 de la sección 5).

## 7. Origen de las decisiones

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

La versión 0.4 añade las suites con clave precompartida. Esa adición no
procede de la revisión del foro; sigue la idea de los híbridos con clave
precompartida que describe `draft-preussmattsson-tls-hqckem`.

La versión 0.5 recoge la segunda ronda de la misma revisión:

| Origen | Cambio en 0.5 |
|---|---|
| Raymond Chang: enunciar las consecuencias de la PSK como propiedades, cada una con su modelo | Sección 1.1 |
| Raymond Chang: no cubrirse con un segundo hash dentro de la construcción; dejar escrito qué propiedad usa cada parte y tratar el hash como parámetro con nombre | Sección 2.1 |
| Mención de `draft-irtf-cfrg-hybrid-kems` en la lista (Kris Kwiatkowski) | Sección 6 |
| Observación hecha en otro hilo de la lista, no dirigida a este prototipo: firmar un resumen ya calculado limita la firma a la resistencia a colisiones del resumen | El handshake firma la transcripción completa (3.7) |

La versión 0.5.1 no cambia la construcción. Añade `SPEC.md` y los vectores
de prueba, y reescribe la afirmación de secreto en dos partes tras leer el
artículo de CryptoVerif que recomendó Raymond Chang.

Las recomendaciones recibidas no implican que sus autores respalden este
prototipo.
