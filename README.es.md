# Trenza-AV 0.5.1

Prototipo de un acuerdo de clave híbrido que no depende de un solo problema
matemático: combina curvas elípticas, retículos y códigos correctores, de
modo que un atacante tenga que romper los tres.

Autor: Asdrubal Vargas. Diseñado con asistencia de Claude (Anthropic).

> **Estado: prototipo de investigación.** No está auditado, no tiene
> demostración formal de seguridad y no debe proteger datos reales.

La referencia de la construcción congelada es [`SPEC.md`](SPEC.md), en
inglés, con las afirmaciones de seguridad exactas y los vectores de prueba.
La explicación larga, en español, está en [`PROPIEDADES.md`](PROPIEDADES.md).
La página principal en inglés es [`README.md`](README.md).

## Qué hace

Cumple el papel que RSA tiene en HTTPS: dos partes que no se conocen
verifican la identidad del servidor y acuerdan una clave secreta a la vista
de todos.

| Función | Algoritmos |
|---|---|
| Acordar la clave de sesión | X448 + ML-KEM + HQC, mezclados según NIST SP 800-227 |
| Probar identidad | SLH-DSA (variante SHAKE), sin modificar |
| Cifrar los datos | AES-256-GCM |
| Mezclar y derivar claves | SHA3-256, SHA3-512, HKDF, HMAC |

## Suites

Una suite es un conjunto fijo de algoritmos, identificado por un byte.

| Suite | Nivel | Acuerdo de clave | Firma |
|---|---|---|---|
| `0x04` | 3 | X448 + ML-KEM-768 + HQC-192 | SLH-DSA-SHAKE-192s |
| `0x05` | 5 | X448 + ML-KEM-1024 + HQC-256 | SLH-DSA-SHAKE-256s |
| `0x06` | 3 | Lo mismo que `0x04` + clave precompartida | SLH-DSA-SHAKE-192s |
| `0x07` | 5 | Lo mismo que `0x05` + clave precompartida | SLH-DSA-SHAKE-256s |
| `0x01`–`0x03` | — | Retiradas | Retiradas |

Un identificador nunca se reutiliza. Las suites de las versiones 0.1 y 0.2
quedaron retiradas y cualquier mensaje que las anuncie se rechaza.

## Uso

```bash
pip install -r requirements.txt
python3 demo.py             # sesión completa con la suite de nivel 3
python3 demo.py --nivel 5   # lo mismo con la suite de nivel 5
python3 demo.py --psk       # suite con clave precompartida
python3 -m pytest -q        # unos 2 minutos
```

```python
from trenza import handshake, sig, suites

suite = suites.LEVEL3                          # o suites.LEVEL5
banco_pk, banco_sk = sig.keygen(suite=suite)   # identidad del servidor

cliente = handshake.Client(server_identity=banco_pk, suite=suite)
servidor = handshake.Server(banco_pk, banco_sk, suite=suite)

server_hello = servidor.respond(cliente.hello())
finished, canal_cliente = cliente.finish(server_hello)   # verifica al banco
canal_servidor = servidor.complete(finished)

registro = canal_cliente.seal(b"saldo?")
canal_servidor.open(registro)                  # b"saldo?"
```

Con clave precompartida, las dos partes reciben además el mismo secreto de
32 bytes por otro canal:

```python
import secrets

suite = suites.LEVEL3_PSK                      # o suites.LEVEL5_PSK
psk = secrets.token_bytes(32)                  # se entrega fuera de banda

cliente = handshake.Client(server_identity=banco_pk, suite=suite, psk=psk)
servidor = handshake.Server(banco_pk, banco_sk, suite=suite, psk=psk)
```

## Diseño

### Acuerdo de clave (`trenza/kem.py`)

Se ejecutan los tres mecanismos y sus secretos se mezclan con la forma de
NIST SP 800-227, sección 4.6, ecuación (15), extendida de dos a tres
componentes:

```
K = SHA3-256( K1, K2, K3,  c1, c2, c3,  ek1, ek2, ek3,  domain_sep )
```

| Símbolo | Qué es |
|---|---|
| `K1, K2, K3` | Secretos de X448, ML-KEM y HQC, en ese orden |
| `c1, c2, c3` | Texto cifrado de cada componente |
| `ek1, ek2, ek3` | Clave pública de cada componente |
| `domain_sep` | Cadena que identifica componentes, orden, parámetros, combinador y hash |

Cada entrada se codifica por separado, precedida de su longitud en 4 bytes.
El detalle byte a byte está en `PROPIEDADES.md`.

### Clave precompartida (suites `0x06` y `0x07`)

Un secreto simétrico de 32 bytes que las dos partes ya comparten entra al
combinador como un secreto más, justo después de `K3`:

```
K = SHA3-256( K1, K2, K3, PSK,  c1, c2, c3,  ek1, ek2, ek3,  domain_sep )
```

No depende de ninguna matemática de clave pública. Aporta dos propiedades,
cada una en su propio modelo (formulación de Raymond Chang en pqc-forum;
detalle en `PROPIEDADES.md`, sección 1.1):

- **Establecimiento de clave.** Si cayeran las tres familias, lo que queda
  no es seguridad de clave pública: es establecimiento de clave autenticado
  bajo una clave precompartida. Solo vale si la PSK tiene entropía real, no
  se reutiliza y se guarda bien. Es un cambio de modelo de amenaza, no un
  refuerzo de la demostración del acuerdo de clave.
- **Identidad.** El servidor queda autenticado por SLH-DSA y por una
  confirmación de clave ligada a la PSK. Que un servidor con firma válida
  pero sin la PSK no pueda terminar la sesión es una propiedad de esa
  confirmación, no de la firma.

Una suite con PSK no funciona sin ella, y una suite sin PSK rechaza que se
le pase una.

### Firma (`trenza/sig.py`)

SLH-DSA tal como lo define FIPS 205, con una cadena de contexto propia de
la suite. No hay construcción propia: las versiones anteriores combinaban
varias firmas y se abandonó, porque una combinación sin analizar puede
debilitar los algoritmos que combina.

### Handshake (`trenza/handshake.py`): solo demostración

```
Cliente                                              Servidor
   ClientHello: versión | suite | aleatorio | clave KEM efímera
   ------------------------------------------------------------>
   ServerHello: versión | suite | aleatorio | texto cifrado KEM
                | confirmación | firma
   <------------------------------------------------------------
   ClientFinished: confirmación
   ------------------------------------------------------------>
                  canal AES-256-GCM en ambas direcciones
```

El servidor firma la transcripción completa de lo intercambiado, no un
resumen calculado antes. Las claves de sesión y las confirmaciones dependen
de un resumen SHA3-512 de esa misma transcripción.

Este protocolo no ha sido analizado y no se hace ninguna afirmación de
seguridad sobre él. Existe para que la demo funcione de extremo a extremo.
El lugar correcto para el acuerdo de clave es un protocolo ya estudiado,
como TLS 1.3.

### Canal (`trenza/channel.py`)

AES-256-GCM con una clave por dirección y un contador de 64 bits. El
receptor solo acepta el contador que espera, lo que descarta registros
repetidos, reordenados u omitidos.

## Medidas reales

Tomadas con este código, en un solo núcleo, Python 3.13.

| Elemento (bytes) | Nivel 3 | Nivel 5 | RSA-2048 |
|---|---|---|---|
| Clave pública de acuerdo | 5.754 | 8.861 | 256 |
| Texto cifrado de acuerdo | 10.122 | 16.045 | 256 |
| Clave pública de identidad | 48 | 64 | 256 |
| Firma | 16.224 | 29.792 | 256 |
| Handshake completo en la red | 32.232 | 54.830 | — |

| Paso | Nivel 3 | Nivel 5 |
|---|---|---|
| ClientHello (generar clave efímera) | 7–9 ms | 5–9 ms |
| ServerHello (encapsular + firmar) | 1,7–2,3 s | 1,5–2,3 s |
| ClientFinished (verificar + desencapsular) | 10–13 ms | 18–27 ms |

Casi todo el tiempo del servidor es la firma SLH-DSA. Las variantes "s"
(firma pequeña) son las más lentas al firmar; las variantes "f" firman
mucho más rápido a cambio de firmas de mayor tamaño.

## Trabajo relacionado

- **draft-preussmattsson-tls-hqckem** (IETF) define para TLS 1.3 grupos que
  combinan HQC, ML-KEM y una curva. Su grupo `HQCKEM256MLKEM1024X448` usa
  los mismos tres componentes que la suite `0x05` y pesa lo mismo: 8.861 y
  16.045 bytes. Concatena los secretos y delega la mezcla en TLS.
- **draft-irtf-cfrg-hybrid-kems** (IRTF CFRG) define combinadores para un
  KEM poscuántico y un componente tradicional. Usa la misma forma de
  combinador, pero deja fuera de alcance los híbridos de más de dos
  componentes y no trata claves precompartidas. Comparación punto por punto
  en `PROPIEDADES.md`, sección 6.
- **NIST SP 800-227** describe los combinadores aprobados para KEM
  compuestos; de ahí sale la forma del combinador.
- **RFC 10024** define el híbrido de dos componentes X25519 + ML-KEM.
- **Rosenpass** combina Classic McEliece y ML-KEM junto a WireGuard.
- **Chempat** propone un combinador genérico en el IETF.

## Cambios

### 0.5.1

No cambia la construcción ni el código del paquete.

| Cambio | Motivo |
|---|---|
| `SPEC.md`: la construcción congelada, en inglés | Un objeto estable para demostrar y revisar |
| La afirmación de seguridad pasa a tener dos partes, clásica y cuántica | La parte cuántica no puede apoyarse en un oráculo aleatorio en una demostración verificada por máquina |
| `vectors/combiner.json` y `tools/make_vectors.py` | Entradas y salidas fijas para otras implementaciones |
| La nota sobre la tasa de fallos de HQC queda como asunto abierto | Afecta a las suites de nivel 5 |
| Se fija la revisión de HQC (v5.0) y se comprueba la regla de desempate | La biblioteca es anterior a la v5.1 |
| El README principal pasa a inglés; este es `README.es.md` | Quienes revisan leen inglés |

### 0.5

Recoge la segunda ronda de la revisión en pqc-forum. Las suites y el
combinador no cambian; el handshake de demostración sí, y deja de ser
compatible con el de la 0.4.

| Cambio | Motivo |
|---|---|
| El servidor firma la transcripción completa en lugar de un resumen de 32 bytes | Un resumen de 256 bits limitaba la firma a 128 bits de resistencia a colisiones, por debajo de los niveles 3 y 5 |
| El resumen de la transcripción que entra en las claves y confirmaciones pasa de SHA3-256 a SHA3-512 | La misma razón |
| Byte de versión del handshake `0x02`; el `0x01` se rechaza | Un formato que cambia no conserva su identificador |
| Las dos propiedades de las suites con PSK, cada una con su modelo | Formulación de Raymond Chang |
| Tabla de qué propiedad del hash usa cada parte | Que un resultado contra Keccak tenga un alcance definido |
| Comparación con `draft-irtf-cfrg-hybrid-kems` | No se había revisado |

### 0.4

| Cambio | Motivo |
|---|---|
| Suites `0x06` y `0x07` con clave precompartida obligatoria | Añade un secreto que no depende de ningún problema de clave pública |
| Las suites `0x04` y `0x05` no cambian | Una prueba fija su resultado exacto para entradas conocidas |

### 0.3

Recoge la revisión pública del prototipo en la lista pqc-forum del NIST
(diciembre de 2026).

| Cambio | Motivo |
|---|---|
| La firma pasa a ser SLH-DSA sola | Las firmas compuestas son un área inmadura; SLH-DSA ya es una elección conservadora y no necesita combinarse |
| X25519 pasa a X448 | Sube el componente clásico de unos 128 a unos 224 bits |
| Combinador alineado con SP 800-227, ec. (15) | Textos cifrados y claves como entradas separadas, separador de dominio completo y al final, longitud delante de cada entrada |
| Suites `0x04` y `0x05`; se retiran `0x02` y `0x03` | Un identificador no se redefine |
| Nuevo `PROPIEDADES.md` | Fija qué se afirma, qué no, el orden y las codificaciones |
| El handshake queda marcado como demostración | Es la parte sin analizar |

Con estos cambios, ni el código propio ni los algoritmos elegidos, según
sus especificaciones, usan SHA-2.

### 0.2

| Cambio | Motivo |
|---|---|
| SLH-DSA pasa de SHA-2 a SHAKE | Precaución tras los ataques de noviembre de 2026 a LMS y XMSS con SHA-2 |
| Se añade Ed25519 a la firma | Revertido en 0.3 |
| Suite nueva de nivel 5 | Es el nivel en el que convergen las guías nacionales |

## Qué verifican las pruebas

Todas corren una vez por suite.

- Las dos partes obtienen la misma clave y pueden hablar en ambos sentidos.
- El combinador produce exactamente el hash de la disposición documentada.
- La clave final depende de cada secreto, cada texto cifrado, cada clave
  pública y la suite.
- Mover un byte de una entrada a la vecina cambia el resultado.
- Alterar cualquiera de los tres textos cifrados cambia la clave.
- Un punto X448 degenerado se rechaza.
- En las suites con PSK: la clave depende de la PSK, conocer los tres
  secretos de los componentes no basta sin ella, y un servidor con firma
  válida pero sin la PSK correcta es rechazado.
- Las suites ya publicadas conservan su resultado exacto.
- La firma es la de SLH-DSA estándar bajo el contexto de la suite, y una
  firma hecha con otro contexto se rechaza.
- Firmas alteradas, de otra clave o de otra suite se rechazan.
- El código propio no usa SHA-2, Curve25519 ni ML-DSA.
- Un impostor sin la clave de identidad es rechazado.
- La firma del servidor verifica contra la transcripción completa y no
  contra un resumen de ella.
- La confirmación del servidor coincide con un cálculo independiente del
  calendario de claves documentado.
- La versión anterior del handshake se rechaza.
- Ningún separador de dominio es sufijo de otro.
- Un intermediario que sustituye la clave efímera del cliente es detectado.
- Las suites retiradas, una desconocida y una distinta de la configurada se
  rechazan, cada una con su propio error.
- Registros alterados, repetidos o fuera de orden se rechazan.
- Las cifras y cadenas de `PROPIEDADES.md` coinciden con el código.

Además se comprobó que las pruebas fallan cuando se quita cada protección
del código.

## Límites conocidos

- **Sin demostración formal.** La que cita SP 800-227 para la ecuación (15)
  cubre dos componentes KEM. Esta extensión a tres, con un componente
  Diffie-Hellman, no tiene demostración propia.
- **La clave precompartida no tiene análisis propio.** La norma advierte
  que los esquemas con claves precompartidas son más complejos. Tampoco
  hay mecanismo para identificar ni rotar las PSK.
- **La identidad depende de un solo supuesto.** SLH-DSA descansa en la
  familia SHA-3, igual que el combinador. ML-KEM y HQC también la usan por
  dentro. `PROPIEDADES.md`, sección 2.1, detalla qué propiedad usa cada
  parte.
- **Claves de los componentes generadas por separado.** El borrador del
  CFRG pide por defecto una sola semilla; hacerlo por separado deja una
  ligadura más débil.
- **Ligadura de 128 bits en el nivel 5.** El combinador produce 256 bits.
- **Sin auditoría.** Ni este código ni la combinación han sido revisados
  formalmente por criptógrafos.
- **Depende de bibliotecas de terceros.** La matemática viene de
  `cryptography` y `pqcrypto`. No se inspeccionó su código interno ni su
  estado de auditoría.
- **X448 no resiste a un computador cuántico.** Es el componente clásico.
- **Retículos bajo estudio.** En noviembre de 2026 se publicó un algoritmo
  cuántico teórico contra los retículos modulares de ML-KEM. No es práctico
  para estos parámetros, y este prototipo no lo analiza.
- **HQC puede cambiar.** Se usa la versión que trae la biblioteca, que
  puede diferir del estándar final (FIPS 207).
- **Python.** No hay garantías de tiempo constante en la capa propia ni
  borrado de secretos en memoria.
- **Sin certificados.** La clave de identidad del servidor se entrega a
  mano.
- **Vectores de prueba solo del combinador.** La generación de claves es
  aleatoria porque la biblioteca no admite semilla.

## Licencia

Apache License 2.0. Ver `LICENSE` y `NOTICE`.

Copyright 2026 Asdrubal Vargas.
