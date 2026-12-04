# Trenza-AV 0.2

Prototipo de un esquema criptográfico híbrido que no depende de un solo
problema matemático. Cada función se apoya en varias familias sin relación
entre sí, de modo que un atacante tenga que romperlas todas.

Autor: Asdrubal Vargas. Diseñado con asistencia de Claude (Anthropic).

> **Estado: prototipo de investigación.** No está auditado, no tiene
> demostración formal de seguridad y no debe proteger datos reales.

## Qué hace

Cumple el papel que RSA tiene en HTTPS: dos partes que no se conocen
verifican la identidad del servidor y acuerdan una clave secreta a la vista
de todos.

| Función | Familias combinadas |
|---|---|
| Acordar la clave de sesión | Curvas elípticas + retículos + códigos |
| Probar identidad | Curvas elípticas + retículos + funciones hash |
| Cifrar los datos | AES-256-GCM (simétrico) |
| Mezclar y derivar claves | SHA3-256, HKDF, HMAC |

## Suites

Una suite es un conjunto fijo de algoritmos, identificado por un byte.

| Suite | Nivel | Acuerdo de clave | Firma |
|---|---|---|---|
| `0x02` | 3 | X25519 + ML-KEM-768 + HQC-192 | Ed25519 + ML-DSA-65 + SLH-DSA-SHAKE-192s |
| `0x03` | 5 | X25519 + ML-KEM-1024 + HQC-256 | Ed25519 + ML-DSA-87 + SLH-DSA-SHAKE-256s |
| `0x01` | — | Retirada | Retirada |

Un identificador nunca se reutiliza. La suite `0x01` de la versión 0.1 quedó
retirada y cualquier mensaje que la anuncie se rechaza.

## Uso

```bash
pip install -r requirements.txt
python3 demo.py             # sesión completa con la suite de nivel 3
python3 demo.py --nivel 5   # lo mismo con la suite de nivel 5
python3 -m pytest -q        # 90 pruebas, unos 35 segundos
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

## Diseño

### Trenza-KEM (`trenza/kem.py`)

Se ejecutan los tres mecanismos y sus secretos se mezclan en uno:

```
clave = SHA3-256( etiqueta_de_suite
                  || secreto_X25519 || secreto_ML-KEM || secreto_HQC
                  || SHA3-256(texto_cifrado) || SHA3-256(clave_pública) )
```

Cada campo va precedido de su longitud. Incluir el texto cifrado, la clave
pública y la suite ata la clave resultante a ese intercambio exacto.

### Trenza-Sig (`trenza/sig.py`)

La firma es la concatenación de tres firmas y las tres deben validar. Cada
parte firma `SHA3-256(clave_pública_compuesta) || mensaje` bajo un contexto
propio por algoritmo y suite, para que las partes de dos firmantes no se
puedan recombinar. Ed25519 puro no admite contexto, así que en su caso el
contexto se antepone al mensaje.

### Handshake (`trenza/handshake.py`)

```
Cliente                                              Servidor
   ClientHello: versión | suite | aleatorio | clave KEM efímera
   ------------------------------------------------------------>
   ServerHello: versión | suite | aleatorio | texto cifrado KEM
                | confirmación | firma triple
   <------------------------------------------------------------
   ClientFinished: confirmación
   ------------------------------------------------------------>
                  canal AES-256-GCM en ambas direcciones
```

- **Claves efímeras:** el cliente genera una clave KEM nueva por sesión.
- **Firma sobre todo el intercambio:** cubre ambos mensajes y la identidad
  del servidor. Alterar cualquier byte, o cambiar la suite, la invalida.
- **Identidad antes que descifrado:** el cliente verifica la firma antes de
  usar su clave secreta.
- **Sin negociación:** cada extremo se configura con una suite y rechaza
  cualquier otra, de modo que no existe degradación por esa vía.

### Canal (`trenza/channel.py`)

AES-256-GCM con una clave por dirección y un contador de 64 bits. El
receptor solo acepta el contador que espera, lo que descarta registros
repetidos, reordenados u omitidos.

## Medidas reales

Tomadas con este código, en un solo núcleo, Python 3.13.

| Elemento (bytes) | Nivel 3 | Nivel 5 | RSA-2048 |
|---|---|---|---|
| Clave pública de acuerdo | 5.730 | 8.837 | 256 |
| Texto cifrado de acuerdo | 10.098 | 16.021 | 256 |
| Clave pública de identidad | 2.032 | 2.688 | 256 |
| Firma triple | 19.597 | 34.483 | 256 |
| Handshake completo en la red | 35.557 | 59.473 | — |

| Paso | Nivel 3 | Nivel 5 |
|---|---|---|
| ClientHello (generar clave efímera) | 6–7 ms | 5–9 ms |
| ServerHello (encapsular + firmar) | 1,6–1,9 s | 1,4–1,5 s |
| ClientFinished (verificar + desencapsular) | 10–17 ms | 17–25 ms |

Casi todo el tiempo del servidor es la firma SLH-DSA. Las variantes SHAKE
"s" (firma pequeña) son las más lentas al firmar; las variantes "f" firman
mucho más rápido a cambio de firmas de mayor tamaño.

## Cambios en 0.2

| Cambio | Motivo |
|---|---|
| SLH-DSA pasa de SHA-2 a SHAKE | En noviembre de 2026 se publicaron ataques que reducen la seguridad teórica de LMS y XMSS con SHA-2. Esos trabajos no tratan de SLH-DSA; aun así, el prototipo deja de depender de SHA-2. |
| Se añade Ed25519 a la firma | Varias guías nacionales piden que una firma poscuántica vaya combinada con una clásica. |
| Suite nueva de nivel 5 | Es el nivel en el que convergen las guías nacionales (ML-KEM-1024, ML-DSA-87). |
| Suites con identificador propio | La suite `0x01` se retira en vez de redefinirse. |

El coste: la firma con SHAKE tarda unas tres veces más que con SHA-2
(alrededor de 1,7 s frente a 0,65 s en la suite de nivel 3).

## Qué verifican las pruebas

Todas corren una vez por suite.

- Las dos partes obtienen la misma clave y pueden hablar en ambos sentidos.
- Alterar cualquiera de los tres textos cifrados cambia la clave.
- La clave final depende de cada uno de los tres secretos y de la suite.
- Una firma con una sola de sus tres partes dañada se rechaza.
- Una parte tomada de otro firmante no se puede insertar.
- Claves y firmas de una suite no sirven en la otra.
- Un impostor sin la clave de identidad es rechazado.
- Un intermediario que sustituye la clave efímera del cliente es detectado.
- La suite retirada, una desconocida y una distinta de la configurada se
  rechazan, cada una con su propio error.
- Registros alterados, repetidos o fuera de orden se rechazan.
- Cada sesión produce claves distintas.

Además se comprobó que las pruebas fallan cuando se quita cada protección
del código (ignorar un secreto, no verificar una de las tres firmas, no
atar la clave compuesta, aceptar la suite retirada, no comparar la suite).

## Límites conocidos

- **Sin demostración formal.** La propiedad buscada, que la clave resista
  mientras resista al menos un componente, es la intención del diseño, no
  un resultado demostrado. Lo mismo vale para el handshake.
- **Sin auditoría.** Ni este código ni la combinación han sido revisados
  por criptógrafos.
- **Depende de bibliotecas de terceros.** La matemática viene de
  `cryptography` y `pqcrypto`; su estado de auditoría no se verificó aquí.
- **El componente clásico no sube de nivel.** X25519 y Ed25519 ofrecen unos
  128 bits de seguridad clásica en las dos suites; el nivel 5 se refiere a
  los componentes poscuánticos.
- **Retículos bajo estudio.** En noviembre de 2026 se publicó un algoritmo
  cuántico teórico contra los retículos modulares de ML-KEM y ML-DSA. No es
  práctico para estos parámetros, y este prototipo no lo analiza.
- **HQC puede cambiar.** Se usa la versión que trae la biblioteca, que
  puede diferir del estándar final.
- **Python.** No hay garantías de tiempo constante en la capa propia ni
  borrado de secretos en memoria.
- **Sin certificados.** La clave de identidad del servidor se entrega a
  mano; falta toda la infraestructura de autoridades certificadoras.
- **Sin vectores de prueba.** Toda la generación de claves es aleatoria;
  para una especificación hacen falta entradas y salidas fijas.
- **Formato provisional.** Los mensajes no llevan fragmentación,
  extensiones ni reanudación de sesión.

## Licencia

Apache License 2.0. Ver `LICENSE` y `NOTICE`.

Copyright 2026 Asdrubal Vargas.
