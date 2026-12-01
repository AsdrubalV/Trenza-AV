# Trenza-AV 0.1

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

| Función | Componentes | Problema en que se apoya |
|---|---|---|
| Acordar la clave de sesión | X25519 + ML-KEM-768 + HQC-192 | Curvas elípticas, retículos, códigos |
| Probar identidad | ML-DSA-65 + SLH-DSA-SHA2-192s | Retículos, funciones hash |
| Cifrar los datos | AES-256-GCM | Simétrico |
| Mezclar y derivar claves | SHA3-256, HKDF, HMAC | Funciones hash |

## Uso

```bash
pip install -r requirements.txt
python3 demo.py          # sesión completa + dos ataques rechazados
python3 -m pytest -q     # 38 pruebas
```

```python
from trenza import handshake, sig

banco_pk, banco_sk = sig.keygen()              # identidad del servidor

cliente = handshake.Client(server_identity=banco_pk)
servidor = handshake.Server(banco_pk, banco_sk)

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
clave = SHA3-256( etiqueta
                  || secreto_X25519 || secreto_ML-KEM || secreto_HQC
                  || SHA3-256(texto_cifrado) || SHA3-256(clave_pública) )
```

Cada campo va precedido de su longitud. Incluir el texto cifrado y la clave
pública ata la clave resultante a ese intercambio exacto.

### Trenza-Sig (`trenza/sig.py`)

La firma es la concatenación de dos firmas y ambas deben validar. Cada mitad
firma `SHA3-256(clave_pública_compuesta) || mensaje`, con un contexto propio
por algoritmo, para que las mitades de dos firmantes no se puedan recombinar.

### Handshake (`trenza/handshake.py`)

```
Cliente                                              Servidor
   ClientHello: versión | suite | aleatorio | clave KEM efímera
   ------------------------------------------------------------>
   ServerHello: versión | suite | aleatorio | texto cifrado KEM
                | confirmación | firma doble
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
- **Piezas reemplazables:** el byte de suite identifica el conjunto de
  algoritmos. `0x01` es el descrito aquí; una suite desconocida se rechaza.

### Canal (`trenza/channel.py`)

AES-256-GCM con una clave por dirección y un contador de 64 bits. El
receptor solo acepta el contador que espera, lo que descarta registros
repetidos, reordenados u omitidos.

## Medidas reales

Tomadas con este código, en un solo núcleo, Python 3.13:

| Elemento | Trenza-AV 0.1 | RSA-2048 |
|---|---|---|
| Clave pública de acuerdo | 5.730 bytes | 256 bytes |
| Texto cifrado de acuerdo | 10.098 bytes | 256 bytes |
| Firma | 19.533 bytes | 256 bytes |
| Clave pública de identidad | 2.000 bytes | 256 bytes |
| Handshake completo en la red | 35.493 bytes | — |

| Paso | Tiempo |
|---|---|
| ClientHello (generar clave efímera) | ~9 ms |
| ServerHello (encapsular + firmar) | 620–710 ms |
| ClientFinished (verificar + desencapsular) | 9–16 ms |

Casi todo el tiempo del servidor es la firma SLH-DSA-SHA2-192s (unos 600–650 ms).
La variante `192f` firma en ~28 ms a cambio de una firma de 35.664 bytes.

## Qué verifican las pruebas

- Las dos partes obtienen la misma clave y pueden hablar en ambos sentidos.
- Alterar cualquiera de los tres textos cifrados cambia la clave.
- La clave final depende de cada uno de los tres secretos.
- Una firma con una sola mitad dañada se rechaza, sea cual sea la mitad.
- Las mitades de dos firmantes no se pueden mezclar.
- Un impostor sin la clave de identidad es rechazado.
- Un intermediario que sustituye la clave efímera del cliente es detectado.
- Registros alterados, repetidos o fuera de orden se rechazan.
- Cada sesión produce claves distintas.

Además se comprobó que las pruebas fallan cuando se quita cada protección
del código (ignorar un secreto, verificar una sola firma, no verificar la
identidad, aceptar suites desconocidas).

## Límites conocidos

- **Sin demostración formal.** La propiedad buscada, que la clave resista
  mientras resista al menos un componente, es la intención del diseño, no
  un resultado demostrado. Lo mismo vale para el handshake.
- **Sin auditoría.** Ni este código ni la combinación han sido revisados
  por criptógrafos.
- **Depende de bibliotecas de terceros.** La matemática viene de
  `cryptography` y `pqcrypto`; su estado de auditoría no se verificó aquí.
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
