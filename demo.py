"""Demo de Trenza-AV: un cliente se conecta a un "banco" y a un impostor.

    python3 demo.py             # suite de nivel 3 (por defecto)
    python3 demo.py --nivel 5   # suite de nivel 5
    python3 demo.py --psk       # suite con clave precompartida
"""
import argparse
import os
import time

from trenza import __version__, handshake, sig, suites


def ms(start: float) -> str:
    return f"{(time.perf_counter() - start) * 1000:8.1f} ms"


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo de Trenza-AV")
    parser.add_argument("--nivel", type=int, choices=(3, 5), default=3)
    parser.add_argument(
        "--psk", action="store_true", help="usar la suite con clave precompartida"
    )
    args = parser.parse_args()
    suite = next(
        s for s in suites.ALL if s.level == args.nivel and s.psk == args.psk
    )
    # En un uso real la PSK llega por otro canal; aquí se genera para la demo.
    psk = os.urandom(32) if suite.psk else None

    print(f"== Trenza-AV {__version__} — prototipo, no usar en producción ==")
    print(f"Suite 0x{suite.id:02x} (nivel {suite.level})")
    print(f"  acuerdo: {suite.kem_name}")
    print(f"  firma:   {suite.sig_name}")
    print(f"  PSK:     {'sí, 32 bytes aleatorios' if suite.psk else 'no'}\n")

    t = time.perf_counter()
    bank_pk, bank_sk = sig.keygen(suite=suite)
    print(f"Banco genera su identidad (SLH-DSA)         {ms(t)}")
    print(f"  clave pública: {len(bank_pk):,} bytes\n")

    client = handshake.Client(server_identity=bank_pk, suite=suite, psk=psk)
    server = handshake.Server(bank_pk, bank_sk, suite=suite, psk=psk)

    t = time.perf_counter()
    client_hello = client.hello()
    print(f"1. ClientHello     {len(client_hello):>7,} bytes  {ms(t)}")

    t = time.perf_counter()
    server_hello = server.respond(client_hello)
    print(f"2. ServerHello     {len(server_hello):>7,} bytes  {ms(t)}")

    t = time.perf_counter()
    finished, client_channel = client.finish(server_hello)
    print(f"3. ClientFinished  {len(finished):>7,} bytes  {ms(t)}")
    server_channel = server.complete(finished)
    total = len(client_hello) + len(server_hello) + len(finished)
    print(f"   Total en la red {total:>7,} bytes\n")

    question = "¿Cuál es mi saldo?".encode()
    record = client_channel.seal(question)
    print(f"Cliente envía cifrado ({len(record)} bytes): {record[:24].hex()}…")
    print(f"Banco descifra: {server_channel.open(record).decode()}")
    reply = server_channel.seal("Su saldo es 1.000.000".encode())
    print(f"Cliente descifra: {client_channel.open(reply).decode()}\n")

    print("-- Ataques --")
    _, impostor_sk = sig.keygen(suite=suite)
    victim = handshake.Client(server_identity=bank_pk, suite=suite, psk=psk)
    fake = handshake.Server(bank_pk, impostor_sk, suite=suite, psk=psk)
    try:
        victim.finish(fake.respond(victim.hello()))
        print("Impostor: ACEPTADO (¡error!)")
    except handshake.HandshakeError as exc:
        print(f"Impostor rechazado: {exc}")

    if suite.psk:
        # Firma válida, pero sin la PSK correcta: simula a quien hubiera
        # roto la firma o robado la clave de identidad.
        holder = handshake.Client(server_identity=bank_pk, suite=suite, psk=psk)
        no_psk = handshake.Server(bank_pk, bank_sk, suite=suite, psk=os.urandom(32))
        try:
            holder.finish(no_psk.respond(holder.hello()))
            print("Servidor sin la PSK: ACEPTADO (¡error!)")
        except handshake.HandshakeError as exc:
            print(f"Servidor sin la PSK rechazado: {exc}")

    tampered = bytearray(client_channel.seal(b"transferir 100"))
    tampered[-1] ^= 1
    try:
        server_channel.open(bytes(tampered))
        print("Mensaje alterado: ACEPTADO (¡error!)")
    except Exception as exc:
        print(f"Mensaje alterado rechazado: {exc}")

    old = bytearray(handshake.Client(server_identity=bank_pk, suite=suite, psk=psk).hello())
    old[1] = 0x02
    try:
        server.respond(bytes(old))
        print("Suite retirada: ACEPTADA (¡error!)")
    except handshake.HandshakeError as exc:
        print(f"Suite antigua rechazada: {exc}")

    print("\n-- Tamaños por suite (bytes) --")
    print(f"{'':24}{'nivel 3':>10}{'nivel 5':>10}{'RSA-2048':>10}")
    rows = (
        ("Clave pública KEM", "kem_public_key_size"),
        ("Texto cifrado KEM", "kem_ciphertext_size"),
        ("Clave pública firma", "sig_public_key_size"),
        ("Firma", "sig_signature_size"),
    )
    for label, attr in rows:
        values = "".join(
            f"{getattr(s, attr):>10,}" for s in suites.ALL if not s.psk
        )
        print(f"{label:24}{values}{256:>10,}")


if __name__ == "__main__":
    main()
