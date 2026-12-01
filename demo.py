"""Demo de Trenza-AV: un cliente se conecta a un "banco" y a un impostor.

    python3 demo.py
"""
import time

from trenza import handshake, kem, sig


def ms(start: float) -> str:
    return f"{(time.perf_counter() - start) * 1000:7.1f} ms"


def main() -> None:
    print("== Trenza-AV 0.1 — prototipo, no usar en producción ==\n")

    t = time.perf_counter()
    bank_pk, bank_sk = sig.keygen()
    print(f"Banco genera su identidad (firma doble)      {ms(t)}")
    print(f"  clave pública: {len(bank_pk):,} bytes\n")

    client = handshake.Client(server_identity=bank_pk)
    server = handshake.Server(bank_pk, bank_sk)

    t = time.perf_counter()
    client_hello = client.hello()
    print(f"1. ClientHello     {len(client_hello):>7,} bytes   {ms(t)}")

    t = time.perf_counter()
    server_hello = server.respond(client_hello)
    print(f"2. ServerHello     {len(server_hello):>7,} bytes   {ms(t)}")

    t = time.perf_counter()
    finished, client_channel = client.finish(server_hello)
    print(f"3. ClientFinished  {len(finished):>7,} bytes   {ms(t)}")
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
    _, impostor_sk = sig.keygen()
    victim = handshake.Client(server_identity=bank_pk)
    fake = handshake.Server(bank_pk, impostor_sk)
    try:
        victim.finish(fake.respond(victim.hello()))
        print("Impostor: ACEPTADO (¡error!)")
    except handshake.HandshakeError as exc:
        print(f"Impostor rechazado: {exc}")

    tampered = bytearray(client_channel.seal(b"transferir 100"))
    tampered[-1] ^= 1
    try:
        server_channel.open(bytes(tampered))
        print("Mensaje alterado: ACEPTADO (¡error!)")
    except Exception as exc:
        print(f"Mensaje alterado rechazado: {exc}")

    print("\n-- Tamaños --")
    print(f"Clave pública KEM   {kem.PUBLIC_KEY_SIZE:>7,} bytes  (RSA-2048: 256)")
    print(f"Texto cifrado KEM   {kem.CIPHERTEXT_SIZE:>7,} bytes  (RSA-2048: 256)")
    print(f"Firma doble         {sig.SIGNATURE_SIZE:>7,} bytes  (RSA-2048: 256)")


if __name__ == "__main__":
    main()
