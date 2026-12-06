import socket
from contextlib import contextmanager


@contextmanager
def porta_aberta():
    """Abre uma porta de verdade no computador, só enquanto o teste roda."""
    servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    servidor.bind(("127.0.0.1", 0))  # porta 0 = o sistema escolhe uma porta livre
    servidor.listen()
    try:
        yield servidor.getsockname()[1]
    finally:
        servidor.close()


def porta_livre():
    """Descobre uma porta que está fechada."""
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    porta = s.getsockname()[1]
    s.close()
    return porta
