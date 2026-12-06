import socket
import threading
import time
import unittest

from network_inspector.sonda_tls import sondar
from tests.helpers import porta_livre


class TestSondar(unittest.TestCase):
    def test_recusa_ip_publico(self):
        with self.assertRaises(ValueError):
            sondar("8.8.8.8", 853)

    def test_porta_fechada(self):
        resultado = sondar("127.0.0.1", porta_livre())
        self.assertFalse(resultado["tls"])
        self.assertIn("erro", resultado)

    def test_servico_sem_tls_mostra_banner(self):
        servidor = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        servidor.bind(("127.0.0.1", 0))
        servidor.listen()
        porta = servidor.getsockname()[1]

        def atender():
            # Serviço de texto simples: "fala primeiro" e fecha.
            # São 2 conexões: a tentativa de TLS e a leitura do banner.
            for _ in range(2):
                conexao, _ = servidor.accept()
                conexao.sendall(b"220 servidor de teste\r\n")
                time.sleep(0.3)
                conexao.close()

        threading.Thread(target=atender, daemon=True).start()
        resultado = sondar("127.0.0.1", porta)
        servidor.close()

        self.assertFalse(resultado["tls"])
        self.assertEqual(resultado["banner"], "220 servidor de teste")


if __name__ == "__main__":
    unittest.main()
