import unittest

from app import app
from tests.helpers import porta_aberta


class TestAPI(unittest.TestCase):
    def setUp(self):
        self.cliente = app.test_client()

    def test_pagina_inicial(self):
        resposta = self.cliente.get("/")
        self.assertEqual(resposta.status_code, 200)
        self.assertIn(b"Network Inspector", resposta.data)
        resposta.close()

    def test_scan_encontra_porta_aberta(self):
        with porta_aberta() as porta:
            resposta = self.cliente.get(f"/scan?alvo=127.0.0.1&inicio={porta}&fim={porta}")
        self.assertEqual(resposta.status_code, 200)
        self.assertEqual(resposta.get_json()["total_abertas"], 1)

    def test_scan_recusa_ip_publico(self):
        resposta = self.cliente.get("/scan?alvo=8.8.8.8")
        self.assertEqual(resposta.status_code, 400)
        self.assertIn("erro", resposta.get_json())

    def test_scan_recusa_porta_que_nao_e_numero(self):
        resposta = self.cliente.get("/scan?alvo=127.0.0.1&inicio=abc")
        self.assertEqual(resposta.status_code, 400)

    def test_probe_recusa_porta_invalida(self):
        for porta in ["abc", "0", "70000", ""]:
            with self.subTest(porta=porta):
                resposta = self.cliente.get(f"/probe?alvo=127.0.0.1&porta={porta}")
                self.assertEqual(resposta.status_code, 400)

    def test_probe_recusa_ip_publico(self):
        resposta = self.cliente.get("/probe?alvo=8.8.8.8&porta=853")
        self.assertEqual(resposta.status_code, 400)


if __name__ == "__main__":
    unittest.main()
