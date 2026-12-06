import unittest

from network_inspector.scanner import classificar, escanear, validar_alvo, validar_portas
from tests.helpers import porta_aberta, porta_livre


class TestValidarAlvo(unittest.TestCase):
    def test_aceita_ips_locais(self):
        for ip in ["127.0.0.1", "192.168.1.4", "10.0.0.5", "172.16.0.1"]:
            with self.subTest(ip=ip):
                self.assertEqual(validar_alvo(ip), ip)

    def test_ignora_espacos(self):
        self.assertEqual(validar_alvo(" 127.0.0.1 "), "127.0.0.1")

    def test_recusa_ip_publico_nome_e_ipv6(self):
        for alvo in ["8.8.8.8", "google.com", "::1", "", "999.1.1.1"]:
            with self.subTest(alvo=alvo):
                with self.assertRaises(ValueError):
                    validar_alvo(alvo)


class TestValidarPortas(unittest.TestCase):
    def test_aceita_intervalo_valido(self):
        validar_portas(1, 1024)  # não deve levantar erro

    def test_recusa_intervalos_invalidos(self):
        for inicio, fim in [(0, 10), (10, 5), (1, 65536), (1, 2000)]:
            with self.subTest(inicio=inicio, fim=fim):
                with self.assertRaises(ValueError):
                    validar_portas(inicio, fim)


class TestClassificar(unittest.TestCase):
    def test_niveis_esperados(self):
        casos = [
            (445, "microsoft-ds", "atencao"),
            (4444, "desconhecido", "incomum"),
            (22, "ssh", "comum"),
            (853, "domain-s", "comum"),
            (8000, "http-alt", "comum"),
            (5000, "desconhecido", "incomum"),
            (50000, "desconhecido", "comum"),
        ]
        for porta, servico, nivel in casos:
            with self.subTest(porta=porta):
                self.assertEqual(classificar(porta, servico)["nivel"], nivel)

    def test_sempre_tem_motivo(self):
        self.assertTrue(classificar(445, "microsoft-ds")["motivo"])


class TestEscanear(unittest.TestCase):
    def test_encontra_porta_aberta(self):
        with porta_aberta() as porta:
            resultado = escanear("127.0.0.1", porta, porta)
        self.assertEqual(resultado["total_abertas"], 1)
        self.assertEqual(resultado["portas_abertas"][0]["porta"], porta)

    def test_porta_fechada_nao_aparece(self):
        porta = porta_livre()
        resultado = escanear("127.0.0.1", porta, porta)
        self.assertEqual(resultado["total_abertas"], 0)
        self.assertEqual(resultado["total_fechadas"], 1)

    def test_recusa_ip_publico(self):
        with self.assertRaises(ValueError):
            escanear("8.8.8.8", 1, 10)


if __name__ == "__main__":
    unittest.main()
