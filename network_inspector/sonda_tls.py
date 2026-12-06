import hashlib
import os
import socket
import ssl
import sys
import tempfile
import time

from .scanner import validar_alvo


def formatar_nome(nome):
    """Transforma o nome do certificado em texto: commonName=..., organizationName=..."""
    return ", ".join(f"{chave}={valor}" for rdn in nome for chave, valor in rdn)


def ler_certificado(der):
    """Decodifica o certificado sem validar. Devolve um dicionário ou None."""
    pem = ssl.DER_cert_to_PEM_cert(der)
    with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as arquivo:
        arquivo.write(pem)
        caminho = arquivo.name
    try:
        return ssl._ssl._test_decode_cert(caminho)  # função interna do Python
    except Exception:
        return None
    finally:
        os.remove(caminho)


def tentar_banner(alvo, porta, timeout=2):
    """Conexão simples (sem TLS): alguns serviços falam primeiro."""
    try:
        with socket.create_connection((alvo, porta), timeout=timeout) as sock:
            sock.settimeout(timeout)
            dados = sock.recv(200)
            return dados.decode("utf-8", errors="replace").strip() or None
    except OSError:
        return None


def sondar(alvo, porta, timeout=3):
    """Tenta um handshake TLS e devolve o que o serviço apresenta (dicionário)."""
    alvo = validar_alvo(alvo)
    resultado = {"alvo": alvo, "porta": porta, "tls": False, "observacoes": []}

    # Só observamos o que o serviço apresenta, por isso não validamos o certificado.
    contexto = ssl.create_default_context()
    contexto.check_hostname = False
    contexto.verify_mode = ssl.CERT_NONE

    try:
        with socket.create_connection((alvo, porta), timeout=timeout) as sock:
            with contexto.wrap_socket(sock) as tls:
                der = tls.getpeercert(binary_form=True)
                resultado.update(tls=True, versao=tls.version(), cifra=tls.cipher()[0])
    except ssl.SSLError:
        resultado["erro"] = "A porta aceitou a conexão, mas não respondeu como TLS."
        resultado["banner"] = tentar_banner(alvo, porta)
        return resultado
    except TimeoutError:
        resultado["erro"] = (f"Sem resposta em {timeout} segundos. O aparelho pode estar "
                             "desconectado ou com a tela bloqueada.")
        return resultado
    except OSError as erro:
        resultado["erro"] = f"Não foi possível conectar: {erro}"
        return resultado

    resultado["sha256"] = hashlib.sha256(der).hexdigest()
    if resultado["versao"] in ("TLSv1", "TLSv1.1"):
        resultado["observacoes"].append("Versão antiga do TLS, considerada insegura.")

    cert = ler_certificado(der)
    if not cert:
        resultado["observacoes"].append("Não consegui decodificar os campos do certificado.")
        return resultado

    assunto = formatar_nome(cert.get("subject", ()))
    emissor = formatar_nome(cert.get("issuer", ()))
    resultado.update(assunto=assunto, emissor=emissor,
                     valido_de=cert.get("notBefore"), valido_ate=cert.get("notAfter"),
                     nomes=[valor for _, valor in cert.get("subjectAltName", ())])

    if assunto == emissor:
        resultado["observacoes"].append(
            "Certificado autoassinado: comum em aparelhos locais, mas não prova quem é o dono.")
    if cert.get("notAfter") and ssl.cert_time_to_seconds(cert["notAfter"]) < time.time():
        resultado["observacoes"].append("Certificado expirado.")
    return resultado


def imprimir(r):
    print(f"Sondando {r['alvo']}:{r['porta']} ...\n")
    if not r["tls"]:
        print(r["erro"])
        if r.get("banner"):
            print(f"Banner (sem TLS): {r['banner']}")
        return
    print(f"Responde TLS: sim ({r['versao']}, {r['cifra']})")
    print(f"Impressão digital SHA-256: {r['sha256']}")
    if "assunto" in r:
        print(f"Assunto (quem é): {r['assunto']}")
        print(f"Emissor: {r['emissor']}")
        print(f"Válido de {r['valido_de']} até {r['valido_ate']}")
        if r["nomes"]:
            print(f"Nomes alternativos: {', '.join(r['nomes'])}")
    for obs in r["observacoes"]:
        print(f"Observação: {obs}")


if __name__ == "__main__":
    # Uso: python -m network_inspector.sonda_tls 192.168.1.4 853
    if len(sys.argv) != 3:
        print("Uso: python -m network_inspector.sonda_tls <ip> <porta>")
        sys.exit(1)
    try:
        imprimir(sondar(sys.argv[1], int(sys.argv[2])))
    except ValueError as erro:
        print(erro)
