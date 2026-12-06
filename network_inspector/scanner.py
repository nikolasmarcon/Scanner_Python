import ipaddress
import socket
import time
from concurrent.futures import ThreadPoolExecutor

TIMEOUT = 0.5          # segundos de espera por porta
MAX_PORTAS = 1024      # limite de portas por varredura
MAX_THREADS = 100      # quantas portas são testadas ao mesmo tempo


def validar_alvo(alvo):
    """Aceita apenas IPv4 local/privado. Devolve o IP ou levanta ValueError."""
    try:
        ip = ipaddress.ip_address(str(alvo).strip())
    except ValueError:
        raise ValueError("Alvo inválido: informe um endereço IP (ex: 127.0.0.1).")

    if ip.version != 4:
        raise ValueError("Apenas endereços IPv4 são suportados por enquanto.")

    if not (ip.is_private or ip.is_loopback):
        raise ValueError("Por segurança, só é permitido escanear IPs locais/privados.")

    return str(ip)


def validar_portas(inicio, fim):
    """Confere se o intervalo de portas é válido e não é grande demais."""
    if not (1 <= inicio <= fim <= 65535):
        raise ValueError("Intervalo inválido: use portas entre 1 e 65535 (inicio <= fim).")

    if fim - inicio + 1 > MAX_PORTAS:
        raise ValueError(f"Intervalo muito grande: máximo de {MAX_PORTAS} portas por varredura.")


def nome_servico(porta):
    """Nome do serviço mais comum daquela porta (ex: 80 -> http)."""
    try:
        return socket.getservbyport(porta, "tcp")
    except OSError:
        return "desconhecido"


# Classificação simples por porta: (nível, motivo). É uma estimativa, não um veredito.
PORTAS_CONHECIDAS = {
    21: ("atencao", "FTP envia senhas sem criptografia."),
    23: ("atencao", "Telnet não tem criptografia e é muito atacado."),
    69: ("atencao", "TFTP não exige autenticação."),
    135: ("atencao", "RPC do Windows: normal na rede local, mas não deve ficar exposto à internet."),
    139: ("atencao", "NetBIOS do Windows: normal na rede local, mas não deve ficar exposto."),
    445: ("atencao", "Compartilhamento de arquivos do Windows (SMB): normal na rede local, mas alvo clássico de ataques se exposto."),
    1433: ("atencao", "Banco de dados SQL Server: evite deixar aberto para a rede sem necessidade."),
    3306: ("atencao", "Banco de dados MySQL: evite deixar aberto para a rede sem necessidade."),
    3389: ("atencao", "Área de Trabalho Remota do Windows: muito atacada quando exposta."),
    5432: ("atencao", "Banco de dados PostgreSQL: evite deixar aberto para a rede sem necessidade."),
    5555: ("atencao", "ADB do Android: permite controlar o aparelho pela rede."),
    5900: ("atencao", "VNC: acesso remoto à tela, geralmente com proteção fraca."),
    6379: ("atencao", "Redis: costuma rodar sem senha."),
    27017: ("atencao", "MongoDB: evite deixar aberto para a rede sem necessidade."),
    4444: ("incomum", "Porta padrão de ferramentas de invasão (como o Metasploit)."),
    6667: ("incomum", "IRC: usado por botnets antigas para receber comandos."),
    12345: ("incomum", "Porta associada ao trojan NetBus."),
    31337: ("incomum", "Porta associada ao trojan Back Orifice."),
    22: ("comum", "SSH: acesso remoto seguro. Confirme que foi você quem ativou."),
    53: ("comum", "DNS: resolve nomes de sites."),
    80: ("comum", "HTTP: servidor web sem criptografia."),
    443: ("comum", "HTTPS: servidor web com criptografia."),
    631: ("comum", "IPP: impressão em rede."),
    853: ("comum", "DNS sobre TLS: consultas de DNS criptografadas."),
    8080: ("comum", "HTTP alternativo: comum em servidores de teste."),
    8443: ("comum", "HTTPS alternativo."),
    62078: ("comum", "Sincronização de aparelhos Apple pela rede."),
}


def classificar(porta, servico):
    """Diz se uma porta aberta é esperada, merece atenção ou é incomum."""
    if porta in PORTAS_CONHECIDAS:
        nivel, motivo = PORTAS_CONHECIDAS[porta]
    elif servico != "desconhecido":
        nivel, motivo = "comum", f"Serviço conhecido ({servico}). Confirme se você esperava por ele."
    elif porta >= 49152:
        nivel, motivo = "comum", "Faixa dinâmica: programas abrem portas aqui temporariamente. Investigue se persistir."
    else:
        nivel, motivo = "incomum", "Porta sem serviço conhecido. Se você não instalou nada que a use, investigue."
    return {"nivel": nivel, "motivo": motivo}


def escanear_porta(alvo, porta):
    """Tenta conectar em UMA porta e diz se está aberta."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(TIMEOUT)
        aberta = s.connect_ex((alvo, porta)) == 0

    servico = nome_servico(porta)
    resultado = {
        "porta": porta,
        "estado": "aberta" if aberta else "fechada",
        "servico": servico,
    }
    if aberta:
        resultado.update(classificar(porta, servico))
    return resultado


def escanear(alvo, inicio, fim):
    """Escaneia um intervalo de portas e devolve um resumo em dicionário."""
    alvo = validar_alvo(alvo)
    validar_portas(inicio, fim)

    comeco = time.perf_counter()

    with ThreadPoolExecutor(max_workers=MAX_THREADS) as executor:
        resultados = list(
            executor.map(lambda porta: escanear_porta(alvo, porta), range(inicio, fim + 1))
        )

    abertas = [r for r in resultados if r["estado"] == "aberta"]

    return {
        "alvo": alvo,
        "inicio": inicio,
        "fim": fim,
        "total_verificadas": len(resultados),
        "total_abertas": len(abertas),
        "total_fechadas": len(resultados) - len(abertas),
        "total_atencao": sum(1 for r in abertas if r["nivel"] != "comum"),
        "portas_abertas": abertas,
        "duracao_segundos": round(time.perf_counter() - comeco, 2),
    }


if __name__ == "__main__":
    # Teste rápido pelo terminal: python -m network_inspector.scanner
    resumo = escanear("127.0.0.1", 1, 1024)
    print(f"Alvo: {resumo['alvo']} | {resumo['total_verificadas']} portas em {resumo['duracao_segundos']}s")
    for p in resumo["portas_abertas"]:
        print(f"  Porta {p['porta']}: ABERTA ({p['servico']})")
    if not resumo["portas_abertas"]:
        print("  Nenhuma porta aberta encontrada.")
