# Network Inspector

Scanner de portas TCP com painel web, feito em Python e Flask. Ele mostra quais portas estão abertas em um aparelho da sua rede local, classifica cada porta (esperada, atenção ou incomum) e permite **investigar** uma porta aberta para ver o certificado TLS que o serviço apresenta.

<!-- Adicione um print do painel em docs/painel.png e descomente a linha abaixo -->
<!-- ![Painel do Network Inspector](docs/painel.png) -->

> **Uso responsável:** use apenas em redes e aparelhos seus, ou com autorização expressa de quem os administra. A ferramenta recusa IPs públicos de propósito.

## Funcionalidades

- Scanner TCP com threads: varre até 1024 portas por vez.
- Trava de segurança: aceita apenas IPv4 local ou privado (`127.0.0.1`, `192.168.x.x`, `10.x.x.x`, `172.16.x.x`).
- Painel web com mapa de portas (um quadradinho por porta) e tabela de portas abertas.
- Selo de alerta por porta aberta: **esperada**, **atenção** ou **incomum**, com o motivo.
- Botão **Investigar**: faz um handshake TLS e mostra versão, cifra, dono e validade do certificado.
- API em JSON, que também pode ser usada sem o painel.

## Como rodar

Requisito: Python 3.11 ou mais novo.

```bash
# 1. Baixe o projeto e entre na pasta
git clone https://github.com/SEU-USUARIO/network-inspector.git
cd network-inspector

# 2. (Recomendado) crie um ambiente virtual
python -m venv .venv
.venv\Scripts\activate        # Windows (cmd)
source .venv/bin/activate     # Linux e macOS

# 3. Instale as dependências
pip install -r requirements.txt

# 4. Suba o servidor
python app.py
```

Abra `http://127.0.0.1:5000` no navegador.

> No PowerShell do Windows, a ativação do ambiente virtual pode ser bloqueada por política de execução. Use o `cmd`, ou pule o passo 2.

## API

| Rota | Exemplo | O que faz |
| --- | --- | --- |
| `GET /scan` | `/scan?alvo=192.168.1.4&inicio=1&fim=1024` | Varre um intervalo de portas e devolve um resumo. |
| `GET /probe` | `/probe?alvo=192.168.1.4&porta=853` | Faz um handshake TLS e devolve o que o serviço apresenta. |

Exemplo de resposta do `/scan`:

```json
{
  "alvo": "127.0.0.1",
  "total_verificadas": 1024,
  "total_abertas": 2,
  "total_atencao": 2,
  "portas_abertas": [
    {"porta": 135, "estado": "aberta", "servico": "epmap", "nivel": "atencao", "motivo": "..."}
  ]
}
```

## Testes

Os testes usam apenas a biblioteca padrão do Python, então não precisam de instalação:

```bash
python -m unittest -v
```

## Estrutura

```
network-inspector/
├── app.py                    # servidor Flask (rotas /, /scan e /probe)
├── network_inspector/
│   ├── scanner.py            # varredura de portas e classificação
│   └── sonda_tls.py          # handshake TLS e leitura do certificado
├── static/index.html         # painel web
├── tests/                    # testes automatizados
└── requirements.txt
```

## Limitações

- Apenas IPv4 e apenas TCP.
- A classificação de alerta é uma estimativa feita pelo número da porta, não um veredito. Use o **Investigar** para ter contexto.
- A sonda só entende TLS; para outros protocolos ela tenta ler um banner de texto simples.
- A varredura é síncrona: a página espera até ela terminar.

## Estudo de caso

Ao escanear um iPhone da própria rede, a porta 853 (DNS sobre TLS) apareceu aberta. A sonda mostrou um certificado autoassinado com o nome `com.apple.dnssd-proxy`, o que indica um serviço nativo da Apple. O processo (revisar configurações do aparelho, reiniciar, sondar e correlacionar as evidências) foi o ponto de partida deste projeto.

## Roadmap

- [ ] Descoberta de dispositivos na sub-rede
- [ ] Histórico de scans e alerta de portas novas
- [ ] Exportar relatório em JSON e CSV
- [ ] Banner grabbing para HTTP e SSH
- [ ] Suporte a IPv6
- [ ] Teste do caminho TLS com certificado gerado no teste

## Licença

MIT. Veja o arquivo [LICENSE](LICENSE).
